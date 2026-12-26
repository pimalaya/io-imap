//! # Sync
//!
//! IMAP as a source of io-pim's sync ([`PimSync`]): a mailbox listed newest
//! first, a page at a time, or as what changed since a checkpoint when the
//! session enabled QRESYNC (RFC 7162), then bodies by batches.
//!
//! A checkpoint holds the `UIDVALIDITY` and the `HIGHESTMODSEQ`, twelve
//! bytes little-endian; a cursor the `UIDVALIDITY`, the lowest UID listed
//! and the highest found when the round opened. A `UIDVALIDITY` other than
//! the one the caller holds its UIDs under renumbered the mailbox.

use core::{num::NonZeroU32, ops::RangeInclusive};

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use chrono::{DateTime, Duration, Utc};
use imap_codec::imap_types::{
    core::{AString, Vec1},
    datetime::NaiveDate as ImapNaiveDate,
    fetch::{MacroOrMessageDataItemNames, MessageDataItem, MessageDataItemName, Section},
    flag::FlagFetch,
    search::SearchKey,
    sequence::SequenceSet,
};
use io_free::{buffer::Handle, io::Io};
use io_net::{NetAsk, NetError};
use io_pim::{
    capability::PimDomain,
    error::{PimError, PimErrorCode, Result},
    mail::flag::PimFlag,
    sync::{
        PimSync, PimSyncBodyChunk, PimSyncBodyEnd, PimSyncBodyIo, PimSyncBodyStart, PimSyncContent,
        PimSyncFetchParams, PimSyncHead, PimSyncHeads, PimSyncHeld, PimSyncItem, PimSyncListed,
        PimSyncListing, PimSyncPage, PimSyncParams, PimSyncScope,
    },
};
use log::{debug, warn};

use crate::{
    client::{ImapRunIo, ImapSession, error::ImapClientError, qresync_parameters},
    pim::{ImapPimConfig, backend, failed, imap_date, parse_mailbox, uid_set, uids},
    rfc3501::{
        fetch::{ImapMessageFetchOptions, imap_message_fetch},
        fetch_stream::{fetch_next, fetch_send, literal_max},
        fetch_stream_batch::{
            DEFAULT_MAX_LITERAL_LEN, ImapMessageFetchStreamBatchError, parse_uid,
        },
        search::{ImapMessageSearchOptions, imap_message_search},
        select::{ImapMailboxSelectData, ImapMailboxSelectOptions, imap_mailbox_select},
    },
    send::{ImapCommandOutput, ImapFetchFailedItem, ImapFetchPartial},
};

/// The most UIDs one `FETCH` names, whatever the page asked: under half a
/// megabyte of flags and header fields a response.
const FETCH_SIZE: usize = 500;

/// The header fields read of a message the caller does not hold: those of an
/// envelope, and `Content-Type` for the mark of an attachment.
const FIELDS: [&str; 9] = [
    "Date",
    "From",
    "To",
    "Cc",
    "Bcc",
    "Subject",
    "Message-ID",
    "In-Reply-To",
    "Content-Type",
];

/// What a session keeps from one listing to the next.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ImapSyncState {
    /// The UIDs an open round still has to list, which spares its next page
    /// a search.
    round: Option<ImapRound>,
    /// Whether the server refused to search the messages with no `Date`,
    /// which is then not asked again (iCloud answers `NO [UNAVAILABLE]`).
    undated_refused: bool,
}

/// The UIDs left to list in the round of a mailbox.
#[derive(Clone, Debug, Eq, PartialEq)]
struct ImapRound {
    mailbox: String,
    uid_validity: u32,
    scope: PimSyncScope,
    /// Highest first.
    left: Vec<u32>,
}

impl<V: ImapRunIo + PimSyncBodyIo> PimSync<V> for ImapPimConfig {
    /// A band everywhere, a delta where QRESYNC is on: CONDSTORE alone
    /// states no removal.
    fn heads(&self, session: &ImapSession) -> PimSyncHeads {
        PimSyncHeads {
            delta: session.qresync,
            band: true,
        }
    }

    /// Lists the mailbox of name `params.collection`. A delta is a `SELECT`
    /// with QRESYNC; a round searches the UIDs of the scope once, then
    /// fetches the flags of those held and the header fields of the others,
    /// `params.size` a page, its last page listing again what arrived since
    /// it opened.
    ///
    /// A date filter reads `SENTSINCE` and `SENTBEFORE` with a day's margin,
    /// and searches the messages with no `Date` beside. A response holding a
    /// line that does not decode fails the page, but for a delta: it leaves
    /// the message out and gives no checkpoint, for the next one to list it.
    async fn enumerate(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimSyncParams<'_>,
    ) -> Result<PimSyncListed> {
        mail_only(params.domain)?;
        let mailbox = params.collection;
        let mut sync = Sync {
            io,
            session,
            mailbox,
            params,
        };

        match params.listing {
            PimSyncListing::Delta(checkpoint) => match sync.position(checkpoint) {
                Some(position) => sync.delta(position).await,
                None => sync.round(None, false).await,
            },
            PimSyncListing::Round { cursor, band } => sync.round(cursor, band).await,
            PimSyncListing::Head(PimSyncHead::Delta(checkpoint)) => {
                match sync.position(checkpoint) {
                    Some(position) => sync.delta(position).await,
                    None => Ok(PimSyncListed::NoHead),
                }
            }
            PimSyncListing::Head(PimSyncHead::Band(since)) => sync.band(since).await,
            PimSyncListing::Items(ids) => sync.items(ids).await,
        }
    }

    /// Streams the bodies in one `UID FETCH` peeking them, so that `\Seen`
    /// stays as it is. A UID a completed one says nothing of is gone (RFC
    /// 9051 section 6.4.9).
    ///
    /// One id is asked without its `UID` item, for a server naming it after
    /// the body, which fails a batch: the caller asks again id by id.
    async fn fetch(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimSyncFetchParams<'_>,
    ) -> Result<Vec<String>> {
        mail_only(params.domain)?;
        let set = uids(params.ids)?;
        select_cached(io, session, params.collection).await?;

        let alone = match params.ids {
            [id] => Some(*id),
            _ => None,
        };
        let mut refused = None;
        let bodies = bodies(io, session.handle, set, alone, &mut refused);
        let fetched = session.run(bodies).await;

        if let Some(err) = refused {
            session.lose();
            return Err(err);
        }

        let fetched = fetched.map_err(failed)?;
        let gone = params.ids.iter().filter(|id| !fetched.contains(**id));
        Ok(gone.map(ToString::to_string).collect())
    }
}

/// One enumeration of a mailbox.
struct Sync<'a, 'p, V> {
    io: Io<V>,
    session: &'a mut ImapSession,
    mailbox: &'a str,
    params: &'a PimSyncParams<'p>,
}

impl<V: ImapRunIo> Sync<'_, '_, V> {
    /// The `UIDVALIDITY` and modseq a delta starts from: none without
    /// QRESYNC, for bytes that are no checkpoint, nor for one of a mailbox
    /// keeping no modseq.
    fn position(&self, checkpoint: &[u8]) -> Option<(NonZeroU32, u64)> {
        let (validity, modseq) = checkpoint_decode(checkpoint)?;
        let validity = NonZeroU32::new(validity)?;
        (self.session.qresync && modseq > 0).then_some((validity, modseq))
    }

    /// What changed since a position: the messages changed, the header of
    /// those not held, the UIDs vanished among those held.
    async fn delta(&mut self, (validity, modseq): (NonZeroU32, u64)) -> Result<PimSyncListed> {
        let parameters = qresync_parameters(validity, modseq, &self.session.capability);
        let parameters = parameters.map_err(failed)?;
        let opts = ImapMailboxSelectOptions { parameters };
        let selected = select_output(self.io, self.session, self.mailbox, opts).await?;
        let unread = unread(&selected.partial);
        let mut skipped = selected.skipped.iter();
        let short = !unread.is_empty() || skipped.any(|line| tells_of_messages(line.declassify()));
        let data = selected.into_data("SELECT");

        if data.uid_validity.is_some_and(|stated| stated != validity) {
            debug!("UIDVALIDITY of {} moved, renumbered", self.mailbox);
            return Ok(PimSyncListed::Renumbered);
        }

        let validity = validity.get();
        let gone = vanished(&data.vanished_earlier, &self.params.held);
        let changed = data.changed.into_iter();
        let changed = changed.filter(|fetch| !unread.contains(&fetch.seq));
        let changed = changed.filter_map(|fetch| row(fetch.items.into_inner()));
        let changed = Vec::from_iter(changed);

        let unheld = changed.iter().map(|row| row.uid);
        let unheld = unheld.filter(|uid| !self.holds(*uid, validity));
        let unheld = Vec::from_iter(unheld);
        let headers = self.headers(&unheld).await?;
        let mut headers = BTreeMap::from_iter(headers.into_iter().map(|row| (row.uid, row)));

        let items = changed.into_iter().map(|row| {
            let content = headers.remove(&row.uid).map(|row| row.content);
            let content = content.unwrap_or(PimSyncContent::Bare);
            Row { content, ..row }.item()
        });
        let modseq = data.highest_mod_seq.unwrap_or(modseq);
        Ok(PimSyncListed::Page(PimSyncPage {
            items: items.collect(),
            gone,
            checkpoint: (!short).then(|| checkpoint_encode(validity, modseq)),
            ..Default::default()
        }))
    }

    /// Every message `SINCE` dates from two days before `since`: a date with
    /// no zone, on the server's clock. One moved in waits for the round.
    async fn band(&mut self, since: DateTime<Utc>) -> Result<PimSyncListed> {
        let Some(day) = day(since, -2) else {
            return Ok(PimSyncListed::NoHead);
        };

        let data = select(self.io, self.session, self.mailbox, Default::default()).await?;
        let validity = data.uid_validity.map_or(0, NonZeroU32::get);
        if self.renumbered(validity) {
            debug!("UIDVALIDITY of {} moved under a round", self.mailbox);
            return Ok(PimSyncListed::Renumbered);
        }

        let uids = match empty(&data) {
            true => Vec::new(),
            false => self.search(Vec1::from(SearchKey::Since(day))).await?,
        };
        Ok(PimSyncListed::Page(PimSyncPage {
            items: self.list(&uids, validity).await?,
            ..Default::default()
        }))
    }

    /// These messages alone, each with its header.
    async fn items(&mut self, ids: &[&str]) -> Result<PimSyncListed> {
        if ids.is_empty() {
            return Ok(PimSyncListed::Page(PimSyncPage::default()));
        }

        let mut uids = Vec::with_capacity(ids.len());
        for id in ids {
            let uid = id.parse::<NonZeroU32>();
            let uid = uid.map_err(|_| backend(format!("Invalid message UID `{id}`")))?;
            uids.push(uid.get());
        }

        select_cached(self.io, self.session, self.mailbox).await?;
        let headers = self.headers(&uids).await?;
        Ok(PimSyncListed::Page(PimSyncPage {
            items: headers.into_iter().map(Row::item).collect(),
            ..Default::default()
        }))
    }

    /// One page of a round over the scope, from its start or `cursor`.
    ///
    /// Its last page lists again what arrived above the highest UID found
    /// when it opened and, when dates narrowed it, names every UID.
    async fn round(&mut self, cursor: Option<&[u8]>, band: bool) -> Result<PimSyncListed> {
        let cursor = match cursor.map(cursor_decode) {
            Some(None) => return Ok(PimSyncListed::CursorRejected),
            cursor => cursor.flatten(),
        };

        let data = select(self.io, self.session, self.mailbox, Default::default()).await?;
        let validity = data.uid_validity.map_or(0, NonZeroU32::get);
        let empty = empty(&data);
        if self.renumbered(validity) {
            debug!("UIDVALIDITY of {} moved, renumbered", self.mailbox);
            return Ok(PimSyncListed::Renumbered);
        }
        if cursor.is_some_and(|cursor| cursor.uid_validity != validity) {
            debug!("UIDVALIDITY of {} moved under a round", self.mailbox);
            return Ok(PimSyncListed::CursorRejected);
        }

        let scope = self.params.scope;
        let below = cursor.map(|cursor| cursor.lowest);
        let kept = self.session.sync.round.take().filter(|round| {
            round.mailbox == self.mailbox && round.uid_validity == validity && round.scope == scope
        });
        let mut page = match (kept, below) {
            (Some(round), Some(below)) => {
                let left = round.left.into_iter();
                left.filter(|uid| *uid < below).collect()
            }
            _ => self.scoped(None, below, empty).await?,
        };
        let top = match cursor {
            Some(cursor) => cursor.top,
            None => page.first().copied().unwrap_or(0),
        };

        let left = page.split_off(page.len().min(self.params.size.max(1)));
        let next = match (left.is_empty(), page.last()) {
            (false, Some(lowest)) => Some(cursor_encode(Cursor {
                uid_validity: validity,
                lowest: *lowest,
                top,
            })),
            _ => None,
        };
        if next.is_some() {
            self.session.sync.round = Some(ImapRound {
                mailbox: self.mailbox.to_string(),
                uid_validity: validity,
                scope,
                left,
            });
        } else if cursor.is_some() {
            page.extend(self.scoped(Some(top), None, empty).await?);
            page.sort_unstable_by(|a, b| b.cmp(a));
            page.dedup();
        }

        let items = self.list(&page, validity).await?;
        let narrowed = !filters(&scope).is_empty();
        let enumerated = match narrowed && next.is_none() {
            false => None,
            true if empty => Some(Vec::new()),
            true => {
                let uids = self.search(Vec1::from(SearchKey::All)).await?;
                Some(uids.iter().map(ToString::to_string).collect())
            }
        };

        let modseq = data.highest_mod_seq.unwrap_or(0);
        let first = cursor.is_none();
        Ok(PimSyncListed::Page(PimSyncPage {
            items,
            round: true,
            cursor: next,
            checkpoint: (first && !band).then(|| checkpoint_encode(validity, modseq)),
            narrowed,
            enumerated,
            ..Default::default()
        }))
    }

    /// Whether the caller holds `uid`, under the `UIDVALIDITY` of now.
    fn holds(&self, uid: u32, validity: u32) -> bool {
        let held = &self.params.held;
        let under = held.checkpoint.and_then(checkpoint_decode);
        under.is_some_and(|(under, _)| under == validity) && held.ids.holds(&uid.to_string())
    }

    /// Whether the caller holds its UIDs under another `UIDVALIDITY`; one
    /// with no checkpoint cannot tell.
    fn renumbered(&self, validity: u32) -> bool {
        let under = self.params.held.checkpoint.and_then(checkpoint_decode);
        under.is_some_and(|(under, _)| under != validity)
    }

    /// The flags of the UIDs held, then the headers of the others, as they
    /// are now: one gone is left out, so that a page never lists a message a
    /// head stated gone.
    async fn list(&mut self, uids: &[u32], validity: u32) -> Result<Vec<PimSyncItem>> {
        let held = |uid: &&u32| self.holds(**uid, validity);
        let (held, unheld): (Vec<u32>, Vec<u32>) = uids.iter().partition(held);

        let mut rows = self.rows(&held, flag_names).await?;
        rows.extend(self.headers(&unheld).await?);
        Ok(rows.into_iter().map(Row::item).collect())
    }

    /// The flags, size and header fields of `uids`, by ascending UID.
    async fn headers(&mut self, uids: &[u32]) -> Result<Vec<Row>> {
        let mut rows = self.rows(uids, header_names).await?;
        rows.sort_by_key(|row| row.uid);
        Ok(rows)
    }

    /// The rows a `UID FETCH` of `names` answers for `uids`.
    async fn rows(
        &mut self,
        uids: &[u32],
        names: fn() -> MacroOrMessageDataItemNames<'static>,
    ) -> Result<Vec<Row>> {
        let uids = uids.iter().filter_map(|uid| NonZeroU32::new(*uid));
        let uids = Vec::from_iter(uids);
        let mut rows = Vec::with_capacity(uids.len());

        for uids in uids.chunks(FETCH_SIZE) {
            let set = uid_set(uids.to_vec())?;
            let opts = ImapMessageFetchOptions {
                uid: true,
                ..Default::default()
            };
            let fetch = imap_message_fetch(self.io, self.session.handle, set, names(), opts);
            let fetched = whole("FETCH", self.session.run(fetch).await)?;
            let fetched = fetched.into_values();
            rows.extend(fetched.filter_map(|items| row(items.into_inner())));
        }

        Ok(rows)
    }

    /// The UIDs `criteria` match.
    async fn search(&mut self, criteria: Vec1<SearchKey<'static>>) -> Result<Vec<u32>> {
        let opts = ImapMessageSearchOptions { uid: true };
        let search = imap_message_search(self.io, self.session.handle, criteria, opts);
        let found = whole("SEARCH", self.session.run(search).await)?;
        Ok(found.into_iter().map(NonZeroU32::get).collect())
    }

    /// The UIDs of the scope above `above` and below `below`, highest first,
    /// none in a mailbox stated `empty`.
    ///
    /// `n:*` names the highest UID even when below `n` (RFC 9051 section 9),
    /// so what a search answers is filtered again.
    async fn scoped(
        &mut self,
        above: Option<u32>,
        below: Option<u32>,
        empty: bool,
    ) -> Result<Vec<u32>> {
        let above = above.filter(|above| *above > 0);
        if empty || below.is_some_and(|below| below <= 1) || above == Some(u32::MAX) {
            return Ok(Vec::new());
        }

        let mut ranges = Vec::new();
        if let Some(below) = below {
            ranges.push(uid_range(format!("1:{}", below - 1))?);
        }
        if let Some(above) = above {
            ranges.push(uid_range(format!("{}:*", above + 1))?);
        }

        let filters = filters(&self.params.scope);
        let narrowed = !filters.is_empty();
        let mut criteria = ranges.clone();
        criteria.extend(filters);
        let mut uids = self.search(all_of(criteria)).await?;

        if narrowed && !self.session.sync.undated_refused {
            ranges.push(undated());
            match self.search(all_of(ranges)).await {
                Ok(found) => uids.extend(found),
                Err(err) if refused(&err) => {
                    warn!(
                        "server refused to search the messages with no Date ({}), listing the \
                        dated ones",
                        err.text
                    );
                    self.session.sync.undated_refused = true;
                }
                Err(err) => return Err(err),
            }
        }

        uids.retain(|uid| above.is_none_or(|above| *uid > above));
        uids.sort_unstable_by(|a, b| b.cmp(a));
        uids.dedup();
        Ok(uids)
    }
}

/// One `FETCH` row.
struct Row {
    uid: u32,
    flags: Vec<PimFlag>,
    content: PimSyncContent,
}

impl Row {
    fn item(self) -> PimSyncItem {
        PimSyncItem {
            id: self.uid.to_string(),
            flags: self.flags,
            revision: None,
            content: self.content,
        }
    }
}

/// The row `items` make, `None` without a UID.
fn row(items: Vec<MessageDataItem<'static>>) -> Option<Row> {
    let (mut uid, mut flags) = (None, Vec::new());
    let (mut size, mut header) = (None, None);

    for item in items {
        match item {
            MessageDataItem::Uid(number) => uid = Some(number.get()),
            MessageDataItem::Flags(listed) => {
                let listed = listed.into_iter().filter_map(|flag| match flag {
                    FlagFetch::Flag(flag) => Some(PimFlag::from_raw(flag.to_string())),
                    FlagFetch::Recent => None,
                });
                flags = listed.collect();
            }
            MessageDataItem::Rfc822Size(octets) => size = Some(u64::from(octets)),
            MessageDataItem::BodyExt { data, .. } => {
                let data = data.into_option();
                header = Some(data.map(|data| data.into_owned()).unwrap_or_default());
            }
            _ => {}
        }
    }

    let content = match (header, size) {
        (None, None) => PimSyncContent::Bare,
        (header, size) => PimSyncContent::Header {
            bytes: header.unwrap_or_default(),
            size: size.filter(|size| *size > 0),
            attachment: None,
        },
    };
    Some(Row {
        uid: uid?,
        flags,
        content,
    })
}

/// `SELECT`s a mailbox, which the session remembers.
async fn select<V: ImapRunIo>(
    io: Io<V>,
    session: &mut ImapSession,
    mailbox: &str,
    opts: ImapMailboxSelectOptions,
) -> Result<ImapMailboxSelectData> {
    let selected = select_output(io, session, mailbox, opts).await?;
    Ok(selected.into_data("SELECT"))
}

/// The same, with the lines of the response that did not decode.
async fn select_output<V: ImapRunIo>(
    io: Io<V>,
    session: &mut ImapSession,
    mailbox: &str,
    opts: ImapMailboxSelectOptions,
) -> Result<ImapCommandOutput<ImapMailboxSelectData>> {
    let name = parse_mailbox(mailbox)?;
    session.selected = None;
    let selected = session
        .run(imap_mailbox_select(io, session.handle, name, opts))
        .await;
    let selected = selected.map_err(failed)?;
    session.selected = Some(mailbox.to_string());
    Ok(selected)
}

/// `SELECT`s a mailbox unless it is selected already.
async fn select_cached<V: ImapRunIo>(
    io: Io<V>,
    session: &mut ImapSession,
    mailbox: &str,
) -> Result<()> {
    match session.selected.as_deref() == Some(mailbox) {
        true => Ok(()),
        false => select(io, session, mailbox, Default::default())
            .await
            .map(drop),
    }
}

/// Fetches the bodies of `set` in one command, each handed over as it is
/// read: the ids handed over. `alone` is the id of a set of one, whose `UID`
/// is not asked. A request the host's storage failed is left in `refused`,
/// the stream mid-response.
///
/// A message alone whose body is empty is not handed over.
async fn bodies<V: ImapRunIo + PimSyncBodyIo>(
    io: Io<V>,
    handle: Handle,
    set: SequenceSet,
    alone: Option<&str>,
    refused: &mut Option<PimError>,
) -> core::result::Result<BTreeSet<String>, ImapMessageFetchStreamBatchError> {
    use imap_codec::imap_types::command::CommandBody;

    let body = MessageDataItemName::BodyExt {
        section: None,
        partial: None,
        peek: true,
    };
    let names = match alone {
        Some(_) => vec![body],
        None => vec![MessageDataItemName::Uid, body],
    };
    let command = CommandBody::Fetch {
        sequence_set: set,
        macro_or_item_names: MacroOrMessageDataItemNames::MessageDataItemNames(names),
        uid: true,
        modifiers: Vec::new(),
    };

    let tag = fetch_send(io, handle, command).await?;
    let mut fetched = BTreeSet::new();

    while let Some((line, len)) = fetch_next(io, handle, &tag).await? {
        let uid = parse_uid(&line);
        let id = match (alone, uid) {
            (Some(id), _) => id.to_string(),
            (None, Some(uid)) => uid.to_string(),
            (None, None) => return Err(ImapMessageFetchStreamBatchError::UidMissing),
        };

        let max = DEFAULT_MAX_LITERAL_LEN;
        let uid = uid.or_else(|| id.parse().ok()).unwrap_or(0);
        let len = literal_max(len, max)
            .map_err(|len| ImapMessageFetchStreamBatchError::LiteralTooLong { uid, len, max })?;
        if fetched.contains(&id) {
            return Err(ImapMessageFetchStreamBatchError::UidRepeated(uid));
        }
        if alone.is_some() && len == 0 {
            continue;
        }

        let moved = body_move(io, handle, id.clone(), len as usize, refused);
        if !moved.await? {
            break;
        }
        fetched.insert(id);
    }

    Ok(fetched)
}

/// Hands the `len` octets of a body over as they are read, between its start
/// and its end: false when the host's storage failed, left in `refused`.
async fn body_move<V: ImapRunIo + PimSyncBodyIo>(
    io: Io<V>,
    handle: Handle,
    id: String,
    len: usize,
    refused: &mut Option<PimError>,
) -> core::result::Result<bool, ImapMessageFetchStreamBatchError> {
    let mut left = len;
    let mut asked = io
        .r#yield::<PimSyncBodyStart, _, _>(id, |reply| reply)
        .await;

    while asked.is_ok() && left > 0 {
        let chunk = io.read_until(handle, |mut view| {
            let n = left.min(view.data().len());
            if n == 0 {
                return None;
            }

            let chunk = view.data()[..n].to_vec();
            view.consume(n);
            Some(chunk)
        });
        let chunk = chunk.await.map_err(|err| match err {
            NetError::Eof => ImapMessageFetchStreamBatchError::ShortBody,
            err => ImapMessageFetchStreamBatchError::Net(err),
        })?;

        left -= chunk.len();
        asked = io
            .r#yield::<PimSyncBodyChunk, _, _>(chunk, |reply| reply)
            .await;
    }

    if asked.is_ok() {
        asked = io
            .r#yield::<PimSyncBodyEnd, _, _>(None, |reply| reply)
            .await;
    }

    match asked {
        Ok(()) => Ok(true),
        Err(err) => {
            *refused = Some(err);
            Ok(false)
        }
    }
}

/// The data of a listing `command`, refused when a line of the response did
/// not decode: read short, it would state messages gone.
fn whole<T>(
    command: &str,
    output: core::result::Result<ImapCommandOutput<T>, ImapClientError>,
) -> Result<T> {
    let output = output.map_err(failed)?;
    let count = output.skipped.len() + output.partial.len();
    if count > 0 {
        return Err(backend(format!(
            "IMAP {command} response holds {count} line(s) that do not decode"
        )));
    }

    Ok(output.into_data(command))
}

/// The messages whose `UID` or `FLAGS` did not decode, by sequence number.
fn unread(partial: &[ImapFetchPartial]) -> BTreeSet<NonZeroU32> {
    let lost = |item: &ImapFetchFailedItem| {
        ["UID", "FLAGS"]
            .iter()
            .any(|name| item.name.eq_ignore_ascii_case(name))
    };
    let unread = partial.iter().filter(|row| row.failed.iter().any(lost));
    unread.map(|row| row.seq).collect()
}

/// Whether a line skipped is a `FETCH` or a `VANISHED`. Another one, such as
/// `FLAGS` naming a keyword that is no atom, states no change.
fn tells_of_messages(line: &[u8]) -> bool {
    let mut words = line.split(|byte| *byte == b' ').skip(1);
    let is = |word: Option<&[u8]>, name| word.is_some_and(|word| word.eq_ignore_ascii_case(name));
    is(words.next(), b"VANISHED") || is(words.next(), b"FETCH")
}

/// Whether the server refused a command, its response read whole.
fn refused(err: &PimError) -> bool {
    let origin = err.origin.as_ref();
    let origin = origin.and_then(|err| err.downcast_ref::<ImapClientError>());
    origin.is_some_and(|err| err.status().is_some())
}

/// IMAP holds mailboxes alone.
fn mail_only(domain: PimDomain) -> Result<()> {
    match domain {
        PimDomain::Mail => Ok(()),
        _ => {
            let text = "IMAP syncs mailboxes only";
            Err(PimError::new(PimErrorCode::Unsupported, text))
        }
    }
}

/// Whether a `SELECT` states its mailbox empty: a server may leave `EXISTS`
/// out, which states nothing.
fn empty(data: &ImapMailboxSelectData) -> bool {
    data.exists == Some(0)
}

/// The ids held among the UID ranges vanished, sorted. The ranges are never
/// expanded: a server may state `1:4294967295`.
fn vanished(ranges: &[RangeInclusive<NonZeroU32>], held: &PimSyncHeld<'_>) -> Vec<String> {
    if ranges.is_empty() {
        return Vec::new();
    }

    let mut uids = BTreeMap::new();
    held.ids.each(&mut |id| {
        if let Ok(uid) = id.parse::<u32>() {
            uids.insert(uid, id.to_string());
        }
    });

    let gone = ranges.iter().flat_map(|range| {
        let range = range.start().get()..=range.end().get();
        uids.range(range).map(|(_, id)| id.clone())
    });
    BTreeSet::from_iter(gone).into_iter().collect()
}

/// The day an instant falls on in UTC, moved by `shift` days.
fn day(instant: DateTime<Utc>, shift: i64) -> Option<ImapNaiveDate> {
    let day = instant.date_naive();
    let day = day.checked_add_signed(Duration::days(shift))?;
    imap_date(day).ok()
}

/// The search keys of a scope, a day wider on each side: the header's date
/// is compared without its zone (RFC 9051 section 6.4.4).
fn filters(scope: &PimSyncScope) -> Vec<SearchKey<'static>> {
    let since = scope.since.and_then(|since| day(since, -1));
    let until = scope.until.and_then(|until| day(until, 2));
    let since = since.map(SearchKey::SentSince);
    since
        .into_iter()
        .chain(until.map(SearchKey::SentBefore))
        .collect()
}

/// The search of the messages with no `Date`.
fn undated() -> SearchKey<'static> {
    let field = AString::try_from("Date").expect("`Date` is a valid IMAP string");
    let any = AString::try_from("").expect("an empty string is a valid IMAP string");
    SearchKey::Not(Box::new(SearchKey::Header(field, any)))
}

/// The keys all matched, every message without any.
fn all_of(keys: Vec<SearchKey<'static>>) -> Vec1<SearchKey<'static>> {
    Vec1::try_from(keys).unwrap_or_else(|_| Vec1::from(SearchKey::All))
}

/// The search of a range of UIDs.
fn uid_range(range: String) -> Result<SearchKey<'static>> {
    let set = SequenceSet::try_from(range.as_str());
    let set = set.map_err(|_| backend(format!("Invalid IMAP UID range `{range}`")))?;
    Ok(SearchKey::Uid(set))
}

/// What is read of a message held.
fn flag_names() -> MacroOrMessageDataItemNames<'static> {
    let names = vec![MessageDataItemName::Uid, MessageDataItemName::Flags];
    MacroOrMessageDataItemNames::MessageDataItemNames(names)
}

/// What is read of a message not held, peeked.
fn header_names() -> MacroOrMessageDataItemNames<'static> {
    let field = |field| AString::try_from(field).expect("a field name is a valid IMAP string");
    let fields = Vec::from_iter(FIELDS.into_iter().map(field));
    let fields = Vec1::try_from(fields).expect("the fields are several");

    MacroOrMessageDataItemNames::MessageDataItemNames(vec![
        MessageDataItemName::Uid,
        MessageDataItemName::Flags,
        MessageDataItemName::Rfc822Size,
        MessageDataItemName::BodyExt {
            section: Some(Section::HeaderFields(None, fields)),
            partial: None,
            peek: true,
        },
    ])
}

/// Where a round stands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Cursor {
    uid_validity: u32,
    /// The lowest UID listed.
    lowest: u32,
    /// The highest UID found when the round opened, all above having arrived
    /// since.
    top: u32,
}

fn cursor_encode(cursor: Cursor) -> Vec<u8> {
    let words = [cursor.uid_validity, cursor.lowest, cursor.top];
    words.into_iter().flat_map(u32::to_le_bytes).collect()
}

/// Reads a cursor back. One of eight bytes, written before the highest UID
/// was kept, reads it as 0: the last page then lists the whole scope again.
fn cursor_decode(bytes: &[u8]) -> Option<Cursor> {
    let word = |at: usize| {
        let word = bytes.get(at..at + 4)?.try_into().ok()?;
        Some(u32::from_le_bytes(word))
    };
    match bytes.len() {
        8 | 12 => Some(Cursor {
            uid_validity: word(0)?,
            lowest: word(4)?,
            top: word(8).unwrap_or(0),
        }),
        _ => None,
    }
}

/// The checkpoint of a mailbox under `uid_validity` at `modseq`, 0 for a
/// mailbox keeping none.
pub fn checkpoint_encode(uid_validity: u32, modseq: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(12);
    bytes.extend_from_slice(&uid_validity.to_le_bytes());
    bytes.extend_from_slice(&modseq.to_le_bytes());
    bytes
}

/// Reads the `UIDVALIDITY` and the modseq of a checkpoint back, `None` for
/// bytes that are none.
pub fn checkpoint_decode(bytes: &[u8]) -> Option<(u32, u64)> {
    let (validity, modseq) = bytes.split_at_checked(4)?;
    let validity = u32::from_le_bytes(validity.try_into().ok()?);
    let modseq = u64::from_le_bytes(modseq.try_into().ok()?);
    Some((validity, modseq))
}

#[cfg(test)]
mod tests {
    use core::{future::Future, pin::pin};

    use alloc::{
        collections::{BTreeSet, VecDeque},
        format,
        string::{String, ToString},
        vec,
        vec::Vec,
    };

    use chrono::{DateTime, Utc};
    use imap_codec::imap_types::response::Capability;
    use io_free::{
        buffer::{Handle, ReadBuffer},
        io::Io,
        pump::{Pump, PumpState},
        vocab,
    };
    use io_net::{NetAnswer, NetOutput, NetYield};
    use io_pim::{
        capability::PimDomain,
        error::{PimError, PimErrorCode, Result},
    };
    use io_random::RandomBytes;

    use crate::{
        client::ImapSession,
        pim::{ImapPimConfig, sync::*},
        session::{ImapSessionOpenOptions, ImapSessionTransport},
    };

    vocab! {
        Hand, HandYield, HandOutput {
            Net(group io_net::net_group),
            Random(RandomBytes),
            Start(PimSyncBodyStart),
            Chunk(PimSyncBodyChunk),
            End(PimSyncBodyEnd),
        }
    }

    const IO: Io<Hand> = Io::new();

    /// What a coroutine wrote, and the bodies it handed over: `!` closes one
    /// that ended. A storage `full` refuses every chunk.
    #[derive(Default)]
    struct Host {
        lines: Vec<String>,
        bodies: Vec<String>,
        full: bool,
    }

    impl Host {
        /// Runs `coroutine`, each read answered with the next of `reads`,
        /// then with the end of the stream; the tags are `A1`, `A2`.
        fn run<F: Future>(&mut self, reads: &[&str], coroutine: F) -> F::Output {
            let coroutine = pin!(coroutine);
            let mut buffer = ReadBuffer::new(1024, 64 * 1024);
            let mut pump = Pump::<Hand, _, _>::new(coroutine, &mut buffer);
            let mut reads = VecDeque::from_iter(reads.iter().map(|read| read.as_bytes()));
            let (mut written, mut tags) = (Vec::new(), 0u64);

            let output = loop {
                let (request, mut answer) = match pump.resume() {
                    PumpState::Yielded { request, answer } => (request, answer),
                    PumpState::Complete(output) => break output,
                };

                match request {
                    HandYield::Random(_) => {
                        tags += 1;
                        answer.reply(HandOutput::Random(Ok(tags.to_be_bytes().to_vec())));
                    }
                    HandYield::Net(NetYield::Write(params)) => {
                        written.extend_from_slice(&params.bytes);
                        answer.reply(HandOutput::Net(NetOutput::Write(Ok(()))));
                    }
                    HandYield::Net(NetYield::Read(params)) => {
                        let chunk = reads.pop_front().unwrap_or_default();
                        let spare = answer.spare(params.handle).expect("read buffer full");
                        spare[..chunk.len()].copy_from_slice(chunk);
                        answer.filled(params.handle, chunk.len());
                    }
                    HandYield::Start(id) => {
                        self.bodies.push(format!("{id}:"));
                        answer.reply(HandOutput::Start(Ok(())));
                    }
                    HandYield::Chunk(bytes) => {
                        let chunk = str::from_utf8(&bytes).unwrap();
                        self.bodies.last_mut().unwrap().push_str(chunk);
                        answer.reply(HandOutput::Chunk(match self.full {
                            true => Err(PimError::new(PimErrorCode::Backend, "disk full")),
                            false => Ok(()),
                        }));
                    }
                    HandYield::End(_) => {
                        self.bodies.last_mut().unwrap().push('!');
                        answer.reply(HandOutput::End(Ok(())));
                    }
                    _ => panic!("a sync asks no other request"),
                }
            };

            assert!(reads.is_empty(), "{} reads never asked", reads.len());
            let written = String::from_utf8(written).unwrap();
            let lines = written.split_terminator("\r\n").map(String::from);
            self.lines.extend(lines);
            output
        }
    }

    fn config() -> ImapPimConfig {
        ImapPimConfig {
            transport: ImapSessionTransport::Tcp {
                host: String::from("localhost"),
                port: 143,
            },
            session: ImapSessionOpenOptions::default(),
            sasl: None,
            sort_fallback: None,
        }
    }

    /// A session QRESYNC is on for.
    fn session() -> ImapSession {
        let mut session = ImapSession::new(Handle(0));
        session.capability = vec![Capability::QResync];
        session.qresync = true;
        session
    }

    fn at(instant: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(instant).unwrap().to_utc()
    }

    /// What the caller holds, listed `size` a page.
    struct Store {
        ids: BTreeSet<String>,
        checkpoint: Option<Vec<u8>>,
        scope: PimSyncScope,
        size: usize,
    }

    impl Store {
        /// The UIDs held under a `UIDVALIDITY`.
        fn new(uid_validity: u32, uids: &[u32]) -> Self {
            Self {
                ids: uids.iter().map(ToString::to_string).collect(),
                checkpoint: Some(checkpoint_encode(uid_validity, 5)),
                scope: PimSyncScope::default(),
                size: 2,
            }
        }

        /// Lists INBOX on `session`: the answer and the lines written.
        fn list(
            &self,
            session: &mut ImapSession,
            listing: PimSyncListing<'_>,
            reads: &[&str],
        ) -> (Result<PimSyncListed>, Vec<String>) {
            let params = PimSyncParams {
                domain: PimDomain::Mail,
                collection: "INBOX",
                listing,
                scope: self.scope,
                held: PimSyncHeld {
                    ids: &self.ids,
                    checkpoint: self.checkpoint.as_deref(),
                    coverage: None,
                },
                size: self.size,
            };
            let mut host = Host::default();
            let config = config();
            let listed = host.run(reads, PimSync::enumerate(&config, IO, session, &params));
            (listed, host.lines)
        }
    }

    fn page(listed: Result<PimSyncListed>) -> PimSyncPage {
        match listed.unwrap() {
            PimSyncListed::Page(page) => page,
            other => panic!("expected a page, got {other:?}"),
        }
    }

    fn ids(page: &PimSyncPage) -> Vec<&str> {
        page.items.iter().map(|item| item.id.as_str()).collect()
    }

    const ROUND: PimSyncListing<'static> = PimSyncListing::Round {
        cursor: None,
        band: false,
    };

    const SELECT: &str = "* 3 EXISTS\r\n* OK [UIDVALIDITY 1] v\r\n\
        * OK [HIGHESTMODSEQ 9] m\r\nA1 OK done\r\n";

    const FIELDS: &str = "BODY.PEEK[HEADER.FIELDS (Date From To Cc Bcc Subject Message-ID \
        In-Reply-To Content-Type)]";

    /// The row of a message whose header fields are asked.
    fn header_row(uid: u32) -> String {
        format!(
            "* {uid} FETCH (UID {uid} FLAGS (\\Seen) RFC822.SIZE 90 BODY[HEADER.FIELDS (Date)] \
            {{14}}\r\nSubject: x\r\n\r\n)\r\n"
        )
    }

    /// The first page selects, searches and reads; the next one searches the
    /// arrivals alone, the session keeping the UIDs left.
    #[test]
    fn a_round_lists_newest_first_and_closes_on_the_arrivals() {
        let mut session = session();
        let store = Store::new(1, &[1]);
        let rows = format!("{}{}A3 OK done\r\n", header_row(3), header_row(2));
        let reads = [SELECT, "* SEARCH 1 2 3\r\nA2 OK done\r\n", &rows];
        let (listed, lines) = store.list(&mut session, ROUND, &reads);

        let first = page(listed);
        assert_eq!(["2", "3"], ids(&first)[..]);
        assert_eq!(Some(checkpoint_encode(1, 9)), first.checkpoint);
        assert!(first.round && first.enumerated.is_none());
        let PimSyncContent::Header { bytes, size, .. } = &first.items[0].content else {
            panic!("a message not held comes with its header");
        };
        assert_eq!(b"Subject: x\r\n\r\n", &bytes[..]);
        assert_eq!(Some(90), *size);
        assert_eq!("A2 UID SEARCH ALL", lines[1]);
        let fetch = format!("A3 UID FETCH 2:3 (UID FLAGS RFC822.SIZE {FIELDS})");
        assert_eq!(fetch, lines[2].replace("3,2", "2:3"));

        let cursor = first.cursor.unwrap();
        let next = PimSyncListing::Round {
            cursor: Some(&cursor),
            band: false,
        };
        let flags = "* 1 FETCH (UID 1 FLAGS ())\r\nA3 OK done\r\n";
        let rows = format!("{}A4 OK done\r\n", header_row(4));
        let reads = [SELECT, "* SEARCH 4\r\nA2 OK done\r\n", flags, &rows];
        let (listed, lines) = store.list(&mut session, next, &reads);

        let last = page(listed);
        assert_eq!(["1", "4"], ids(&last)[..]);
        assert_eq!((None, None), (last.cursor, last.checkpoint));
        assert_eq!(PimSyncContent::Bare, last.items[0].content);
        assert_eq!("A2 UID SEARCH UID 4:*", lines[1]);
        assert_eq!("A3 UID FETCH 1 (UID FLAGS)", lines[2]);
    }

    /// A cursor with no UIDs kept, after a new session, searches below it.
    #[test]
    fn a_round_resumed_on_another_session_searches_what_is_left() {
        let cursor = cursor_encode(Cursor {
            uid_validity: 1,
            lowest: 2,
            top: 3,
        });
        let next = PimSyncListing::Round {
            cursor: Some(&cursor),
            band: true,
        };
        let flags = "* 1 FETCH (UID 1 FLAGS ())\r\nA4 OK done\r\n";
        let found = [
            "* SEARCH 1\r\nA2 OK done\r\n",
            "* SEARCH 3\r\nA3 OK done\r\n",
        ];
        let reads = [SELECT, found[0], found[1], flags];
        let (listed, lines) = Store::new(1, &[1]).list(&mut session(), next, &reads);

        assert_eq!(["1"], ids(&page(listed))[..]);
        assert_eq!("A2 UID SEARCH UID 1", lines[1]);
        assert_eq!("A3 UID SEARCH UID 4:*", lines[2]);
    }

    /// The search reaches a day further on each side, then the messages with
    /// no date, and the last page names every UID: a delete is found.
    #[test]
    fn a_scope_narrows_the_search_and_names_every_uid() {
        let mut store = Store::new(1, &[1, 2]);
        store.scope = PimSyncScope {
            since: Some(at("2026-10-01T00:00:00Z")),
            until: Some(at("2026-10-01T23:30:00+02:00")),
        };
        let refused = "A3 NO [UNAVAILABLE] Unexpected exception\r\n";
        let flags = "* 1 FETCH (UID 2 FLAGS ())\r\nA4 OK done\r\n";
        let found = [
            "* SEARCH 2\r\nA2 OK done\r\n",
            "* SEARCH 1 2\r\nA5 OK done\r\n",
        ];
        let mut session = session();
        let reads = [SELECT, found[0], refused, flags, found[1]];
        let (listed, lines) = store.list(&mut session, ROUND, &reads);

        let page = page(listed);
        assert!(page.narrowed);
        assert_eq!(["2"], ids(&page)[..]);
        assert_eq!(Some(vec!["1".into(), "2".into()]), page.enumerated);
        assert_eq!(
            "A2 UID SEARCH SENTSINCE 30-Sep-2026 SENTBEFORE 03-Oct-2026",
            lines[1].replace('"', "")
        );
        assert_eq!("A3 UID SEARCH NOT HEADER Date \"\"", lines[2]);
        assert_eq!("A5 UID SEARCH ALL", lines[4]);
        assert!(session.sync.undated_refused, "it is asked once a session");
    }

    /// A connection lost on the search of the undated fails the round.
    #[test]
    fn a_lost_connection_fails_a_round() {
        let mut store = Store::new(1, &[]);
        store.scope.since = Some(at("2026-10-01T00:00:00Z"));
        let mut session = session();
        let reads = [SELECT, "* SEARCH 2\r\nA2 OK done\r\n", ""];
        let (listed, _) = store.list(&mut session, ROUND, &reads);

        let err = listed.unwrap_err();
        assert!(matches!(err.code, PimErrorCode::Disconnected), "{err:?}");
        assert!(session.is_lost());
        assert!(
            err.origin
                .unwrap()
                .downcast_ref::<ImapClientError>()
                .is_some()
        );
    }

    /// What vanished is told of the ids held alone, however wide the range.
    #[test]
    fn a_delta_tells_the_changes_and_the_ids_gone() {
        let select = "* 3 EXISTS\r\n* OK [UIDVALIDITY 1] v\r\n* OK [HIGHESTMODSEQ 12] m\r\n\
            * VANISHED (EARLIER) 5:4294967295\r\n\
            * 1 FETCH (UID 1 FLAGS (\\Flagged) MODSEQ (11))\r\n\
            * 2 FETCH (UID 4 FLAGS () MODSEQ (12))\r\nA1 OK done\r\n";
        let rows = format!("{}A2 OK done\r\n", header_row(4));
        let store = Store::new(1, &[1, 6, 9]);
        let checkpoint = checkpoint_encode(1, 5);
        let delta = PimSyncListing::Delta(&checkpoint);
        let (listed, lines) = store.list(&mut session(), delta, &[select, &rows]);

        let page = page(listed);
        assert!(!page.round);
        assert_eq!(["1", "4"], ids(&page)[..]);
        assert_eq!(PimSyncContent::Bare, page.items[0].content);
        assert_ne!(PimSyncContent::Bare, page.items[1].content);
        assert_eq!(["6", "9"], page.gone[..]);
        assert_eq!(Some(checkpoint_encode(1, 12)), page.checkpoint);
        assert_eq!("A1 SELECT INBOX (QRESYNC (1 5))", lines[0]);
    }

    /// A change that does not decode is left to the next delta.
    ///
    /// Taken in part, message 1 lost its flags, the checkpoint past them.
    /// A line telling of no message holds nothing back.
    #[test]
    fn a_delta_read_in_part_gives_no_checkpoint() {
        let moved = Some(checkpoint_encode(1, 12));
        let lines: [(&str, &[&str], _); 6] = [
            ("* 1 FETCH (UID 1 FLAGS (a]b) MODSEQ (11))", &["2"], None),
            ("* 1 FETCH (UID x FLAGS () MODSEQ (11))", &["2"], None),
            ("* 1 FETCH (UID 1 FLAGS ()", &["2"], None),
            ("* VANISHED (EARLIER) 1:x", &["2"], None),
            ("* FLAGS (a]b)", &["2"], moved.clone()),
            ("* 1 FETCH (UID 1 FLAGS () MODSEQ (x))", &["1", "2"], moved),
        ];

        for (line, listed, checkpoint) in lines {
            let select = format!(
                "* 3 EXISTS\r\n* OK [UIDVALIDITY 1] v\r\n* OK [HIGHESTMODSEQ 12] m\r\n\
                {line}\r\n* 2 FETCH (UID 2 FLAGS (\\Flagged) MODSEQ (12))\r\nA1 OK done\r\n"
            );
            let position = checkpoint_encode(1, 5);
            let delta = PimSyncListing::Delta(&position);
            let store = Store::new(1, &[1, 2]);
            let (answer, _) = store.list(&mut session(), delta, &[&select]);

            let page = page(answer);
            assert_eq!(listed, &ids(&page)[..], "{line}");
            assert!(page.gone.is_empty(), "{line}");
            assert_eq!(checkpoint, page.checkpoint, "{line}");
        }
    }

    /// Without QRESYNC a delta is a round, and a delta head is none.
    #[test]
    fn a_delta_needs_qresync_and_a_modseq() {
        let (on, off) = (checkpoint_encode(1, 5), checkpoint_encode(1, 0));
        let reads = ["* 0 EXISTS\r\n* OK [UIDVALIDITY 1] v\r\nA1 OK done\r\n"];
        let store = Store::new(1, &[]);

        for (qresync, checkpoint) in [(false, &on), (true, &off)] {
            let mut session = session();
            session.qresync = qresync;
            let delta = PimSyncListing::Delta(checkpoint);
            let (listed, lines) = store.list(&mut session, delta, &reads);
            assert!(page(listed).round);
            assert_eq!(["A1 SELECT INBOX"], lines[..], "an empty mailbox stated so");

            let head = PimSyncListing::Head(PimSyncHead::Delta(checkpoint));
            let (listed, lines) = store.list(&mut session, head, &[]);
            assert!(matches!(listed, Ok(PimSyncListed::NoHead)));
            assert!(lines.is_empty());
        }
    }

    /// A `UIDVALIDITY` that moved voids every id held, on every listing; one
    /// the caller already made its own only restarts the round.
    #[test]
    fn a_moved_uidvalidity_renumbers_on_every_listing() {
        let moved = "* 1 EXISTS\r\n* OK [UIDVALIDITY 2] v\r\nA1 OK done\r\n";
        let checkpoint = checkpoint_encode(1, 5);
        let cursor = cursor_encode(Cursor {
            uid_validity: 1,
            lowest: 3,
            top: 5,
        });
        let resumed = PimSyncListing::Round {
            cursor: Some(&cursor),
            band: false,
        };
        let listings = [
            PimSyncListing::Delta(&checkpoint),
            PimSyncListing::Head(PimSyncHead::Delta(&checkpoint)),
            PimSyncListing::Head(PimSyncHead::Band(at("2026-10-13T09:30:00Z"))),
            ROUND,
            resumed,
        ];

        for listing in listings {
            let (listed, _) = Store::new(1, &[1]).list(&mut session(), listing, &[moved]);
            let listed = listed.unwrap();
            assert!(matches!(listed, PimSyncListed::Renumbered), "{listing:?}");
        }

        let (listed, _) = Store::new(2, &[1]).list(&mut session(), resumed, &[moved]);
        assert!(matches!(listed, Ok(PimSyncListed::CursorRejected)));
    }

    /// The band reads the messages from two days before its instant.
    #[test]
    fn a_band_head_reaches_two_days_back() {
        let head = PimSyncHead::Band(at("2026-10-13T09:30:00Z"));
        let flags = "* 1 FETCH (UID 1 FLAGS ())\r\nA3 OK done\r\n";
        let reads = [SELECT, "* SEARCH 1\r\nA2 OK done\r\n", flags];
        let store = Store::new(1, &[1]);
        let (listed, lines) = store.list(&mut session(), PimSyncListing::Head(head), &reads);

        let page = page(listed);
        assert_eq!((false, None), (page.round, page.checkpoint));
        assert_eq!("A2 UID SEARCH SINCE 11-Oct-2026", lines[1].replace('"', ""));
    }

    /// Read without the row, the page would tell its message gone.
    #[test]
    fn a_row_that_does_not_decode_fails_the_page() {
        let rows = "* 1 FETCH (UID 1 FLAGS ())\r\n* 2 FETCH (UID 2 FLAGS (a]b))\r\n\
            A3 OK done\r\n";
        let reads = [SELECT, "* SEARCH 1 2\r\nA2 OK done\r\n", rows];
        let (listed, _) = Store::new(1, &[1, 2]).list(&mut session(), ROUND, &reads);
        let err = listed.unwrap_err();
        assert!(err.text.contains("do not decode"), "{err:?}");
    }

    /// A `SELECT` stating no `EXISTS` is searched, never read as empty.
    #[test]
    fn a_select_without_exists_is_searched() {
        let select = "* OK [UIDVALIDITY 1] v\r\nA1 OK done\r\n";
        let flags = "* 1 FETCH (UID 1 FLAGS ())\r\nA3 OK done\r\n";
        let reads = [select, "* SEARCH 1\r\nA2 OK done\r\n", flags];
        let (listed, _) = Store::new(1, &[1]).list(&mut session(), ROUND, &reads);
        assert_eq!(["1"], ids(&page(listed))[..]);
    }

    #[test]
    fn the_checkpoint_and_the_cursor_refuse_other_bytes() {
        let bytes = checkpoint_encode(1_774_329_954, 5035);
        assert_eq!(Some((1_774_329_954, 5035)), checkpoint_decode(&bytes));
        assert_eq!(None, checkpoint_decode(&[]));
        assert_eq!(None, checkpoint_decode(&[0; 8]));

        let cursor = Cursor {
            uid_validity: 7,
            lowest: 501,
            top: 1_100,
        };
        let bytes = cursor_encode(cursor);
        assert_eq!(Some(cursor), cursor_decode(&bytes));
        let old = Cursor { top: 0, ..cursor };
        assert_eq!(Some(old), cursor_decode(&bytes[..8]));
        assert_eq!(None, cursor_decode(&[0; 5]));
        assert_eq!(None, cursor_decode(&[0; 16]));
    }

    /// Fetches bodies of INBOX into `host`.
    fn fetch(
        host: &mut Host,
        session: &mut ImapSession,
        ids: &[&str],
        reads: &[&str],
    ) -> Result<Vec<String>> {
        let params = PimSyncFetchParams {
            domain: PimDomain::Mail,
            collection: "INBOX",
            ids,
        };
        host.run(reads, PimSync::fetch(&config(), IO, session, &params))
    }

    /// The mailbox is selected once for a run of fetches.
    #[test]
    fn bodies_come_in_one_command_and_the_ids_gone_are_told() {
        let (mut host, mut session) = (Host::default(), session());
        let bodies = "* 1 FETCH (UID 1 BODY[] {5}\r\nhello)\r\n\
            * 2 FETCH (UID 2 BODY[] {0}\r\n)\r\nA2 OK done\r\n";
        let gone = fetch(&mut host, &mut session, &["1", "2", "3"], &[SELECT, bodies]);
        assert_eq!(["3"], gone.unwrap()[..]);
        assert_eq!(["1:hello!", "2:!"], host.bodies[..]);
        assert_eq!(
            "A2 UID FETCH 1:3 (UID BODY.PEEK[])",
            host.lines[1].replace("1,2,3", "1:3")
        );

        let mut host = Host::default();
        let alone = "* 1 FETCH (BODY[] {2}\r\nhi UID 1)\r\nA1 OK done\r\n";
        let gone = fetch(&mut host, &mut session, &["1"], &[alone]);
        assert!(gone.unwrap().is_empty());
        assert_eq!(["1:hi!"], host.bodies[..]);
        assert_eq!(["A1 UID FETCH 1 BODY.PEEK[]"], host.lines[..]);
    }

    /// A server answering a message gone with an empty body, or nothing.
    #[test]
    fn a_message_alone_with_no_body_is_gone() {
        for reads in [
            "* 1 FETCH (BODY[] {0}\r\n)\r\nA1 OK done\r\n",
            "A1 OK done\r\n",
        ] {
            let (mut host, mut session) = (Host::default(), session());
            session.selected = Some(String::from("INBOX"));
            let gone = fetch(&mut host, &mut session, &["1"], &[reads]);
            assert_eq!(["1"], gone.unwrap()[..]);
            assert!(host.bodies.is_empty());
        }
    }

    /// The storage's own failure comes back, the stream left mid-response.
    #[test]
    fn a_storage_failure_loses_the_session() {
        let mut session = session();
        let mut host = Host {
            full: true,
            ..Default::default()
        };
        let body = "* 1 FETCH (UID 1 BODY[] {5}\r\nhello)\r\nA2 OK done\r\n";
        let err = fetch(&mut host, &mut session, &["1"], &[SELECT, body]).unwrap_err();
        assert_eq!("disk full", err.text);
        assert!(session.is_lost());
    }

    /// A refused fetch was answered whole, a body named by no UID was not.
    #[test]
    fn a_fetch_failing_mid_response_loses_the_session() {
        let ids = ["1", "2"];
        for (answer, lost) in [
            ("A1 NO [UNAVAILABLE] busy\r\n", false),
            (
                "* 1 FETCH (BODY[] {5}\r\nhello UID 1)\r\nA1 OK done\r\n",
                true,
            ),
        ] {
            let mut session = session();
            session.selected = Some(String::from("INBOX"));
            let fetched = fetch(&mut Host::default(), &mut session, &ids, &[answer]);
            assert!(fetched.is_err());
            assert_eq!(lost, session.is_lost(), "{answer}");
        }
    }

    #[test]
    fn a_calendar_is_no_mailbox() {
        let params = PimSyncFetchParams {
            domain: PimDomain::Calendar,
            collection: "INBOX",
            ids: &["1"],
        };
        let mut session = session();
        let fetched =
            Host::default().run(&[], PimSync::fetch(&config(), IO, &mut session, &params));
        let err = fetched.unwrap_err();
        assert!(matches!(err.code, PimErrorCode::Unsupported));
    }
}
