//! IMAP SORT coroutine ([`imap_message_sort`]) with a client-side
//! fallback.
//!
//! Runs the RFC 5256 SORT command, or, when the server lacks the SORT
//! extension (or the caller opts out via `fallback`), falls back to
//! SEARCH + FETCH + a local sort. Both paths return the same
//! `Vec<NonZeroU32>`.
//!
//! The local sort follows RFC 5256: subjects compare by their base
//! subject, addresses by the first address's `addr-mailbox`, strings
//! under `i;ascii-casemap`, and ties keep the sequence order. The RFC
//! 5957 display keys are not sorted on.
//!
//! # Example
//!
//! Every coroutine runs the same way: a pump over the [`Imap`]
//! vocabulary, its host answering tags, reads and writes.
//!
//! [`Imap`]: crate::coroutine::Imap
//!
//! ```rust,no_run
//! use std::{
//!     io::{Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//! };
//!
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc5256::sort::{ImapMessageSortOptions, imap_message_sort},
//!     types::{
//!         core::{TagGenerator, Vec1},
//!         extensions::sort::{SortCriterion, SortKey},
//!         search::SearchKey,
//!     },
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let sort_criteria = Vec1::from(SortCriterion {
//!     reverse: true,
//!     key: SortKey::Date,
//! });
//! let search_criteria = Vec1::from(SearchKey::All);
//! let opts = ImapMessageSortOptions::default();
//! let io = Io::<Imap>::new();
//! let sort = imap_message_sort(
//!     io,
//!     Handle(0),
//!     sort_criteria,
//!     search_criteria,
//!     opts,
//! );
//! let coroutine = pin!(sort);
//! let buffer = ReadBuffer::new(4096, 1024 * 1024);
//! let mut pump = Pump::<Imap, _, _>::new(coroutine, buffer);
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded {
//!             request,
//!             mut answer,
//!         } => match request {
//!             ImapYield::Tag(()) => {
//!                 answer.reply(ImapOutput::Tag(tags.generate()))
//!             }
//!             ImapYield::Net(NetYield::Write((_, bytes))) => {
//!                 stream.write_all(&bytes).unwrap();
//!                 answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
//!             }
//!             ImapYield::Net(NetYield::Read((handle, _))) => {
//!                 let n =
//!                     stream.read(answer.spare(handle).unwrap()).unwrap();
//!                 answer.filled(handle, n);
//!             }
//!             _ => unreachable!("SORT only asks tags, reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use core::{cmp::Ordering, error::Error, fmt, num::NonZeroU32, str::from_utf8};

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec::Vec,
};

use chrono::{DateTime, FixedOffset};
use imap_codec::imap_types::{
    command::CommandBody,
    core::{Charset, Vec1},
    envelope::Address,
    extensions::sort::{SortCriterion, SortKey},
    fetch::{MacroOrMessageDataItemNames, MessageDataItem, MessageDataItemName},
    response::Data,
    search::SearchKey,
    sequence::SequenceSet,
};
use io_free::{io::Io, net::Handle};
use log::trace;
use mime::codec::rfc2047;

use crate::{
    coroutine::ImapIo,
    rfc3501::{
        fetch::{ImapMessageFetchError, ImapMessageFetchOptions, imap_message_fetch, uid_of},
        search::{ImapMessageSearchOptions, imap_message_search},
    },
    send::{ImapCommandError, ImapCommandOutput, ImapStatusError, imap_send_ok},
};

/// FETCH chunk size for the fallback, matching the legacy imap-client.
const MAX_CHUNK: usize = 255;

/// Failure causes during the IMAP SORT flow.
#[derive(Clone, Debug)]
pub enum ImapMessageSortError {
    /// The SORT command failed.
    Command(ImapCommandError),
    /// The server returned OK without any SORT data.
    MissingData,
    /// A chunk of searched ids could not form a valid sequence set.
    InvalidSequenceSet,
    /// The SEARCH step of the fallback failed.
    Search(ImapCommandError),
    /// The FETCH step of the fallback failed.
    Fetch(ImapMessageFetchError),
}

impl fmt::Display for ImapMessageSortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::MissingData => f.write_str("IMAP SORT failed: server did not return any data"),
            Self::InvalidSequenceSet => {
                f.write_str("IMAP SORT failed: could not build the fetch sequence set")
            }
            Self::Search(err) => fmt::Display::fmt(err, f),
            Self::Fetch(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for ImapMessageSortError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) | Self::Search(err) => err.source(),
            Self::Fetch(err) => err.source(),
            Self::MissingData | Self::InvalidSequenceSet => None,
        }
    }
}

/// The failure of the SORT command itself: the SEARCH of the fallback
/// fails with the same type, and is mapped to `Search` by name.
impl From<ImapCommandError> for ImapMessageSortError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

impl From<ImapMessageFetchError> for ImapMessageSortError {
    fn from(err: ImapMessageFetchError) -> Self {
        Self::Fetch(err)
    }
}

impl ImapMessageSortError {
    /// The status of the NO or BAD that refused the SORT, or the SEARCH
    /// or FETCH of its fallback.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Command(err) | Self::Search(err) => err.status(),
            Self::Fetch(err) => err.status(),
            Self::MissingData | Self::InvalidSequenceSet => None,
        }
    }

    /// Whether the server closed the session with BYE, on the SORT or on
    /// the SEARCH or FETCH of its fallback.
    pub(crate) fn is_bye(&self) -> bool {
        match self {
            Self::Command(err) | Self::Search(err) => err.is_bye(),
            Self::Fetch(err) => err.is_bye(),
            Self::MissingData | Self::InvalidSequenceSet => false,
        }
    }
}

/// Options for [`imap_message_sort`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMessageSortOptions {
    /// When `true`, sort UIDs; returned ids are UIDs.
    pub uid: bool,
    /// When `true`, skip the SORT command and sort client-side via
    /// SEARCH + FETCH; defaults to using the server SORT.
    ///
    /// The consumer sets this from a SORT capability check (or by
    /// choice).
    pub fallback: bool,
}

/// Sorts the messages matching `search_criteria` by `sort_criteria`,
/// server-side or locally.
///
/// With `opts.fallback` unset it sends a plain server `SORT`. Set, it
/// SEARCHes the candidates, FETCHes the sort keys in chunks of 255 ids,
/// and sorts locally, returning the same `Vec<NonZeroU32>` either way,
/// and the alerts, skipped responses and FETCH responses recovered in
/// part of every command it sent. `opts.uid` selects the UID variant of
/// every command involved.
pub async fn imap_message_sort<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sort_criteria: Vec1<SortCriterion>,
    search_criteria: Vec1<SearchKey<'_>>,
    opts: ImapMessageSortOptions,
) -> Result<ImapCommandOutput<Vec<NonZeroU32>>, ImapMessageSortError> {
    if opts.fallback {
        trace!("using IMAP SORT fallback");
        return sort_locally(io, handle, sort_criteria, search_criteria, opts.uid).await;
    }

    let body = CommandBody::Sort {
        sort_criteria,
        charset: Charset::try_from("UTF-8").expect("UTF-8 is a valid charset"),
        search_criteria,
        uid: opts.uid,
    };

    trace!("send IMAP command {body:?}");

    let mut out = imap_send_ok(io, handle, body).await?;

    let ids = out.data.drain(..).fold(None, |ids, data| match data {
        Data::Sort(found, _) => Some(found),
        _ => ids,
    });

    let ids = ids.ok_or(ImapMessageSortError::MissingData)?;
    Ok(out.output(ids))
}

/// The client-side SORT: a SEARCH, the FETCH of the sort keys, a local
/// sort; its output adds up those of every command.
async fn sort_locally<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sort_criteria: Vec1<SortCriterion>,
    search_criteria: Vec1<SearchKey<'_>>,
    uid: bool,
) -> Result<ImapCommandOutput<Vec<NonZeroU32>>, ImapMessageSortError> {
    let opts = ImapMessageSearchOptions { uid };
    let searched = imap_message_search(io, handle, search_criteria, opts).await;
    let search = searched.map_err(ImapMessageSortError::Search)?;

    let mut output = ImapCommandOutput {
        data: Vec::new(),
        alerts: search.alerts,
        skipped: search.skipped,
        partial: search.partial,
    };

    if search.data.is_empty() {
        return Ok(output);
    }

    let items = fetch_items(&sort_criteria, uid);
    let mut fetched = BTreeMap::new();

    for chunk in search.data.chunks(MAX_CHUNK) {
        let sequence_set = SequenceSet::try_from(chunk.to_vec())
            .map_err(|_| ImapMessageSortError::InvalidSequenceSet)?;
        let items = MacroOrMessageDataItemNames::MessageDataItemNames(items.clone());
        let opts = ImapMessageFetchOptions {
            uid,
            ..Default::default()
        };

        let fetch = imap_message_fetch(io, handle, sequence_set, items, opts).await?;
        join(&mut fetched, fetch.data, uid);
        output.alerts.extend(fetch.alerts);
        output.skipped.extend(fetch.skipped);
        output.partial.extend(fetch.partial);
    }

    let searched = search.data.into_iter().collect();
    output.data = local_sort(fetched, &sort_criteria, uid, &searched);
    Ok(output)
}

/// Adds the messages one chunk fetched to `fetched`: by their UID in UID
/// mode, so a chunk whose reply renumbered the mailbox (an EXPUNGE or a
/// VANISHED during its `UID FETCH`) takes no message of another chunk's
/// place, by their sequence number otherwise. A message read without
/// its UID in UID mode is left out, having no id to return. A message
/// two chunks read, as a server may add the FETCH of any message (RFC
/// 3501 §7.4.2), keeps the items of both.
fn join(
    fetched: &mut BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>,
    chunk: BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>,
    uid: bool,
) {
    for (seq, items) in chunk {
        let id = if uid { uid_of(&items) } else { Some(seq) };

        let Some(id) = id else {
            continue;
        };

        match fetched.remove(&id) {
            Some(known) => {
                let mut known = known.into_inner();
                known.extend(items);
                fetched.insert(id, Vec1::unvalidated(known));
            }
            None => {
                fetched.insert(id, items);
            }
        }
    }
}

/// Sorts the fetched messages locally and returns their ids in order.
///
/// Messages equal on every criterion keep their sequence order, the
/// implicit last criterion of RFC 5256 section 3, which `REVERSE` does
/// not flip: the map iterates by sequence number, or by UID in UID mode,
/// UIDs growing with sequence numbers, and the sort is stable.
///
/// Only the `searched` ids are returned: a server may add the FETCH of a
/// message the search did not match (RFC 3501 §7.4.2).
fn local_sort(
    fetched: BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>,
    criteria: &Vec1<SortCriterion>,
    uid: bool,
    searched: &BTreeSet<NonZeroU32>,
) -> Vec<NonZeroU32> {
    let mut entries: Vec<(Option<NonZeroU32>, Vec<SortValue>)> = fetched
        .into_iter()
        .map(|(seq, items)| {
            let id = if uid {
                items.as_ref().iter().find_map(|item| match item {
                    MessageDataItem::Uid(uid) => Some(*uid),
                    _ => None,
                })
            } else {
                Some(seq)
            };
            let values = criteria
                .as_ref()
                .iter()
                .map(|criterion| sort_value(&criterion.key, &items))
                .collect();
            (id, values)
        })
        .collect();

    entries.sort_by(|(_, a), (_, b)| {
        for ((criterion, a), b) in criteria.as_ref().iter().zip(a).zip(b) {
            let cmp = if criterion.reverse {
                b.cmp(a)
            } else {
                a.cmp(b)
            };

            if cmp.is_ne() {
                return cmp;
            }
        }

        Ordering::Equal
    });

    let ids = entries.into_iter().filter_map(|(id, _)| id);

    ids.filter(|id| searched.contains(id)).collect()
}

/// The FETCH items needed to sort by `sort_criteria` locally.
///
/// Display keys have no comparable data and are skipped; Date also
/// fetches the internal date it falls back to; UID is added in UID mode
/// to recover the sorted ids. A FETCH needs at least one item, so a sort
/// by display keys alone fetches the size, keeping the sequence order.
fn fetch_items(
    sort_criteria: &Vec1<SortCriterion>,
    uid: bool,
) -> Vec<MessageDataItemName<'static>> {
    let mut items: Vec<MessageDataItemName<'static>> = Vec::new();

    for criterion in sort_criteria.as_ref() {
        let needed: &[MessageDataItemName<'static>] = match &criterion.key {
            SortKey::Arrival => &[MessageDataItemName::InternalDate],
            SortKey::Size => &[MessageDataItemName::Rfc822Size],
            SortKey::Date => &[
                MessageDataItemName::Envelope,
                MessageDataItemName::InternalDate,
            ],
            SortKey::Cc | SortKey::From | SortKey::Subject | SortKey::To => {
                &[MessageDataItemName::Envelope]
            }
            SortKey::DisplayFrom | SortKey::DisplayTo => &[],
        };

        for item in needed {
            if !items.contains(item) {
                items.push(item.clone());
            }
        }
    }

    if uid && !items.contains(&MessageDataItemName::Uid) {
        items.push(MessageDataItemName::Uid);
    }

    if items.is_empty() {
        items.push(MessageDataItemName::Rfc822Size);
    }

    items
}

/// The value one sort key reads off a fetched message.
///
/// One criterion always yields the same variant, so the derived order
/// compares like with like; `None` sorts before any value.
#[derive(Debug, Eq, Ord, PartialEq, PartialOrd)]
enum SortValue {
    Instant(Option<DateTime<FixedOffset>>),
    Size(Option<u32>),
    Text(Vec<u8>),
    Unsorted,
}

/// Reads the value of `key` off a fetched message (RFC 5256 section 3).
///
/// Strings compare under `i;ascii-casemap`, the default collation; a
/// missing string is empty. The RFC 5957 display keys are not sorted on.
fn sort_value(key: &SortKey, items: &Vec1<MessageDataItem<'static>>) -> SortValue {
    let internal_date = || {
        items.as_ref().iter().find_map(|item| match item {
            MessageDataItem::InternalDate(date) => Some(*date.as_ref()),
            _ => None,
        })
    };
    let envelope = || {
        items.as_ref().iter().find_map(|item| match item {
            MessageDataItem::Envelope(envelope) => Some(envelope),
            _ => None,
        })
    };

    match key {
        SortKey::Arrival => SortValue::Instant(internal_date()),
        SortKey::Size => SortValue::Size(items.as_ref().iter().find_map(|item| match item {
            MessageDataItem::Rfc822Size(size) => Some(*size),
            _ => None,
        })),
        SortKey::Date => {
            let date = envelope().and_then(|envelope| envelope.date.0.as_ref());
            let date = date_sort_key(date.map(AsRef::as_ref));
            SortValue::Instant(date.or_else(internal_date))
        }
        SortKey::Subject => {
            let subject = envelope().and_then(|envelope| envelope.subject.0.as_ref());
            let subject = subject.map(AsRef::as_ref).unwrap_or_default();
            SortValue::Text(base_subject(subject).into_bytes().to_ascii_uppercase())
        }
        SortKey::From => SortValue::Text(addr_mailbox(envelope().map(|e| &e.from))),
        SortKey::To => SortValue::Text(addr_mailbox(envelope().map(|e| &e.to))),
        SortKey::Cc => SortValue::Text(addr_mailbox(envelope().map(|e| &e.cc))),
        SortKey::DisplayFrom | SortKey::DisplayTo => SortValue::Unsorted,
    }
}

/// The `addr-mailbox` of the first address of a list, uppercased.
///
/// Group markers carry no host and are skipped (RFC 3501 section 7.4.2).
fn addr_mailbox(addresses: Option<&Vec<Address<'static>>>) -> Vec<u8> {
    let first = addresses
        .into_iter()
        .flatten()
        .find(|address| address.host.0.is_some());
    let mailbox = first.and_then(|address| address.mailbox.0.as_ref());

    mailbox
        .map(|mailbox| AsRef::<[u8]>::as_ref(mailbox).to_ascii_uppercase())
        .unwrap_or_default()
}

/// Parses a raw `Date:` header (RFC 5322 / 2822) into a comparable
/// instant, so `SortKey::Date` orders chronologically rather than by the
/// header's leading weekday. The ENVELOPE date arrives as bytes; a
/// non-UTF-8, unparsable, or absent header yields `None`.
///
/// The day-of-week is informational (RFC 5322 section 3.3) and skipped,
/// chrono rejecting a wrong one.
fn date_sort_key(raw: Option<&[u8]>) -> Option<DateTime<FixedOffset>> {
    let raw = from_utf8(raw?).ok()?.trim_start();

    let date = match raw.as_bytes() {
        &[d, a, y, b',', ..] if [d, a, y].iter().all(u8::is_ascii_alphabetic) => &raw[4..],
        _ => raw,
    };

    DateTime::parse_from_rfc2822(date).ok()
}

/// Extracts the base subject of a raw subject (RFC 5256 section 2.1).
///
/// Encoded words are decoded, blanks collapsed to one space, then the
/// reply and forward leaders, the `(fwd)` trailers, the leading
/// `[blob]`s and the `[fwd: ...]` wrapper are stripped until none is
/// left: each round strips the trailers (step 2), the leaders, then the
/// blobs leaving a non-empty base (steps 3 to 5), then the wrapper (step
/// 6). The blobs go in one pass, a leader search per blob being
/// quadratic.
fn base_subject(raw: &[u8]) -> String {
    let decoded = rfc2047::decode_text(raw);
    let mut text = String::with_capacity(decoded.len());

    for c in decoded.chars() {
        let c = if matches!(c, '\t' | '\r' | '\n') {
            ' '
        } else {
            c
        };

        if c != ' ' || !text.ends_with(' ') {
            text.push(c);
        }
    }

    let mut subject = text.as_str();

    loop {
        loop {
            let bytes = subject.as_bytes();

            if let Some(rest) = subject.strip_suffix(' ') {
                subject = rest;
            } else if bytes.len() >= 5 && bytes[bytes.len() - 5..].eq_ignore_ascii_case(b"(fwd)") {
                subject = &subject[..subject.len() - 5];
            } else {
                break;
            }
        }

        loop {
            if let Some(rest) = subject.strip_prefix(' ') {
                subject = rest;
            } else if let Some(rest) = strip_leader(subject) {
                subject = rest;
            } else {
                while let Some(rest) = strip_blob(subject)
                    && !rest.is_empty()
                {
                    subject = rest;
                }

                break;
            }
        }

        let bytes = subject.as_bytes();

        if bytes.len() >= 6 && bytes[..5].eq_ignore_ascii_case(b"[fwd:") && bytes.ends_with(b"]") {
            subject = &subject[5..subject.len() - 1];
        } else {
            break;
        }
    }

    String::from(subject)
}

/// Strips one `subj-leader` but its WSP form: `*subj-blob subj-refwd`.
fn strip_leader(mut subject: &str) -> Option<&str> {
    while let Some(rest) = strip_blob(subject) {
        subject = rest;
    }

    let bytes = subject.as_bytes();
    let prefix = if bytes.len() >= 3 && bytes[..3].eq_ignore_ascii_case(b"fwd") {
        3
    } else if bytes.len() >= 2
        && (bytes[..2].eq_ignore_ascii_case(b"fw") || bytes[..2].eq_ignore_ascii_case(b"re"))
    {
        2
    } else {
        return None;
    };

    subject = subject[prefix..].trim_start_matches(' ');

    if let Some(rest) = strip_blob(subject) {
        subject = rest;
    }

    subject.strip_prefix(':')
}

/// Strips one `subj-blob`: a bracketed run and the blanks after it.
///
/// Any character but a bracket is taken inside, as Dovecot does, rather
/// than the ASCII the ABNF lists, so a tag in another script is a blob.
fn strip_blob(subject: &str) -> Option<&str> {
    #[cfg(test)]
    tests::STRIP_BLOB_CALLS.set(tests::STRIP_BLOB_CALLS.get() + 1);

    let rest = subject.strip_prefix('[')?;
    let end = rest.find(['[', ']'])?;

    if rest.as_bytes()[end] != b']' {
        return None;
    }

    Some(rest[end + 1..].trim_start_matches(' '))
}

#[cfg(test)]
mod tests {
    extern crate std;

    use core::{cell::Cell, str};

    use alloc::{format, string::ToString, vec, vec::Vec};

    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc5256::sort::*,
        send::ImapCommandFailure,
    };

    std::thread_local! {
        /// Calls to `strip_blob` made by the current test.
        pub(crate) static STRIP_BLOB_CALLS: Cell<usize> = const { Cell::new(0) };
    }

    type SortOutput = ImapCommandOutput<Vec<NonZeroU32>>;

    fn arrival(reverse: bool) -> Vec1<SortCriterion> {
        Vec1::from(SortCriterion {
            reverse,
            key: SortKey::Arrival,
        })
    }

    fn sort(
        sort_criteria: Vec1<SortCriterion>,
        opts: ImapMessageSortOptions,
        steps: &[Step<'_>],
    ) -> Result<SortOutput, ImapMessageSortError> {
        let search_criteria = Vec1::from(SearchKey::All);
        let io = Io::<Imap>::new();
        let sort = imap_message_sort(io, HANDLE, sort_criteria, search_criteria, opts);
        script(sort, steps)
    }

    /// The fallback in UID mode, by arrival.
    fn fallback(reverse: bool, steps: &[Step<'_>]) -> Result<SortOutput, ImapMessageSortError> {
        let opts = ImapMessageSortOptions {
            uid: true,
            fallback: true,
        };
        sort(arrival(reverse), opts, steps)
    }

    #[test]
    fn sort_success_returns_ids() {
        let steps = [
            Write(b"A1 SORT (ARRIVAL) UTF-8 ALL\r\n"),
            Read(b"* SORT 3 1 2\r\nA1 OK SORT completed\r\n"),
        ];
        let ids = sort(arrival(false), Default::default(), &steps)
            .unwrap()
            .data;

        assert_eq!(
            vec![nz(3), nz(1), nz(2)],
            ids,
            "server order preserved verbatim"
        );
    }

    #[test]
    fn sort_uid_variant_sends_uid_sort() {
        let opts = ImapMessageSortOptions {
            uid: true,
            ..Default::default()
        };
        let steps = [
            Write(b"A1 UID SORT (ARRIVAL) UTF-8 ALL\r\n"),
            Read(b"* SORT\r\nA1 OK SORT completed\r\n"),
        ];
        assert!(sort(arrival(false), opts, &steps).unwrap().data.is_empty());
    }

    #[test]
    fn sort_missing_data_returns_missing_data_error() {
        let steps = [
            Write(b"A1 SORT (ARRIVAL) UTF-8 ALL\r\n"),
            Read(b"A1 OK SORT completed\r\n"),
        ];
        let err = sort(arrival(false), Default::default(), &steps).unwrap_err();
        assert!(matches!(err, ImapMessageSortError::MissingData));
    }

    #[test]
    fn sort_tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 SORT (ARRIVAL) UTF-8 ALL\r\n"),
            Read(b"A1 NO no mailbox selected\r\n"),
        ];
        let err = sort(arrival(false), Default::default(), &steps).unwrap_err();

        let ImapMessageSortError::Command(ImapCommandError {
            command: "SORT",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    /// UID 1 arrived later than UID 2, so arrival-ascending sorts to
    /// [2, 1].
    #[test]
    fn fallback_searches_then_fetches_then_sorts() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1 2\r\nA1 OK SEARCH completed\r\n"),
            Write(b"A2 UID FETCH 1:2 (INTERNALDATE UID)\r\n"),
            Read(
                b"* 1 FETCH (UID 1 INTERNALDATE \"02-Feb-2021 00:00:00 +0000\")\r\n\
                * 2 FETCH (UID 2 INTERNALDATE \"01-Jan-2020 00:00:00 +0000\")\r\n\
                A2 OK FETCH completed\r\n",
            ),
        ];
        let ids = fallback(false, &steps).unwrap().data;
        assert_eq!(vec![nz(2), nz(1)], ids);
    }

    /// The SEARCH completion and an untagged response arrive in one read:
    /// the response is left for the FETCH, which reads it as its own.
    #[test]
    fn fallback_leaves_bytes_past_the_search_to_the_fetch() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1\r\nA1 OK SEARCH completed\r\n* OK [ALERT] late\r\n"),
            Write(b"A2 UID FETCH 1 (INTERNALDATE UID)\r\n"),
            Read(
                b"* 1 FETCH (UID 1 INTERNALDATE \"02-Feb-2021 00:00:00 +0000\")\r\n\
                A2 OK FETCH completed\r\n",
            ),
        ];
        let out = fallback(false, &steps).unwrap();

        assert_eq!(vec![nz(1)], out.data);
        assert_eq!(["late"], *out.alerts);
    }

    #[test]
    fn fallback_returns_lines_skipped_by_search_and_fetch() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1 2\r\n* SEARCH x\r\nA1 OK SEARCH completed\r\n"),
            Write(b"A2 UID FETCH 1:2 (INTERNALDATE UID)\r\n"),
            Read(
                b"* 1 FETCH (UID 1 INTERNALDATE \"02-Feb-2021 00:00:00 +0000\")\r\n\
                * 2 FETCH (UID 2 INTERNALDATE oops)\r\n\
                A2 OK FETCH completed\r\n",
            ),
        ];
        let out = fallback(false, &steps).unwrap();

        assert_eq!(vec![nz(1)], out.data);
        assert_eq!(2, out.skipped.len());
    }

    #[test]
    fn fallback_returns_fetch_lines_recovered_in_part() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1 2\r\nA1 OK SEARCH completed\r\n"),
            Write(b"A2 UID FETCH 1:2 (INTERNALDATE UID)\r\n"),
            Read(
                b"* 1 FETCH (UID 1 INTERNALDATE \"02-Feb-2021 00:00:00 +0000\")\r\n\
                * 2 FETCH (UID 2 INTERNALDATE \"oops\")\r\n\
                A2 OK FETCH completed\r\n",
            ),
        ];
        let out = fallback(false, &steps).unwrap();

        assert_eq!(2, out.data.len());
        assert!(out.skipped.is_empty());
        assert_eq!(1, out.partial.len());
        assert_eq!(Some(nz(2)), out.partial[0].uid);
        assert_eq!("INTERNALDATE", out.partial[0].failed[0].name);
    }

    /// A refused FETCH fails the sort with the FETCH error, its response
    /// code kept.
    #[test]
    fn fallback_refused_fetch_returns_fetch_error() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1\r\nA1 OK SEARCH completed\r\n"),
            Write(b"A2 UID FETCH 1 (INTERNALDATE UID)\r\n"),
            Read(b"A2 NO [UNAVAILABLE] try later\r\n"),
        ];
        let err = fallback(false, &steps).unwrap_err();

        let ImapMessageSortError::Fetch(ImapMessageFetchError::Command(ImapCommandError {
            command: "FETCH",
            failure: ImapCommandFailure::No(status),
        })) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(status.code_bytes().as_deref(), Some(&b"UNAVAILABLE"[..]));
    }

    #[test]
    fn base_subject_strips_what_rfc5256_lists() {
        let cases: [(&[u8], &str); 12] = [
            (b"Re: echo thread start", "echo thread start"),
            (b"RE: re:Fwd: FW: echo", "echo"),
            (b"Re [2]: echo", "echo"),
            (b"[list] Re: echo", "echo"),
            (b"[list] [tag] echo", "echo"),
            (b"[list]", "[list]"),
            (b"echo (fwd) (FWD)  ", "echo"),
            (b"[Fwd: Re: echo]", "echo"),
            (b"[fwd: [list] echo (fwd)]", "echo"),
            (b"  echo \t\r\n  thread  ", "echo thread"),
            (
                b"=?UTF-8?B?Q2Fmw6kgZMOpasOgIHZ1?= charlie",
                "Café déjà vu charlie",
            ),
            (b"Regarding: echo", "Regarding: echo"),
        ];

        for (raw, expected) in cases {
            let raw_str = str::from_utf8(raw).expect("utf8 subject");
            assert_eq!(base_subject(raw), expected, "base subject of {raw_str:?}");
        }
    }

    #[test]
    fn base_subject_work_is_linear_in_blobs() {
        let blobs = 1000;
        let raw = format!("{}x", "[a]".repeat(blobs));

        STRIP_BLOB_CALLS.set(0);
        assert_eq!("x", base_subject(raw.as_bytes()));

        let calls = STRIP_BLOB_CALLS.get();
        assert!(calls <= 3 * blobs, "{calls} blob strips for {blobs} blobs");
    }

    #[test]
    fn fallback_sorts_subjects_by_base_subject_ignoring_case() {
        let ids = sort_fetched(
            SortKey::Subject,
            false,
            &[
                "(NIL \"Bravo two\" NIL NIL NIL NIL NIL NIL NIL NIL)",
                "(NIL \"delta four\" NIL NIL NIL NIL NIL NIL NIL NIL)",
                "(NIL \"Echo\" NIL NIL NIL NIL NIL NIL NIL NIL)",
                "(NIL \"=?UTF-8?B?Q2Fmw6kgZMOpasOgIHZ1?= charlie\" NIL NIL NIL NIL NIL NIL NIL NIL)",
                "(NIL \"[list] alpha (fwd)\" NIL NIL NIL NIL NIL NIL NIL NIL)",
                "(NIL \"Re: echo thread start\" NIL NIL NIL NIL NIL NIL NIL NIL)",
            ],
        );

        assert_eq!(ids, [5, 1, 4, 2, 3, 6].map(nz));
    }

    /// The third list opens with a group, whose marker carries no host.
    #[test]
    fn fallback_sorts_addresses_by_first_mailbox() {
        let from = |from: &str| format!("(NIL NIL {from} NIL NIL NIL NIL NIL NIL NIL)");
        let ids = sort_fetched(
            SortKey::From,
            false,
            &[
                from("((\"Zed\" NIL \"fx\" \"example.org\"))"),
                from("((\"Ann\" NIL \"Eve\" \"a.example\"))"),
                from("((NIL NIL \"team\" NIL)(NIL NIL \"bob\" \"z.example\")(NIL NIL NIL NIL))"),
                from("((NIL NIL \"alice\" \"z.example\")(NIL NIL \"aaron\" \"example.org\"))"),
                from("NIL"),
            ],
        );

        assert_eq!(ids, [5, 4, 3, 2, 1].map(nz));
    }

    #[test]
    fn fallback_ties_keep_sequence_order_when_reversed() {
        let from = |from: &str| format!("(NIL NIL (({from})) NIL NIL NIL NIL NIL NIL NIL)");
        let ids = sort_fetched(
            SortKey::From,
            true,
            &[
                from("NIL NIL \"alice\" \"example.org\""),
                from("NIL NIL \"bob\" \"example.org\""),
                from("NIL NIL \"ALICE\" \"example.net\""),
                from("NIL NIL \"bob\" \"example.net\""),
            ],
        );

        assert_eq!(ids, [2, 4, 1, 3].map(nz));
    }

    /// The undated 2 and 4 take their internal dates, 2 and 4 Jan.
    #[test]
    fn fallback_date_falls_back_to_the_internal_date() {
        let date = |date: &str| format!("({date} NIL NIL NIL NIL NIL NIL NIL NIL NIL)");
        let ids = sort_fetched(
            SortKey::Date,
            false,
            &[
                date("\"Sun, 04 Jan 2026 00:00:00 +0000\""),
                date("NIL"),
                date("\"Thu, 01 Jan 2026 00:00:00 +0000\""),
                date("\"not a date\""),
            ],
        );

        assert_eq!(ids, [3, 2, 1, 4].map(nz));
    }

    /// 3 sorts by its date, not by its internal date, 3 Jan.
    #[test]
    fn fallback_date_ignores_a_wrong_weekday() {
        let date = |date: &str| format!("(\"{date}\" NIL NIL NIL NIL NIL NIL NIL NIL NIL)");
        let ids = sort_fetched(
            SortKey::Date,
            false,
            &[
                date("Thu, 01 Jan 2026 08:00:00 +0000"),
                date("Thu, 01 Jan 2026 12:00:00 +0000"),
                date("Mon, 01 Jan 2026 06:00:00 +0000"),
            ],
        );

        assert_eq!(ids, [3, 1, 2].map(nz));
    }

    /// Runs the UID fallback over messages whose envelopes are given in
    /// sequence order, UID `n` and internal date `n` Jan 2026 for the
    /// `n`th one.
    fn sort_fetched(key: SortKey, reverse: bool, envelopes: &[impl AsRef<str>]) -> Vec<NonZeroU32> {
        let ids: Vec<String> = (1..=envelopes.len()).map(|n| n.to_string()).collect();
        let search_reply = format!("* SEARCH {}\r\nA1 OK SEARCH completed\r\n", ids.join(" "));

        let items = match key {
            SortKey::Date => "ENVELOPE INTERNALDATE UID",
            _ => "ENVELOPE UID",
        };
        let fetch = format!("A2 UID FETCH 1:{} ({items})\r\n", envelopes.len());

        let mut fetch_reply = String::new();
        for (i, envelope) in envelopes.iter().enumerate() {
            let n = i + 1;
            fetch_reply.push_str(&format!(
                "* {n} FETCH (UID {n} INTERNALDATE \"{n:02}-Jan-2026 00:00:00 +0000\" \
                 ENVELOPE {})\r\n",
                envelope.as_ref()
            ));
        }
        fetch_reply.push_str("A2 OK FETCH completed\r\n");

        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(search_reply.as_bytes()),
            Write(fetch.as_bytes()),
            Read(fetch_reply.as_bytes()),
        ];
        let opts = ImapMessageSortOptions {
            uid: true,
            fallback: true,
        };
        let criteria = Vec1::from(SortCriterion { reverse, key });
        sort(criteria, opts, &steps).unwrap().data
    }

    #[test]
    fn fallback_reverse_flips_order() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1 2\r\nA1 OK SEARCH completed\r\n"),
            Write(b"A2 UID FETCH 1:2 (INTERNALDATE UID)\r\n"),
            Read(
                b"* 1 FETCH (UID 1 INTERNALDATE \"02-Feb-2021 00:00:00 +0000\")\r\n\
                * 2 FETCH (UID 2 INTERNALDATE \"01-Jan-2020 00:00:00 +0000\")\r\n\
                A2 OK FETCH completed\r\n",
            ),
        ];
        let ids = fallback(true, &steps).unwrap().data;
        assert_eq!(vec![nz(1), nz(2)], ids);
    }

    #[test]
    fn fallback_leaves_out_messages_the_search_did_not_match() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH 1 2\r\nA1 OK SEARCH completed\r\n"),
            Write(b"A2 UID FETCH 1:2 (INTERNALDATE UID)\r\n"),
            Read(
                b"* 1 FETCH (UID 1 INTERNALDATE \"02-Feb-2021 00:00:00 +0000\")\r\n\
                * 2 FETCH (UID 2 INTERNALDATE \"01-Jan-2020 00:00:00 +0000\")\r\n\
                * 3 FETCH (UID 3 FLAGS (\\Seen))\r\n\
                A2 OK FETCH completed\r\n",
            ),
        ];
        let ids = fallback(false, &steps).unwrap().data;
        assert_eq!(vec![nz(2), nz(1)], ids);
    }

    #[test]
    fn fallback_empty_search_returns_empty_without_fetch() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"* SEARCH\r\nA1 OK SEARCH completed\r\n"),
        ];
        assert!(fallback(false, &steps).unwrap().data.is_empty());
    }

    /// The format iCloud fixtures use: the weekday leads the string, so a
    /// lexical compare orders by weekday name, not by instant. Absent or
    /// unparsable dates fall to the bottom, deterministically.
    #[test]
    fn date_sort_key_is_chronological_not_lexical() {
        let mon = date_sort_key(Some(b"Mon, 13 Jul 2026 09:00:00 +0200"));
        let fri = date_sort_key(Some(b"Fri, 17 Jul 2026 16:20:00 +0200"));

        assert!(mon < fri, "13 Jul must sort before 17 Jul");
        assert!(*b"Fri, 17 Jul 2026 16:20:00 +0200" < *b"Mon, 13 Jul 2026 09:00:00 +0200");

        let utc = date_sort_key(Some(b"Mon, 13 Jul 2026 10:00:00 +0000"));
        let cest = date_sort_key(Some(b"Mon, 13 Jul 2026 11:00:00 +0200"));
        assert!(cest < utc, "09:00Z must sort before 10:00Z");

        assert_eq!(date_sort_key(None), None);
        assert_eq!(date_sort_key(Some(b"not a date")), None);
        assert!(date_sort_key(None) < mon);
    }

    /// 11 Nov 2026 is a Wednesday.
    #[test]
    fn date_sort_key_ignores_a_wrong_weekday() {
        let expected = DateTime::parse_from_rfc3339("2026-11-11T06:00:00Z").expect("rfc3339");

        let date = date_sort_key(Some(b"Mon, 11 Nov 2026 06:00:00 +0000"));
        assert_eq!(date, Some(expected));

        assert_eq!(date_sort_key(Some(b"Mon, not a date")), None);
        assert_eq!(date_sort_key(Some(b"Mon,")), None);
    }

    fn nz(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).expect("non-zero")
    }

    /// One chunk of a sort's FETCH, `(seq, uid)` per message.
    fn chunk(messages: &[(u32, u32)]) -> BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>> {
        messages
            .iter()
            .map(|(seq, uid)| (nz(*seq), Vec1::from(MessageDataItem::Uid(nz(*uid)))))
            .collect()
    }

    /// A second chunk renumbered by an EXPUNGE during its `UID FETCH`
    /// names a sequence number the first chunk holds: both messages stay.
    #[test]
    fn a_renumbered_chunk_takes_no_message_of_another() {
        let mut fetched = BTreeMap::new();
        join(&mut fetched, chunk(&[(1, 10), (2, 11)]), true);
        join(&mut fetched, chunk(&[(2, 12)]), true);

        let ids: Vec<u32> = fetched.keys().map(|id| id.get()).collect();
        assert_eq!(vec![10, 11, 12], ids);
    }

    /// A later chunk carrying the unsolicited FETCH of a message an
    /// earlier chunk read keeps what the earlier one read.
    #[test]
    fn a_message_two_chunks_read_keeps_the_items_of_both() {
        let mut fetched = BTreeMap::new();
        let size = Vec1::try_from(vec![
            MessageDataItem::Uid(nz(10)),
            MessageDataItem::Rfc822Size(42),
        ])
        .expect("two items");
        join(&mut fetched, BTreeMap::from([(nz(1), size)]), true);
        join(&mut fetched, chunk(&[(3, 10)]), true);

        let items = fetched.get(&nz(10)).expect("message 10").as_ref();
        assert!(
            items
                .iter()
                .any(|item| matches!(item, MessageDataItem::Rfc822Size(42)))
        );
    }
}
