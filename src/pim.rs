//! # PIM
//!
//! IMAP as a backend of io-pim's contract: [`ImapPimBackend`] lists the
//! mailboxes and the envelopes of an account, searches them, reads a
//! message and adds one
//! to a mailbox, copies, moves and deletes messages and writes their
//! flags, over the session it keeps between calls, its credentials
//! resolved through io-pim's secret when the session opens.

use core::{num::NonZeroU32, str};

use alloc::{
    boxed::Box,
    collections::{BTreeMap, BTreeSet},
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use chrono::{DateTime, FixedOffset, NaiveDate};
use imap_codec::imap_types::{
    body::{BodyStructure, SpecificFields},
    core::{AString, Atom, IString, Vec1},
    datetime::NaiveDate as ImapNaiveDate,
    envelope::Address,
    extensions::sort::{SortCriterion, SortKey},
    fetch::{MacroOrMessageDataItemNames, MessageDataItem, MessageDataItemName},
    flag::{Flag, FlagFetch, FlagNameAttribute, FlagPerm, StoreType},
    mailbox::{ListMailbox, Mailbox as ImapMailbox},
    response::{Capability, Code, StatusKind},
    search::SearchKey,
    sequence::SequenceSet,
    status::{StatusDataItem, StatusDataItemName},
};
use io_free::{io::Io, vocab::Yields};
use io_net::NetAsk;
use io_pim::{
    error::{PimError, PimErrorCode, Result},
    mail::{
        envelope::{PimAddress, PimEnvelope, PimEnvelopeList, PimEnvelopes},
        flag::{PimFlag, PimFlagIana, PimFlagOp, PimFlagWrite, PimFlagged, pim_flags},
        header::{pim_date, pim_header_decode, pim_message_id, pim_message_ids},
        mailbox::{
            PimMailbox, PimMailboxCreate, PimMailboxDelete, PimMailboxList, PimMailboxRename,
            PimMailboxRole, PimMailboxes, pim_mailbox_duplicate, pim_mailbox_holds,
            pim_mailbox_level, pim_mailbox_resolve, pim_mailbox_role,
        },
        message::{
            PimDeletion, PimMessage, PimMessageAdd, PimMessageCopy, PimMessageGet, PimMessageMove,
            PimMessageTrash, PimMessagesDeleted, PimMessagesDone, pim_messages_found,
        },
        part::{pim_media_type, pim_part_is_protocol, pim_part_marks_attachment},
        search::{
            PimEnvelopeSearch, PimSearch, PimSearchFilter, PimSearchSort, PimSearchSortKey,
            pim_search_unsupported,
        },
    },
    sasl::PimSasl,
};
use io_process::ProcessExec;
use log::debug;
use mime::{header::marker::MESSAGE_ID, tree::cst::MimeCst};

use crate::{
    client::{ImapRunIo, ImapSession, error::ImapClientError},
    mailboxes::{imap_mailboxes_code_missing, imap_mailboxes_names, imap_mailboxes_same},
    messages::{imap_messages_window, store::imap_messages_keyword},
    rfc3501::{
        append::{ImapMessageAppendOptions, imap_message_append},
        copy::{ImapMessageCopyOptions, imap_message_copy},
        create::imap_mailbox_create,
        delete::imap_mailbox_delete,
        fetch::{ImapMessageFetchOptions, imap_message_fetch},
        list::imap_mailbox_list,
        login::ImapLoginError,
        rename::imap_mailbox_rename,
        search::{ImapMessageSearchOptions, imap_message_search},
        select::{ImapMailboxSelectData, imap_mailbox_select},
        status::imap_mailbox_status,
        store::{ImapMessageStoreOptions, imap_message_store},
    },
    rfc4315::expunge_uid::imap_message_expunge_uid,
    rfc5256::sort::{ImapMessageSortOptions, imap_message_sort},
    rfc6851::r#move::{ImapMessageMoveOptions, imap_message_move},
    rfc7628::auth_oauthbearer::ImapAuthOauthbearerError,
    rfc7677::auth_scram_sha_256::ImapAuthScramSha256Error,
    sasl::{
        auth_login::ImapAuthLoginError, auth_plain::ImapAuthPlainError,
        auth_xoauth2::ImapAuthXoauth2Error,
    },
    send::{ImapCommandFailure, ImapCommandOutput},
    session::{
        ImapSessionOpenError, ImapSessionOpenOptions, ImapSessionTransport, imap_session_connect,
        imap_session_start,
    },
};

/// The IMAP account: where to connect, the session options (STARTTLS,
/// SASL-IR, ALPN, the ID sent once signed in) and the SASL mechanism,
/// skipped over a local socket.
pub struct ImapPimConfig {
    /// Where to connect.
    pub transport: ImapSessionTransport,
    /// How the session opens.
    pub session: ImapSessionOpenOptions,
    /// How the session authenticates.
    pub sasl: Option<PimSasl>,
    /// Whether a search sorts client-side (RFC 5256), decided off the
    /// server's capabilities when unset.
    pub sort_fallback: Option<bool>,
}

/// The IMAP backend: its configuration and the session it keeps between
/// calls.
pub struct ImapPimBackend {
    /// The account.
    pub config: ImapPimConfig,
    /// The session kept between calls.
    pub session: Option<ImapSession>,
}

impl ImapPimBackend {
    /// The kept session unless a failure lost it, else a new one, the lost
    /// one closed. A start failing closes its stream, and forgets the
    /// secret the server refused.
    pub async fn session<V: ImapRunIo + Yields<ProcessExec>>(
        &mut self,
        io: Io<V>,
    ) -> Result<&mut ImapSession> {
        match self.session.take() {
            Some(kept) if !kept.is_lost() => return Ok(self.session.insert(kept)),
            Some(lost) => {
                let _ = io.close(lost.handle).await;
            }
            None => {}
        }

        let (transport, opts) = (&self.config.transport, &self.config.session);
        let sasl = match (transport, &self.config.sasl) {
            (ImapSessionTransport::Unix(_), _) | (_, None) => None,
            (
                ImapSessionTransport::Tcp { host, port } | ImapSessionTransport::Tls { host, port },
                Some(sasl),
            ) => Some(sasl.creds(io, host, *port).await?),
        };

        let session = |err: ImapSessionOpenError| PimError::caused(PimErrorCode::Session, &err);
        let handle = imap_session_connect(io, transport, opts)
            .await
            .map_err(session)?;

        let started = imap_session_start(io, handle, transport, sasl, opts.clone()).await;
        let err = match started {
            Ok(data) => {
                let mut session = ImapSession::new(handle);
                session.capability = data.capability;
                return Ok(self.session.insert(session));
            }
            Err(err) => err,
        };

        let _ = io.close(handle).await;
        let refused = match &err {
            ImapSessionOpenError::Login(ImapLoginError::Command(err))
            | ImapSessionOpenError::AuthLogin(ImapAuthLoginError::Command(err))
            | ImapSessionOpenError::AuthPlain(ImapAuthPlainError::Command(err))
            | ImapSessionOpenError::AuthOauthbearer(ImapAuthOauthbearerError::Command(err))
            | ImapSessionOpenError::AuthXoauth2(ImapAuthXoauth2Error::Command(err))
            | ImapSessionOpenError::AuthScramSha256(ImapAuthScramSha256Error::Command(err)) => {
                matches!(err.failure, ImapCommandFailure::No(_))
            }
            ImapSessionOpenError::AuthOauthbearer(ImapAuthOauthbearerError::NoWithError {
                ..
            })
            | ImapSessionOpenError::AuthXoauth2(ImapAuthXoauth2Error::NoWithError { .. }) => true,
            _ => false,
        };

        if refused && let Some(user) = self.config.sasl.as_ref().and_then(PimSasl::user) {
            user.secret.forget();
        }

        Err(session(err))
    }

    /// The mailbox a name stands for: a role other than the inbox read
    /// off the listing (the mailbox of that id, else the one carrying the
    /// role, else the name as is), any other name as is.
    async fn resolve<V: ImapRunIo + Yields<ProcessExec>>(
        &mut self,
        io: Io<V>,
        mailbox: &str,
    ) -> Result<String> {
        let role = PimMailboxRole::known(mailbox);
        if role.is_none_or(|role| role == PimMailboxRole::Inbox) {
            return Ok(mailbox.to_string());
        }

        let listed = self.mailbox_list(io, false).await?.mailboxes;
        let listed = listed
            .iter()
            .map(|m| (m.id.as_str(), Some(m.name.as_str()), m.role.clone()));
        Ok(pim_mailbox_resolve(mailbox, listed)?.unwrap_or_else(|| mailbox.to_string()))
    }

    /// [`PimMessageAdd`] of the copy of a message just sent, a failed UID
    /// lookup leaving its id unknown.
    pub async fn message_file<V: ImapRunIo + Yields<ProcessExec>>(
        &mut self,
        io: Io<V>,
        mailbox: &str,
        message: &[u8],
        flags: &[PimFlag],
    ) -> Result<Option<String>> {
        self.append(io, mailbox, message, flags, false).await
    }

    /// `APPEND`s the message with `flags` to the mailbox, a role other
    /// than the inbox read off the listing; its id the UID `APPENDUID`
    /// names, else the highest a search on its `Message-ID` finds, a
    /// failed search failing the addition when `strict`. A refused
    /// `APPEND` reads as a refused `SELECT`.
    async fn append<V: ImapRunIo + Yields<ProcessExec>>(
        &mut self,
        io: Io<V>,
        mailbox: &str,
        message: &[u8],
        flags: &[PimFlag],
        strict: bool,
    ) -> Result<Option<String>> {
        let mailbox = self.resolve(io, mailbox).await?;
        let session = self.session(io).await?;
        let target = parse_mailbox(&mailbox)?;
        let opts = ImapMessageAppendOptions {
            flags: flags.iter().map(flag).collect(),
            ..Default::default()
        };

        let append = imap_message_append(io, session.handle, target, message, opts);
        let appenduid = match session.run(append).await {
            Ok((_, appenduid)) => appenduid,
            Err(err) => return Err(refused(io, session, &mailbox, err).await),
        };
        if let Some((_, uid)) = appenduid {
            return Ok(Some(uid.to_string()));
        }

        match appended(io, session, &mailbox, message).await {
            Err(err) if !strict => {
                debug!("copy filed, its UID lookup failed: {err}");
                Ok(None)
            }
            found => found,
        }
    }
}

impl<V: ImapRunIo + Yields<ProcessExec>> PimMailboxList<V> for ImapPimBackend {
    /// `LIST "" "*"` without the `\Noselect` rows, `INBOX` named `Inbox`,
    /// the role the first known special-use attribute but `\Subscribed`;
    /// with `counts`, a `STATUS (MESSAGES UNSEEN)` per mailbox. A line
    /// that does not decode or a refused `STATUS` is an item error.
    async fn mailbox_list(&mut self, io: Io<V>, counts: bool) -> Result<PimMailboxes> {
        let session = self.session(io).await?;
        let reference = ImapMailbox::try_from("").map_err(|e| backend(e.to_string()))?;
        let pattern = ListMailbox::try_from("*").map_err(|e| backend(e.to_string()))?;
        let list = imap_mailbox_list(io, session.handle, reference, pattern);
        let listing = session.run(list).await.map_err(failed)?;

        let undecoded = |_| {
            let text = "Cannot decode a line of the LIST response";
            (None, PimError::new(PimErrorCode::MailboxUnreadable, text))
        };
        let mut errors = Vec::from_iter(listing.skipped.iter().map(undecoded));
        let mut mailboxes = Vec::new();

        for (mailbox, _, attrs) in listing.data {
            if attrs.contains(&FlagNameAttribute::Noselect) {
                continue;
            }

            let (id, role) = match &mailbox {
                ImapMailbox::Inbox => (String::from("Inbox"), Some(PimMailboxRole::Inbox)),
                ImapMailbox::Other(other) => {
                    let id = String::from_utf8_lossy(other.inner().as_ref()).into();
                    let role = attrs.iter().find_map(|attr| {
                        match PimMailboxRole::known(&attr.to_string())? {
                            PimMailboxRole::Subscribed => None,
                            role => Some(role),
                        }
                    });
                    (id, role)
                }
            };

            let (mut total, mut unread) = (None, None);

            if counts {
                let names = vec![StatusDataItemName::Messages, StatusDataItemName::Unseen];
                let status = imap_mailbox_status(io, session.handle, mailbox, names);
                match session.run(status).await {
                    Err(err) => {
                        let Some(status) = err.status() else {
                            return Err(failed(err));
                        };
                        let code = match status.code.as_ref() {
                            Some(code) if imap_mailboxes_code_missing(code) => {
                                PimErrorCode::MailboxNotFound
                            }
                            _ => PimErrorCode::MailboxUnreadable,
                        };
                        let err = PimError::wrapped(code, "Cannot count the messages", &err);
                        errors.push((Some(id.clone()), err));
                    }
                    Ok(status) if status.data.is_empty() && !status.skipped.is_empty() => {
                        let text = "Cannot decode the STATUS response";
                        let err = PimError::new(PimErrorCode::MailboxUnreadable, text);
                        errors.push((Some(id.clone()), err));
                    }
                    Ok(status) => {
                        for item in status.data {
                            match item {
                                StatusDataItem::Messages(n) => total = Some(n.into()),
                                StatusDataItem::Unseen(n) => unread = Some(n.into()),
                                _ => {}
                            }
                        }
                    }
                }
            }

            let name = id.clone();
            mailboxes.push(PimMailbox {
                id,
                name,
                role,
                total,
                unread,
            });
        }

        Ok(PimMailboxes { mailboxes, errors })
    }
}

impl<V: ImapRunIo + Yields<ProcessExec>> PimMailboxCreate<V> for ImapPimBackend {
    /// `CREATE`s `name` at the top or under `parent`, a role other than the
    /// inbox read off the listing, joined by the server's delimiter;
    /// `mailbox-duplicate` on `ALREADYEXISTS` (RFC 5530 section 3) or on an
    /// uncoded refusal of a mailbox the server lists.
    async fn mailbox_create(
        &mut self,
        io: Io<V>,
        name: &str,
        parent: Option<&str>,
    ) -> Result<(Option<String>, String)> {
        let parent = match parent {
            Some(parent) => Some(self.resolve(io, parent).await?),
            None => None,
        };
        let session = self.session(io).await?;
        let delimiter = delimiter(io, session).await?;
        if let Some(delimiter) = delimiter {
            pim_mailbox_level(name, delimiter)?;
        }

        let path = match (parent, delimiter) {
            (None, _) => name.to_string(),
            (Some(parent), None) => {
                let text = format!(
                    "IMAP mailbox `{parent}` holds no other: the server keeps no hierarchy"
                );
                return Err(backend(text));
            }
            (Some(parent), Some(delimiter)) => {
                let rows = imap_mailboxes_names(io, session).await.map_err(failed)?;
                let mut rows = rows.into_iter();
                match rows.find(|(listed, _)| imap_mailboxes_same(listed, &parent)) {
                    Some((listed, true)) => format!("{listed}{delimiter}{name}"),
                    Some((listed, false)) => {
                        let text =
                            format!("IMAP mailbox `{listed}` can hold no other (\\Noinferiors)");
                        return Err(backend(text));
                    }
                    None => {
                        let text = format!("IMAP mailbox `{parent}` not found");
                        return Err(PimError::new(PimErrorCode::MailboxNotFound, text));
                    }
                }
            }
        };

        let create = imap_mailbox_create(io, session.handle, parse_mailbox(&path)?);
        let Err(err) = session.run(create).await else {
            return Ok((Some(path.clone()), path));
        };

        let status = err.status();
        let exists = matches!(
            status.and_then(|status| status.code.as_ref()),
            Some(Code::Other(code)) if code.inner().eq_ignore_ascii_case(b"ALREADYEXISTS")
        );
        let plain = status.is_some_and(|s| s.kind == StatusKind::No && s.code.is_none());
        let listed = !exists
            && plain
            && imap_mailboxes_names(io, session).await.is_ok_and(|rows| {
                rows.iter()
                    .any(|(listed, _)| imap_mailboxes_same(listed, &path))
            });

        if exists || listed {
            return Err(pim_mailbox_duplicate(&path, Some(&err)));
        }

        Err(failed(err))
    }
}

impl<V: ImapRunIo + Yields<ProcessExec>> PimMailboxRename<V> for ImapPimBackend {
    /// `RENAME`s the mailbox, a role other than the inbox read off the
    /// listing, its last level replaced by `name` along the server's
    /// delimiter. A refusal reads as a refused `SELECT`.
    async fn mailbox_rename(
        &mut self,
        io: Io<V>,
        mailbox: &str,
        name: &str,
    ) -> Result<(Option<String>, String)> {
        let mailbox = self.resolve(io, mailbox).await?;
        let session = self.session(io).await?;
        let path = match delimiter(io, session).await? {
            Some(delimiter) => {
                pim_mailbox_level(name, delimiter)?;
                match mailbox.rsplit_once(delimiter) {
                    Some((parent, _)) => format!("{parent}{delimiter}{name}"),
                    None => name.to_string(),
                }
            }
            None => name.to_string(),
        };

        let (from, to) = (parse_mailbox(&mailbox)?, parse_mailbox(&path)?);
        let rename = imap_mailbox_rename(io, session.handle, from, to);

        match session.run(rename).await {
            Ok(()) => Ok((Some(path.clone()), path)),
            Err(err) => Err(refused(io, session, &mailbox, err).await),
        }
    }
}

impl<V: ImapRunIo + Yields<ProcessExec>> PimMailboxDelete<V> for ImapPimBackend {
    /// `DELETE`s the mailbox, a role other than the inbox read off the
    /// listing. A refusal reads as a refused `SELECT`, else a `NO` on a
    /// server keeping a hierarchy names the mailboxes it holds.
    async fn mailbox_delete(&mut self, io: Io<V>, mailbox: &str) -> Result<String> {
        let mailbox = self.resolve(io, mailbox).await?;
        let session = self.session(io).await?;
        let delete = imap_mailbox_delete(io, session.handle, parse_mailbox(&mailbox)?);
        let Err(err) = session.run(delete).await else {
            return Ok(mailbox);
        };

        let no = err.status().is_some_and(|s| s.kind == StatusKind::No);
        let delimiter = delimiter(io, session).await.ok().flatten();
        let err = refused(io, session, &mailbox, err).await;
        let found = !matches!(err.code, PimErrorCode::MailboxNotFound);
        let (Some(delimiter), true) = (delimiter, no && found) else {
            return Err(err);
        };

        let Ok(names) = imap_mailboxes_names(io, session).await else {
            return Err(err);
        };
        let prefix = format!("{mailbox}{delimiter}");
        let children = names.into_iter().map(|(name, _)| name);
        let children = Vec::from_iter(children.filter(|name| name.starts_with(&prefix)));
        match children.is_empty() {
            true => Err(err),
            false => Err(pim_mailbox_holds("IMAP mailbox", &mailbox, &children)),
        }
    }
}

impl<V: ImapRunIo + Yields<ProcessExec>> PimEnvelopeList<V> for ImapPimBackend {
    /// `SELECT`s the mailbox, a role other than the inbox read off the
    /// listing, then `FETCH`es the page counted back from its `EXISTS`,
    /// the most recent first, `BODYSTRUCTURE` only with `attachment`. A
    /// `FETCH` line that does not decode, whole or in part, is an item
    /// error, in the order of the envelopes.
    async fn envelope_list(
        &mut self,
        io: Io<V>,
        mailbox: &str,
        page: u32,
        size: Option<u32>,
        attachment: bool,
    ) -> Result<PimEnvelopes> {
        let mailbox = self.resolve(io, mailbox).await?;
        let session = self.session(io).await?;
        let exists = select(io, session, &mailbox).await?.exists;

        let total = exists.map(u64::from);
        let (envelopes, mut errors) = (Vec::new(), Vec::new());
        let Some(window) = imap_messages_window(exists.unwrap_or(0), Some(page), size) else {
            let more = false;
            return Ok(PimEnvelopes {
                envelopes,
                more,
                total,
                errors,
            });
        };

        let count = total.unwrap_or(0);
        let more = size.is_some_and(|size| u64::from(page) * u64::from(size) < count);
        let invalid = |_| backend(format!("Invalid IMAP sequence-set window `{window}`"));
        let set = SequenceSet::try_from(window.as_str()).map_err(invalid)?;
        let names = item_names(attachment);
        let fetch = imap_message_fetch(io, session.handle, set, names, Default::default());
        let output = session.run(fetch).await.map_err(failed)?;
        let data = fetched(output, &mut errors);

        let envelopes = data.into_iter().rev();
        let envelopes = envelopes.map(|(seq, items)| envelope(seq.get(), items.into_inner()));
        let envelopes = Vec::from_iter(envelopes);
        sort_errors(
            &mut errors,
            envelopes.iter().map(|envelope| envelope.id.as_str()),
        );

        Ok(PimEnvelopes {
            envelopes,
            more,
            total,
            errors,
        })
    }
}

impl<V: ImapRunIo + Yields<ProcessExec>> PimEnvelopeSearch<V> for ImapPimBackend {
    /// `SELECT`s the mailbox as [`PimEnvelopeList`] does, nothing found
    /// when empty, then `UID SORT`s it under the search's keys, `REVERSE
    /// DATE` without an order, sorted client-side (RFC 5256) when the
    /// configuration says so, else on iCloud or a server without `SORT`.
    /// An instant on the chain of `and` from the root is searched by its
    /// band of days, then checked against the fetched dates, a message id
    /// there against the fetched envelopes. The page is `UID FETCH`ed and
    /// kept in the sort's order, no total. `NOT` reaches single keys only:
    /// iCloud reads `NOT OR a b` as all and refuses `NOT (a b)`.
    async fn envelope_search(
        &mut self,
        io: Io<V>,
        mailbox: &str,
        search: &PimSearch<'_>,
        page: u32,
        size: Option<u32>,
        attachment: bool,
    ) -> Result<PimEnvelopes> {
        let mailbox = self.resolve(io, mailbox).await?;
        let fallback = self.config.sort_fallback;
        let session = self.session(io).await?;
        if select(io, session, &mailbox).await?.exists.unwrap_or(0) == 0 {
            return Ok(PimEnvelopes::default());
        }

        let criteria = search_keys(search.filter)?;
        let order = Vec1::from(sort_criterion(search.sort));
        let fallback = fallback.unwrap_or_else(|| sort_fallback(&session.capability));
        let opts = ImapMessageSortOptions {
            uid: true,
            fallback,
        };
        let sort = imap_message_sort(io, session.handle, order, criteria.clone(), opts);
        let mut uids = session.run(sort).await.map_err(failed)?.into_data("SORT");
        let instants = root_instants(search.filter);
        if !instants.is_empty() {
            let outside = outside_instants(io, session, &criteria, &instants).await?;
            uids.retain(|uid| !outside.contains(uid));
        }

        let (uids, more) = page_uids(uids, page, size);
        if uids.is_empty() {
            return Ok(PimEnvelopes::default());
        }

        let order = Vec::from_iter(uids.iter().map(|uid| uid.to_string()));
        let opts = ImapMessageFetchOptions {
            uid: true,
            ..Default::default()
        };
        let names = item_names(attachment);
        let fetch = imap_message_fetch(io, session.handle, uid_set(uids)?, names, opts);
        let output = session.run(fetch).await.map_err(failed)?;
        let mut errors = Vec::new();
        let data = fetched(output, &mut errors);

        let mut by_uid = BTreeMap::new();
        for (seq, items) in data {
            let envelope = envelope(seq.get(), items.into_inner());
            by_uid.insert(envelope.id.clone(), envelope);
        }
        let ids = root_message_ids(search.filter);
        let envelopes = order.iter().filter_map(|uid| by_uid.remove(uid));
        let envelopes = envelopes.filter(|envelope| {
            let id = envelope.message_id.as_deref();
            ids.iter().all(|wanted| id == Some(*wanted))
        });
        let envelopes = Vec::from_iter(envelopes);
        sort_errors(&mut errors, order.iter().map(String::as_str));

        Ok(PimEnvelopes {
            envelopes,
            more,
            total: None,
            errors,
        })
    }
}

impl<V: ImapRunIo + Yields<ProcessExec>> PimMessageGet<V> for ImapPimBackend {
    /// `SELECT`s the mailbox, a role other than the inbox read off the
    /// listing, then `UID FETCH`es the flags and `BODY[]`, peeking unless
    /// `seen`, the server then marking it seen. A line that does not decode
    /// makes it unreadable, no line not found.
    async fn message_get(
        &mut self,
        io: Io<V>,
        mailbox: &str,
        id: &str,
        seen: bool,
    ) -> Result<PimMessage> {
        let mailbox = self.resolve(io, mailbox).await?;
        let set = uids(&[id])?;
        let session = self.session(io).await?;
        select(io, session, &mailbox).await?;

        let names = MacroOrMessageDataItemNames::MessageDataItemNames(vec![
            MessageDataItemName::Flags,
            MessageDataItemName::BodyExt {
                section: None,
                partial: None,
                peek: !seen,
            },
        ]);
        let opts = ImapMessageFetchOptions {
            uid: true,
            ..Default::default()
        };
        let fetch = imap_message_fetch(io, session.handle, set, names, opts);
        let output = session.run(fetch).await.map_err(failed)?;
        let unreadable = !output.skipped.is_empty() || !output.partial.is_empty();
        let data = output.into_data("FETCH");
        let found = !data.is_empty();
        let (mut raw, mut flags) = (None, Vec::new());

        for item in data.into_values().flat_map(Vec1::into_inner) {
            match item {
                MessageDataItem::BodyExt { data, .. } if raw.is_none() => {
                    raw = data.0.map(|data| data.as_ref().to_vec());
                }
                MessageDataItem::Flags(fetched) => {
                    flags = Vec::from_iter(fetched.into_iter().filter_map(|flag| match flag {
                        FlagFetch::Flag(flag) => Some(PimFlag::from_raw(flag.to_string())),
                        FlagFetch::Recent => None,
                    }));
                }
                _ => {}
            }
        }

        if seen {
            flags.push(PimFlag::from_iana(PimFlagIana::Seen));
        }

        let (code, text) = match raw {
            Some(raw) => {
                let flags = pim_flags(flags);
                return Ok(PimMessage { raw, flags });
            }
            None if unreadable => (
                PimErrorCode::MessageUnreadable,
                format!(
                    "Cannot read message `{id}` of mailbox `{mailbox}`: its FETCH response does \
                    not decode"
                ),
            ),
            None if !found => (
                PimErrorCode::MessageNotFound,
                format!("Message `{id}` not found in mailbox `{mailbox}`"),
            ),
            None => (
                PimErrorCode::Backend,
                String::from("FETCH returned no body for the requested message"),
            ),
        };
        Err(PimError::new(code, text))
    }
}

impl<V: ImapRunIo + Yields<ProcessExec>> PimMessageAdd<V> for ImapPimBackend {
    /// `APPEND`s the message, a failed UID lookup failing the addition.
    async fn message_add(
        &mut self,
        io: Io<V>,
        mailbox: &str,
        message: &[u8],
        flags: &[PimFlag],
    ) -> Result<Option<String>> {
        self.append(io, mailbox, message, flags, true).await
    }
}

impl<V: ImapRunIo + Yields<ProcessExec>> PimFlagWrite<V> for ImapPimBackend {
    /// `UID STORE`s `flags` on the UIDs of the mailbox, a role other than
    /// the inbox read off the listing, once `SELECT` showed it keeps every
    /// keyword: listed in `PERMANENTFLAGS` or under `\*` (RFC 3501 section
    /// 7.1). A UID neither echoed back nor found by a `UID SEARCH` is not
    /// found. A refused `SELECT` reads as in [`refused`].
    async fn flag_write(
        &mut self,
        io: Io<V>,
        mailbox: &str,
        ids: &[&str],
        flags: &[PimFlag],
        op: PimFlagOp,
    ) -> Result<PimFlagged> {
        let mailbox = self.resolve(io, mailbox).await?;
        let set = uids(ids)?;
        let session = self.session(io).await?;
        let permanent = select(io, session, &mailbox).await?.permanent_flags;

        let imap_flags = Vec::from_iter(flags.iter().map(flag));
        let permanent = permanent.filter(|perms| !perms.contains(&FlagPerm::Asterisk));
        for (flag, imap_flag) in flags.iter().zip(&imap_flags) {
            let (Some(perms), Flag::Keyword(keyword)) = (&permanent, imap_flag) else {
                continue;
            };
            let kept = perms.iter().any(|perm| match perm {
                FlagPerm::Flag(Flag::Keyword(other)) => {
                    other.as_ref().eq_ignore_ascii_case(keyword.as_ref())
                }
                _ => false,
            });
            if !kept {
                let name = match flag.iana {
                    Some(iana @ (PimFlagIana::Junk | PimFlagIana::Important)) => {
                        format!("`flags.{}` (`{keyword}`)", iana.name())
                    }
                    _ => format!("`{keyword}`"),
                };
                let text = format!(
                    "Mailbox `{mailbox}` cannot keep {name}: its PERMANENTFLAGS list neither \
                    it nor `\\*`"
                );
                return Err(PimError::new(PimErrorCode::Unsupported, text));
            }
        }

        let kind = match op {
            PimFlagOp::Add => StoreType::Add,
            PimFlagOp::Remove => StoreType::Remove,
            PimFlagOp::Set => StoreType::Replace,
        };
        let found = store(io, session, set, kind, imap_flags, ids.len()).await?;
        let done = reached(ids, &found);
        let (count, errors) = (done.count, done.errors);
        Ok(PimFlagged { count, errors })
    }
}

impl<V: ImapRunIo + Yields<ProcessExec>> PimMessageCopy<V> for ImapPimBackend {
    /// `UID COPY`s the UIDs from the mailbox `from` to `to`, each a role
    /// other than the inbox read off the listing; a UID neither `COPYUID`
    /// (RFC 4315 section 3) nor a `UID SEARCH` names is not found. A
    /// refused `SELECT` or `COPY` reads as in [`refused`].
    async fn message_copy(
        &mut self,
        io: Io<V>,
        from: &str,
        to: &str,
        ids: &[&str],
    ) -> Result<PimMessagesDone> {
        let (from, to) = (self.resolve(io, from).await?, self.resolve(io, to).await?);
        let target = parse_mailbox(&to)?;
        let set = uids(ids)?;
        let session = self.session(io).await?;
        select(io, session, &from).await?;

        let copied = copy(io, session, set, target, &to, ids.len()).await?;
        Ok(reached(ids, &copied))
    }
}

impl<V: ImapRunIo + Yields<ProcessExec>> PimMessageMove<V> for ImapPimBackend {
    /// `UID MOVE`s the UIDs a `UID SEARCH` finds from the mailbox `from` to
    /// `to` (RFC 6851), as many as `COPYUID` names when fewer; without
    /// `MOVE`, `UID COPY`, `\Deleted` and, with `UIDPLUS`, `UID EXPUNGE`
    /// (RFC 4315) of the UIDs copied. A move onto its own mailbox moves
    /// nothing. Refusals read as in [`PimMessageCopy`].
    async fn message_move(
        &mut self,
        io: Io<V>,
        from: &str,
        to: &str,
        ids: &[&str],
    ) -> Result<PimMessagesDone> {
        let (from, to) = (self.resolve(io, from).await?, self.resolve(io, to).await?);
        let target = parse_mailbox(&to)?;
        let set = uids(ids)?;
        let session = self.session(io).await?;
        select(io, session, &from).await?;

        if imap_mailboxes_same(&from, &to) {
            let present = present(io, session, set).await?;
            return Ok(reached(ids, &present));
        }

        if session.capability.contains(&Capability::Move) {
            let present = present(io, session, set).await?;
            if present.is_empty() {
                return Ok(reached(ids, &present));
            }

            let opts = ImapMessageMoveOptions { uid: true };
            let set = uid_set(present.clone())?;
            let moved = imap_message_move(io, session.handle, set, target, opts);
            let copy_uid = match session.run(moved).await {
                Ok(copy_uid) => copy_uid,
                Err(err) => return Err(refused(io, session, &to, err).await),
            };

            let mut done = reached(ids, &present);
            if let Some(copy_uid) = copy_uid
                && copy_uid.count() < present.len() as u64
            {
                done.count = copy_uid.count() as usize;
            }
            return Ok(done);
        }

        let copied = copy(io, session, set, target, &to, ids.len()).await?;
        let done = reached(ids, &copied);
        if copied.is_empty() {
            return Ok(done);
        }

        let set = uid_set(copied)?;
        let (kind, flags) = (StoreType::Add, vec![Flag::Deleted]);
        let opts = ImapMessageStoreOptions { uid: true };
        let deleted = imap_message_store(io, session.handle, set.clone(), kind, flags, opts);
        session.run(deleted).await.map_err(failed)?;

        if session.capability.contains(&Capability::UidPlus) {
            let expunge = imap_message_expunge_uid(io, session.handle, set);
            session.run(expunge).await.map_err(failed)?;
        } else {
            debug!(
                "server lacks UIDPLUS, skipping UID EXPUNGE; messages stay flagged \\Deleted in \
                the source"
            );
        }

        Ok(done)
    }
}

impl<V: ImapRunIo + Yields<ProcessExec>> PimMessageTrash<V> for ImapPimBackend {
    /// The one mailbox the listing marks `\Trash` (RFC 6154), refused when
    /// several are.
    async fn mailbox_trash(&mut self, io: Io<V>) -> Result<Option<String>> {
        let listed = self.mailbox_list(io, false).await?.mailboxes;
        let listed = listed.iter().map(|m| (m.id.as_str(), m.role.clone()));
        pim_mailbox_role(PimMailboxRole::Trash, listed)
    }

    async fn mailbox_resolve(&mut self, io: Io<V>, mailbox: &str) -> Result<String> {
        self.resolve(io, mailbox).await
    }

    /// `UID STORE`s `\Deleted` on the UIDs of the mailbox, then with
    /// `UIDPLUS` `UID EXPUNGE`s them when any was found (RFC 4315), else
    /// leaves them flagged. A refused `SELECT` reads as in [`refused`].
    async fn message_expunge(
        &mut self,
        io: Io<V>,
        mailbox: &str,
        ids: &[&str],
    ) -> Result<PimMessagesDeleted> {
        let set = uids(ids)?;
        let session = self.session(io).await?;
        select(io, session, mailbox).await?;

        let flags = vec![Flag::Deleted];
        let found = store(io, session, set.clone(), StoreType::Add, flags, ids.len()).await?;
        let done = reached(ids, &found);
        let removes = session.capability.contains(&Capability::UidPlus);
        if removes && done.count > 0 {
            let expunge = imap_message_expunge_uid(io, session.handle, set);
            session.run(expunge).await.map_err(failed)?;
        }

        let deletion = match removes {
            true => PimDeletion::Removed,
            false => PimDeletion::Flagged,
        };
        let (count, errors) = (done.count, done.errors);
        Ok(PimMessagesDeleted {
            deletion,
            count,
            errors,
        })
    }
}

/// The IMAP flag of a flag: a system flag, else its keyword as
/// [`imap_messages_keyword`] makes it.
fn flag(flag: &PimFlag) -> Flag<'static> {
    match flag.iana {
        Some(PimFlagIana::Seen) => Flag::Seen,
        Some(PimFlagIana::Answered) => Flag::Answered,
        Some(PimFlagIana::Flagged) => Flag::Flagged,
        Some(PimFlagIana::Draft) => Flag::Draft,
        Some(PimFlagIana::Deleted) => Flag::Deleted,
        _ => imap_messages_keyword(&flag.raw),
    }
}

/// A refused `SELECT` or `APPEND`: `mailbox-not-found` on `NONEXISTENT` or
/// `TRYCREATE`, or on a plain `NO` for a mailbox the server does not
/// list, the refusal kept as the first cause.
async fn refused<V: ImapRunIo>(
    io: Io<V>,
    session: &mut ImapSession,
    mailbox: &str,
    err: ImapClientError,
) -> PimError {
    let missing = match err.status() {
        Some(status) if status.kind == StatusKind::No => match &status.code {
            Some(code) => imap_mailboxes_code_missing(code),
            None => imap_mailboxes_names(io, session).await.is_ok_and(|rows| {
                !rows
                    .iter()
                    .any(|(listed, _)| imap_mailboxes_same(listed, mailbox))
            }),
        },
        _ => false,
    };

    match missing {
        true => {
            let text = format!("IMAP mailbox `{mailbox}` not found");
            PimError::wrapped(PimErrorCode::MailboxNotFound, text, &err)
        }
        false => failed(err),
    }
}

/// `SELECT`s a mailbox, a refusal read as in [`refused`].
async fn select<V: ImapRunIo>(
    io: Io<V>,
    session: &mut ImapSession,
    mailbox: &str,
) -> Result<ImapMailboxSelectData> {
    let selected = parse_mailbox(mailbox)?;
    let select = imap_mailbox_select(io, session.handle, selected, Default::default());
    match session.run(select).await {
        Ok(selected) => Ok(selected.into_data("SELECT")),
        Err(err) => Err(refused(io, session, mailbox, err).await),
    }
}

/// `UID COPY`s `set` to `target`, named `to`, a refusal read as in
/// [`refused`]: the source UIDs `COPYUID` names when at most `limit`, else
/// those of `set` a `UID SEARCH` finds.
async fn copy<V: ImapRunIo>(
    io: Io<V>,
    session: &mut ImapSession,
    set: SequenceSet,
    target: ImapMailbox<'static>,
    to: &str,
    limit: usize,
) -> Result<Vec<NonZeroU32>> {
    let opts = ImapMessageCopyOptions { uid: true };
    let copy = imap_message_copy(io, session.handle, set.clone(), target, opts);
    match session.run(copy).await {
        Ok(Some(copy_uid)) if copy_uid.count() <= limit as u64 => {
            Ok(Vec::from_iter(copy_uid.pairs().map(|(source, _)| source)))
        }
        Ok(_) => present(io, session, set).await,
        Err(err) => Err(refused(io, session, to, err).await),
    }
}

/// `UID STORE`s `flags` on `set` as `kind` says: the UIDs echoed back,
/// with those of `set` a `UID SEARCH` finds when fewer than `asked`.
async fn store<V: ImapRunIo>(
    io: Io<V>,
    session: &mut ImapSession,
    set: SequenceSet,
    kind: StoreType,
    flags: Vec<Flag<'static>>,
    asked: usize,
) -> Result<Vec<NonZeroU32>> {
    let opts = ImapMessageStoreOptions { uid: true };
    let stored = imap_message_store(io, session.handle, set.clone(), kind, flags, opts);
    let echoes = session
        .run(stored)
        .await
        .map_err(failed)?
        .into_data("STORE");
    let echoes = echoes.into_values().flat_map(Vec1::into_inner);
    let mut uids = Vec::from_iter(echoes.filter_map(|item| match item {
        MessageDataItem::Uid(uid) => Some(uid),
        _ => None,
    }));

    if uids.len() < asked {
        uids.extend(present(io, session, set).await?);
    }

    uids.sort_unstable();
    uids.dedup();
    Ok(uids)
}

/// The UID of `message`, just appended to `mailbox` without `APPENDUID`:
/// the highest a `UID SEARCH HEADER Message-ID` of its bracketed id finds
/// once `mailbox` is selected (a refusal read as in [`refused`]), `None`
/// without a `Message-ID` or a match.
async fn appended<V: ImapRunIo>(
    io: Io<V>,
    session: &mut ImapSession,
    mailbox: &str,
    message: &[u8],
) -> Result<Option<String>> {
    let ids = MimeCst::parse(message).root.header::<MESSAGE_ID>();
    let id = ids.and_then(|ids| ids.into_iter().next());
    let Some(id) = id.filter(|id| !id.is_empty()) else {
        debug!("no APPENDUID and no Message-ID to search, appended UID unknown");
        return Ok(None);
    };

    select(io, session, mailbox).await?;

    let astring = |text: String| {
        let invalid = |_| backend(format!("Invalid IMAP search pattern `{text}`"));
        AString::try_from(text.clone()).map_err(invalid)
    };
    let key = SearchKey::Header(astring("Message-ID".into())?, astring(format!("<{id}>"))?);
    let opts = ImapMessageSearchOptions { uid: true };
    let search = imap_message_search(io, session.handle, Vec1::from(key), opts);
    let uids = session
        .run(search)
        .await
        .map_err(failed)?
        .into_data("SEARCH");

    let uid = uids.into_iter().max().map(|uid| uid.to_string());
    if uid.is_none() {
        debug!("no APPENDUID and no match for {id}, appended UID unknown");
    }
    Ok(uid)
}

/// The UIDs of `set` the selected mailbox holds, by a `UID SEARCH UID`.
async fn present<V: ImapRunIo>(
    io: Io<V>,
    session: &mut ImapSession,
    set: SequenceSet,
) -> Result<Vec<NonZeroU32>> {
    let criteria = Vec1::from(SearchKey::Uid(set));
    let opts = ImapMessageSearchOptions { uid: true };
    let search = imap_message_search(io, session.handle, criteria, opts);
    let mut uids = session
        .run(search)
        .await
        .map_err(failed)?
        .into_data("SEARCH");
    uids.sort_unstable();
    uids.dedup();
    Ok(uids)
}

/// The write on the messages of `ids` reaching the UIDs `found`.
fn reached(ids: &[&str], found: &[NonZeroU32]) -> PimMessagesDone {
    let found = |id: &str| {
        id.parse::<NonZeroU32>()
            .is_ok_and(|uid| found.contains(&uid))
    };
    pim_messages_found(ids, found)
}

/// The UID set of `ids`, each read as a number, then refused when none or
/// zero.
fn uids(ids: &[&str]) -> Result<SequenceSet> {
    let mut numbers = Vec::with_capacity(ids.len());
    for id in ids {
        let number = id.parse::<u32>();
        numbers.push(number.map_err(|_| backend(format!("Invalid message UID `{id}`")))?);
    }

    if numbers.is_empty() {
        return Err(backend(String::from("Empty UID set")));
    }

    let mut uids = Vec::with_capacity(numbers.len());
    for number in numbers {
        let uid = NonZeroU32::new(number);
        uids.push(uid.ok_or_else(|| backend(format!("Invalid message UID `{number}`")))?);
    }

    uid_set(uids)
}

/// The set of `uids`.
fn uid_set(uids: Vec<NonZeroU32>) -> Result<SequenceSet> {
    SequenceSet::try_from(uids).map_err(|_| backend(String::from("Invalid UID set")))
}

/// The IMAP mailbox of a name.
fn parse_mailbox(name: &str) -> Result<ImapMailbox<'static>> {
    let invalid = |_| backend(format!("Invalid IMAP mailbox `{name}`"));
    ImapMailbox::try_from(name.to_string()).map_err(invalid)
}

/// The server's hierarchy delimiter, `None` for a flat namespace, read off
/// `LIST "" ""` so no mailbox name goes out as a pattern (RFC 3501 section
/// 6.3.8).
async fn delimiter<V: ImapRunIo>(io: Io<V>, session: &mut ImapSession) -> Result<Option<char>> {
    let reference = ImapMailbox::try_from("").map_err(|e| backend(e.to_string()))?;
    let pattern = ListMailbox::try_from("").map_err(|e| backend(e.to_string()))?;
    let list = imap_mailbox_list(io, session.handle, reference, pattern);
    let rows = session.run(list).await.map_err(failed)?.into_data("LIST");
    let delimiter = rows
        .into_iter()
        .next()
        .and_then(|(_, delimiter, _)| delimiter);
    Ok(delimiter.map(|delimiter| delimiter.inner()))
}

/// A command that failed, its causes kept: `permission-denied` on
/// `NOPERM`, `quota-exceeded` on `OVERQUOTA` (RFC 5530 section 3), else
/// `backend`.
fn failed(err: ImapClientError) -> PimError {
    let code = match err.status().and_then(|status| status.code.as_ref()) {
        Some(Code::Other(code)) if code.inner().eq_ignore_ascii_case(b"NOPERM") => {
            PimErrorCode::PermissionDenied
        }
        Some(Code::OverQuota) => PimErrorCode::QuotaExceeded,
        _ => PimErrorCode::Backend,
    };
    PimError::caused(code, &err)
}

/// The envelope of one `FETCH` row, its id the UID, else the sequence
/// number `seq`; its header strings decoded as a message's are.
fn envelope(seq: u32, items: Vec<MessageDataItem<'static>>) -> PimEnvelope {
    let mut envelope = PimEnvelope {
        id: seq.to_string(),
        ..Default::default()
    };

    for item in items {
        match item {
            MessageDataItem::Uid(uid) => envelope.id = uid.to_string(),
            MessageDataItem::Flags(flags) => {
                let flags = flags.into_iter().filter_map(|flag| match flag {
                    FlagFetch::Flag(flag) => Some(PimFlag::from_raw(flag.to_string())),
                    FlagFetch::Recent => None,
                });
                envelope.flags = pim_flags(flags);
            }
            MessageDataItem::Envelope(env) => {
                let subject = env.subject.into_option();
                envelope.subject = subject.map(|subject| pim_header_decode(subject.as_ref()));
                let date = env.date.into_option();
                envelope.date = date.and_then(|date| pim_date(&latin(date.as_ref())));
                let id = env.message_id.into_option();
                envelope.message_id = id.and_then(|id| pim_message_id(&latin(id.as_ref())));
                let ids = env.in_reply_to.into_option();
                envelope.in_reply_to =
                    ids.map_or_else(Vec::new, |ids| pim_message_ids(&latin(ids.as_ref())));
                envelope.from = addresses(&env.from);
                envelope.to = addresses(&env.to);
            }
            MessageDataItem::Rfc822Size(size) => envelope.size = Some(size.into()),
            MessageDataItem::BodyStructure(body) => {
                envelope.has_attachment = Some(has_attachment(&body, false));
            }
            _ => {}
        }
    }

    envelope
}

/// The addresses of an `ENVELOPE` list, the markers of a group (a `NIL`
/// host, RFC 3501 section 7.4.2) left out; a name decoded as a header is.
fn addresses(list: &[Address<'_>]) -> Vec<PimAddress> {
    let part = |part: &Option<IString>| {
        let part = part
            .as_ref()
            .map(|part| String::from_utf8_lossy(part.as_ref()));
        part.unwrap_or_default().into_owned()
    };
    let addresses = list.iter().filter(|address| address.host.0.is_some());
    let addresses = addresses.map(|address| {
        let name = address.name.0.as_ref();
        let name = name.map(|name| pim_header_decode(name.as_ref()));
        let (mailbox, host) = (part(&address.mailbox.0), part(&address.host.0));
        let email = match !mailbox.is_empty() && !host.is_empty() {
            true => format!("{mailbox}@{host}"),
            false => mailbox,
        };
        let name = name.filter(|name| !name.is_empty());
        PimAddress { name, email }
    });
    addresses.collect()
}

/// Whether a part of a body structure, or one under it, marks the message
/// as holding an attachment.
fn has_attachment(body: &BodyStructure<'_>, protocol: bool) -> bool {
    let (body, extension) = match body {
        BodyStructure::Single {
            body,
            extension_data,
        } => (body, extension_data),
        BodyStructure::Multi {
            bodies, subtype, ..
        } => {
            let mut parts = bodies.as_ref().iter().enumerate();
            return parts.any(|(index, body)| {
                let protocol = pim_part_is_protocol(subtype.as_ref(), index + 1);
                has_attachment(body, protocol)
            });
        }
    };

    let mime = match &body.specific {
        SpecificFields::Basic { r#type, subtype } => {
            pim_media_type(r#type.as_ref(), subtype.as_ref())
        }
        SpecificFields::Message { .. } => String::from("message/rfc822"),
        SpecificFields::Text { .. } => String::from("text/plain"),
    };
    let extension = extension.as_ref().and_then(|ext| ext.tail.as_ref());
    let disposition = extension.and_then(|tail| tail.disposition.as_ref());
    let disposition = disposition.map(|(kind, _)| kind.as_ref());
    let content_id = body.basic.id.0.is_some();
    pim_part_marks_attachment(&mime, disposition, content_id, protocol)
}

/// Bytes as UTF-8, else as Latin-1.
fn latin(bytes: &[u8]) -> String {
    match str::from_utf8(bytes) {
        Ok(text) => String::from(text),
        Err(_) => bytes.iter().map(|byte| char::from(*byte)).collect(),
    }
}

/// A failure the server gave no reason for, under `backend`.
fn backend(text: String) -> PimError {
    PimError::new(PimErrorCode::Backend, text)
}

/// The items an envelope fetches, `BODYSTRUCTURE` only with `attachment`.
fn item_names(attachment: bool) -> MacroOrMessageDataItemNames<'static> {
    let mut names = vec![
        MessageDataItemName::Uid,
        MessageDataItemName::Flags,
        MessageDataItemName::Envelope,
        MessageDataItemName::Rfc822Size,
    ];
    if attachment {
        names.push(MessageDataItemName::BodyStructure);
    }
    MacroOrMessageDataItemNames::MessageDataItemNames(names)
}

/// The messages of a `FETCH` answer, by sequence number.
type FetchData = BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>;

/// The messages a `FETCH` answered, an item error pushed for each line
/// that did not decode whole: a line decoded in part keeps its message
/// unless no UID names it, a line skipped whole names no message.
fn fetched(
    output: ImapCommandOutput<FetchData>,
    errors: &mut Vec<(Option<String>, PimError)>,
) -> FetchData {
    let (partial, skipped) = (output.partial.clone(), output.skipped.len());
    let mut data = output.into_data("FETCH");

    for line in partial {
        let uid = line.uid.or_else(|| {
            let items = data.get(&line.seq)?;
            items.as_ref().iter().find_map(|item| match item {
                MessageDataItem::Uid(uid) => Some(*uid),
                _ => None,
            })
        });
        if uid.is_none() {
            data.remove(&line.seq);
        }
        let names = Vec::from_iter(line.failed.iter().map(|item| item.name.as_str()));
        let text = format!("Cannot decode {} of the FETCH response", names.join(", "));
        let err = PimError::new(PimErrorCode::MessageUnreadable, text);
        errors.push((uid.map(|uid| uid.to_string()), err));
    }

    for _ in 0..skipped {
        let text = "Cannot decode a line of the FETCH response";
        errors.push((None, PimError::new(PimErrorCode::MessageUnreadable, text)));
    }

    data
}

/// Sorts item errors in the order of `ids`, an error naming none last.
fn sort_errors<'a>(
    errors: &mut [(Option<String>, PimError)],
    ids: impl Iterator<Item = &'a str> + Clone,
) {
    errors.sort_by_key(|(id, _)| {
        let id = id.as_deref();
        let place = ids.clone().position(|listed| Some(listed) == id);
        place.unwrap_or(usize::MAX)
    });
}

/// Whether to sort client-side when the configuration does not say: the
/// server lacks `SORT`, or is iCloud, whose `SORT` ignores its keys and
/// `REVERSE`, told by its `X-APPLE-REMOTE-LINKS` capability.
fn sort_fallback(capabilities: &[Capability<'_>]) -> bool {
    let icloud = capabilities.iter().any(|capability| {
        matches!(capability, Capability::Other(_))
            && capability
                .to_string()
                .eq_ignore_ascii_case("X-APPLE-REMOTE-LINKS")
    });

    icloud || !crate::has_imap_capability!(capabilities, Sort(_))
}

/// The `SORT` criterion of an order, `REVERSE DATE` without one.
fn sort_criterion(sort: Option<&PimSearchSort>) -> SortCriterion {
    let Some(sort) = sort else {
        return SortCriterion {
            reverse: true,
            key: SortKey::Date,
        };
    };

    let key = match sort.key {
        PimSearchSortKey::Date => SortKey::Date,
        PimSearchSortKey::From => SortKey::From,
        PimSearchSortKey::Subject => SortKey::Subject,
    };
    SortCriterion {
        reverse: sort.descending,
        key,
    }
}

/// The `SEARCH` keys of a filter, `ALL` without one, a root `and` sent as
/// the list of its keys.
fn search_keys(filter: Option<&PimSearchFilter>) -> Result<Vec1<SearchKey<'static>>> {
    let Some(filter) = filter else {
        return Ok(Vec1::from(SearchKey::All));
    };

    match search_key(filter, false, true)? {
        SearchKey::And(keys) => Ok(keys),
        key => Ok(Vec1::from(key)),
    }
}

/// The search key of `filter` or of its negation, pushed down to single
/// keys; an instant is searched by its [`InstantBand`] when `root`, on
/// the chain of `and` from the root, else refused.
fn search_key(filter: &PimSearchFilter, negated: bool, root: bool) -> Result<SearchKey<'static>> {
    use PimSearchFilter as Q;

    let or = |left, right| Ok(SearchKey::Or(Box::new(left), Box::new(right)));
    let key = match filter {
        Q::Not(inner) => return search_key(inner, !negated, false),
        Q::And(left, right) if !negated => {
            let left = search_key(left, false, root)?;
            return and_key(left, search_key(right, false, root)?);
        }
        Q::And(left, right) => {
            return or(
                search_key(left, true, false)?,
                search_key(right, true, false)?,
            );
        }
        Q::Or(left, right) if !negated => {
            return or(
                search_key(left, false, false)?,
                search_key(right, false, false)?,
            );
        }
        Q::Or(left, right) => {
            let left = search_key(left, true, false)?;
            return and_key(left, search_key(right, true, false)?);
        }
        Q::AfterInstant(_) | Q::BeforeInstant(_) if !root => {
            let reason = "IMAP searches days alone, so an instant holds on the chain of `and` from the root alone";
            return Err(pim_search_unsupported(filter, reason));
        }
        Q::AfterInstant(instant) => {
            SearchKey::SentSince(imap_date(InstantBand::of(instant).first)?)
        }
        Q::BeforeInstant(instant) => {
            SearchKey::SentBefore(imap_date(InstantBand::of(instant).end)?)
        }
        Q::Address(pattern) => return address_key(&pattern.text, negated),
        Q::Date(date) => SearchKey::SentOn(imap_date(*date)?),
        Q::AfterDate(date) => SearchKey::SentSince(imap_date(date.succ_opt().unwrap_or(*date))?),
        Q::BeforeDate(date) => SearchKey::SentBefore(imap_date(*date)?),
        Q::From(pattern) => SearchKey::From(astring(&pattern.text)?),
        Q::To(pattern) => SearchKey::To(astring(&pattern.text)?),
        Q::Cc(pattern) => SearchKey::Cc(astring(&pattern.text)?),
        Q::Bcc(pattern) => SearchKey::Bcc(astring(&pattern.text)?),
        Q::Subject(pattern) => SearchKey::Subject(astring(&pattern.text)?),
        Q::Body(pattern) => SearchKey::Body(astring(&pattern.text)?),
        Q::Text(pattern) => SearchKey::Text(astring(&pattern.text)?),
        Q::MessageId(id) => SearchKey::Header(astring("Message-ID")?, astring(&format!("<{id}>"))?),
        Q::Attachment => {
            let reason = "IMAP SEARCH has no key for attachments";
            return Err(pim_search_unsupported(filter, reason));
        }
        Q::Flag(flag) => flag_key(flag)?,
    };

    match negated {
        true => Ok(SearchKey::Not(Box::new(key))),
        false => Ok(key),
    }
}

/// Two keys under `AND`, a side that is an `AND` already giving its keys
/// rather than a nested list.
fn and_key(left: SearchKey<'static>, right: SearchKey<'static>) -> Result<SearchKey<'static>> {
    let mut keys = Vec::new();
    for key in [left, right] {
        match key {
            SearchKey::And(inner) => keys.extend(inner.into_inner()),
            key => keys.push(key),
        }
    }
    and_keys(keys)
}

/// Keys under `AND`.
fn and_keys(keys: Vec<SearchKey<'static>>) -> Result<SearchKey<'static>> {
    let keys = Vec1::try_from(keys).map_err(|_| backend(String::from("Empty IMAP search")))?;
    Ok(SearchKey::And(keys))
}

/// The `address` clause: an `OR` of `FROM`, `TO`, `CC` and `BCC`, or
/// negated, the four negated keys under `AND`.
fn address_key(pattern: &str, negated: bool) -> Result<SearchKey<'static>> {
    let [from, to, cc, bcc] = [
        SearchKey::From(astring(pattern)?),
        SearchKey::To(astring(pattern)?),
        SearchKey::Cc(astring(pattern)?),
        SearchKey::Bcc(astring(pattern)?),
    ];

    if negated {
        let keys = [from, to, cc, bcc].map(|key| SearchKey::Not(Box::new(key)));
        return and_keys(Vec::from(keys));
    }

    let cc_or_bcc = SearchKey::Or(Box::new(cc), Box::new(bcc));
    let to_or_rest = SearchKey::Or(Box::new(to), Box::new(cc_or_bcc));
    Ok(SearchKey::Or(Box::new(from), Box::new(to_or_rest)))
}

/// The key of a flag, a keyword of the IANA registry going by its
/// canonical spelling: `flag junk` searches `$Junk`.
fn flag_key(flag: &PimFlag) -> Result<SearchKey<'static>> {
    let raw = match flag.iana {
        Some(PimFlagIana::Seen) => return Ok(SearchKey::Seen),
        Some(PimFlagIana::Answered) => return Ok(SearchKey::Answered),
        Some(PimFlagIana::Flagged) => return Ok(SearchKey::Flagged),
        Some(PimFlagIana::Draft) => return Ok(SearchKey::Draft),
        Some(PimFlagIana::Deleted) => return Ok(SearchKey::Deleted),
        Some(iana) => PimFlag::from_iana(iana).raw,
        None => flag.raw.clone(),
    };

    let invalid = |_| backend(format!("Invalid IMAP keyword `{raw}`"));
    Ok(SearchKey::Keyword(
        Atom::try_from(raw.clone()).map_err(invalid)?,
    ))
}

/// A search pattern as an IMAP astring.
fn astring(pattern: &str) -> Result<AString<'static>> {
    let invalid = |_| backend(format!("Invalid IMAP search pattern `{pattern}`"));
    AString::try_from(String::from(pattern)).map_err(invalid)
}

/// A date as the IMAP date a search key takes.
fn imap_date(date: NaiveDate) -> Result<ImapNaiveDate> {
    let invalid = |_| backend(format!("Invalid IMAP date `{date}`"));
    ImapNaiveDate::try_from(date).map_err(invalid)
}

/// The days whose messages may be sent on either side of an instant, a
/// `Date:` day being in its own offset (UTC-12:00 to UTC+14:00): from the
/// day before the instant's UTC day to, excluded, the second day after.
struct InstantBand {
    /// The first day of the band.
    first: NaiveDate,
    /// The day after its last.
    end: NaiveDate,
}

impl InstantBand {
    fn of(instant: &DateTime<FixedOffset>) -> Self {
        let day = instant.naive_utc().date();
        Self {
            first: day.pred_opt().unwrap_or(day),
            end: day.succ_opt().and_then(|day| day.succ_opt()).unwrap_or(day),
        }
    }
}

/// The instants on the chain of `and` from the root, which a message of
/// their band is checked against once its date is fetched.
fn root_instants(filter: Option<&PimSearchFilter>) -> Vec<&PimSearchFilter> {
    match filter {
        Some(PimSearchFilter::And(left, right)) => {
            let mut instants = root_instants(Some(left));
            instants.extend(root_instants(Some(right)));
            instants
        }
        Some(instant @ (PimSearchFilter::AfterInstant(_) | PimSearchFilter::BeforeInstant(_))) => {
            vec![instant]
        }
        _ => Vec::new(),
    }
}

/// The message ids on the chain of `and` from the root, which a fetched
/// envelope is checked against.
fn root_message_ids(filter: Option<&PimSearchFilter>) -> Vec<&str> {
    match filter {
        Some(PimSearchFilter::And(left, right)) => {
            let mut ids = root_message_ids(Some(left));
            ids.extend(root_message_ids(Some(right)));
            ids
        }
        Some(PimSearchFilter::MessageId(id)) => vec![id.as_str()],
        _ => Vec::new(),
    }
}

/// The UIDs under `criteria` an instant does not hold: those of each
/// [`InstantBand`], `UID SEARCH`ed then their `ENVELOPE` `UID FETCH`ed 255
/// at a time, dated on its wrong side, or undated.
async fn outside_instants<V: ImapRunIo>(
    io: Io<V>,
    session: &mut ImapSession,
    criteria: &Vec1<SearchKey<'static>>,
    instants: &[&PimSearchFilter],
) -> Result<BTreeSet<NonZeroU32>> {
    let mut banded = BTreeSet::new();

    for instant in instants {
        let (PimSearchFilter::AfterInstant(at) | PimSearchFilter::BeforeInstant(at)) = instant
        else {
            continue;
        };
        let band = InstantBand::of(at);
        let mut keys = criteria.as_ref().to_vec();
        keys.push(SearchKey::SentSince(imap_date(band.first)?));
        keys.push(SearchKey::SentBefore(imap_date(band.end)?));
        let keys = Vec1::try_from(keys).map_err(|_| backend(String::from("Empty IMAP search")))?;
        let opts = ImapMessageSearchOptions { uid: true };
        let found = imap_message_search(io, session.handle, keys, opts);
        banded.extend(
            session
                .run(found)
                .await
                .map_err(failed)?
                .into_data("SEARCH"),
        );
    }

    let banded = Vec::from_iter(banded);
    let mut outside = BTreeSet::new();

    for chunk in banded.chunks(255) {
        let names = vec![MessageDataItemName::Uid, MessageDataItemName::Envelope];
        let names = MacroOrMessageDataItemNames::MessageDataItemNames(names);
        let opts = ImapMessageFetchOptions {
            uid: true,
            ..Default::default()
        };
        let fetch = imap_message_fetch(io, session.handle, uid_set(chunk.to_vec())?, names, opts);
        let output = session.run(fetch).await.map_err(failed)?.into_data("FETCH");

        for (seq, items) in output {
            let envelope = envelope(seq.get(), items.into_inner());
            let Ok(uid) = envelope.id.parse() else {
                continue;
            };
            let holds = instants
                .iter()
                .all(|instant| match (instant, envelope.date) {
                    (PimSearchFilter::AfterInstant(at), Some(date)) => date > *at,
                    (PimSearchFilter::BeforeInstant(at), Some(date)) => date < *at,
                    _ => false,
                });
            if !holds {
                outside.insert(uid);
            }
        }
    }

    Ok(outside)
}

/// Page `page`, from 1, of `size` of the sorted UIDs in their order, a
/// UID listed twice kept at its first place (Fastmail can answer a `SORT`
/// under `OR` and `NOT` with one UID twice); and whether a page follows.
fn page_uids(uids: Vec<NonZeroU32>, page: u32, size: Option<u32>) -> (Vec<NonZeroU32>, bool) {
    let mut seen = BTreeSet::new();
    let uids = Vec::from_iter(uids.into_iter().filter(|uid| seen.insert(*uid)));
    let total = uids.len();
    let more = size
        .filter(|size| *size > 0)
        .is_some_and(|size| u64::from(page.max(1)) * u64::from(size) < total as u64);
    let start = (page.max(1) as usize - 1).saturating_mul(size.unwrap_or(0) as usize);

    if start >= total {
        return (Vec::new(), more);
    }

    let end = match size {
        Some(size) => start.saturating_add(size as usize).min(total),
        None => total,
    };
    (uids[start..end].to_vec(), more)
}
