//! # PIM
//!
//! IMAP as a backend of io-pim's contract: [`ImapPimBackend`] lists the
//! mailboxes and the envelopes of an account, searches them, reads a
//! message and adds one
//! to a mailbox, copies, moves and deletes messages and writes their
//! flags, over the session it keeps between calls, its secret asked of
//! the host when the session opens.
//!
//! It declares what it serves, each capability with its level and its
//! note (io-pim's `PimCapabilities`), the others answered `Unsupported`,
//! and its session opens before a command, kept alive with `NOOP` and
//! told lost once a failure left it out of step (`PimSession`).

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
use io_free::io::Io;
use io_net::NetAsk;
use io_pim::{
    capability::{
        PimCapabilities, PimCapability as C, PimSearchOption as O,
        PimSupport::{self, Full, None as Not, Partial, Server},
    },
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
            PimMessageTrash, PimMessagesDeleted, PimMessagesDone, PimSubmit, pim_messages_found,
        },
        part::{pim_media_type, pim_part_is_protocol, pim_part_marks_attachment},
        search::{
            PimEnvelopeSearch, PimSearch, PimSearchFilter, PimSearchSort, PimSearchSortKey,
            pim_search_unsupported,
        },
        vacation::{PimVacationGet, PimVacationSet},
    },
    sasl::PimSasl,
    secret::{PimSecretForget, PimSecretIo},
    session::PimSession,
};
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
        noop::imap_noop,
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

/// Where a server matching substrings differs from whole words.
const SUBSTRING: &str = "a substring as the server matches it, where the query matches whole words, a prefix sent as its stem and a phrase as one string; RFC 3501 asks for a case-insensitive substring, some servers (Cyrus, Fastmail) match whole words, so a prefix finds only the whole word there and a phrase its words in any order";

/// What a keyword flag needs.
const KEYWORD_PERMANENT: &str = "a keyword, kept only when the mailbox's `PERMANENTFLAGS` lists it or `\\*` (RFC 3501 section 7.1)";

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
/// calls, on which a caller may also run any IMAP command.
pub struct ImapPimBackend {
    /// The account.
    pub config: ImapPimConfig,
    /// The session kept between calls.
    pub session: Option<ImapSession>,
}

impl ImapPimBackend {
    /// The kept session unless a failure lost it, else a new one, the lost
    /// one closed, its secret asked of the host. A start failing closes
    /// its stream, and tells the host of the secret the server refused.
    pub async fn session<V: ImapRunIo + PimSecretIo>(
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
            io.r#yield::<PimSecretForget, _, _>(user.secret, |()| ())
                .await;
        }

        Err(session(err))
    }

    /// The mailbox a name stands for: a role other than the inbox read
    /// off the listing (the mailbox of that id, else the one carrying the
    /// role, else the name as is), any other name as is.
    async fn resolve<V: ImapRunIo + PimSecretIo>(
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

    /// `APPEND`s the message with `flags` to the mailbox, a role other
    /// than the inbox read off the listing; its id the UID `APPENDUID`
    /// names, else the highest a search on its `Message-ID` finds, a
    /// failed search failing the addition when `strict`. A refused
    /// `APPEND` reads as a refused `SELECT`.
    async fn append<V: ImapRunIo + PimSecretIo>(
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

impl PimCapabilities for ImapPimBackend {
    const CAPABILITIES: &'static [(C, PimSupport)] = &[
        (C::MailboxList, Full),
        (C::EnvelopeList, Full),
        (C::MessageRead, Full),
        (C::AttachmentList, Full),
        (C::MessageMove, Full),
        (C::FlagsSeen, Full),
        (C::FlagsFlagged, Full),
        (C::Search(O::Text), Partial(SUBSTRING)),
        (C::Search(O::Title), Partial(SUBSTRING)),
        (C::Search(O::Body), Partial(SUBSTRING)),
        (C::Search(O::From), Partial(SUBSTRING)),
        (C::Search(O::To), Partial(SUBSTRING)),
        (C::Search(O::Cc), Partial(SUBSTRING)),
        (C::Search(O::Bcc), Partial(SUBSTRING)),
        (C::Search(O::With), Partial(SUBSTRING)),
        (C::Search(O::IsRead), Full),
        (C::Search(O::IsFlagged), Full),
        (C::Search(O::IsAnswered), Full),
        (C::Search(O::IsDraft), Full),
        (C::Search(O::Tag), Full),
        (
            C::Search(O::HasAttachment),
            Not("IMAP SEARCH has no attachment key"),
        ),
        (C::Search(O::Date), Full),
        (
            C::Search(O::DateInstant),
            Partial("on the chain of `and` from the root alone, the server comparing days"),
        ),
        (
            C::Search(O::Mid),
            Partial(
                "exact on the chain of `and` from the root, a substring match under `or` and `not`",
            ),
        ),
        (C::Search(O::SortNewestFirst), Full),
        (C::Search(O::SortOldestFirst), Full),
        (C::Search(O::SortTitle), Full),
        (
            C::Search(O::SortSender),
            Partial("by the mailbox of the first `From:` address (RFC 5256)"),
        ),
        (
            C::Search(O::SortRelevance),
            Not("no ranking without an index; a pimdir store's index ranks"),
        ),
        (
            C::EnvelopeSearch,
            Partial(
                "text as the server matches it: RFC 3501 asks for a case-insensitive substring, some servers (Cyrus, Fastmail) match whole words",
            ),
        ),
        (C::MailboxCreate, Full),
        (C::MailboxRename, Full),
        (
            C::MailboxDelete,
            Partial(
                "a mailbox holding others is refused by the servers keeping inferior names (RFC 3501 section 6.3.4)",
            ),
        ),
        (C::FlagsImportant, Server(KEYWORD_PERMANENT)),
        (C::FlagsJunk, Server(KEYWORD_PERMANENT)),
        (
            C::Vacation,
            Not(
                "IMAP holds no auto-reply; `himalaya sieve` writes a vacation script (RFC 5230), which has no date window",
            ),
        ),
        (C::MessageAdd, Full),
        (C::MessageCopy, Full),
        (
            C::MessageRemove,
            Server(
                "UIDPLUS (RFC 4315) removes them; without it they are flagged `\\Deleted`, the expunge left owing",
            ),
        ),
        (
            C::MessageTrash,
            Server("`mailbox.alias.trash`, else the mailbox the server marks `\\Trash` (RFC 6154)"),
        ),
        (C::FlagsAnswered, Full),
        (C::FlagsDraft, Full),
    ];
}

impl<V: ImapRunIo + PimSecretIo> PimSession<V> for ImapPimBackend {
    /// The kept session unless lost, else a new one ([`Self::session`]).
    async fn session_open(&mut self, io: Io<V>) -> Result<()> {
        self.session(io).await.map(drop)
    }

    /// `NOOP` on the kept session, nothing without one.
    async fn session_keep(&mut self, io: Io<V>) -> Result<()> {
        let Some(session) = &mut self.session else {
            return Ok(());
        };

        let noop = session.run(imap_noop(io, session.handle)).await;
        noop.map(drop)
            .map_err(|err| PimError::caused(PimErrorCode::Session, &err))
    }

    /// Whether a failure left the kept session out of step.
    fn session_lost(&self) -> bool {
        self.session.as_ref().is_some_and(ImapSession::is_lost)
    }
}

impl<V> PimSubmit<V> for ImapPimBackend {}

impl<V> PimVacationGet<V> for ImapPimBackend {}

impl<V> PimVacationSet<V> for ImapPimBackend {}

impl<V: ImapRunIo + PimSecretIo> PimMailboxList<V> for ImapPimBackend {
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

impl<V: ImapRunIo + PimSecretIo> PimMailboxCreate<V> for ImapPimBackend {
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

impl<V: ImapRunIo + PimSecretIo> PimMailboxRename<V> for ImapPimBackend {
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

impl<V: ImapRunIo + PimSecretIo> PimMailboxDelete<V> for ImapPimBackend {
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

impl<V: ImapRunIo + PimSecretIo> PimEnvelopeList<V> for ImapPimBackend {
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

impl<V: ImapRunIo + PimSecretIo> PimEnvelopeSearch<V> for ImapPimBackend {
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
        let fallback = imap_pim_sort_fallback(fallback, &session.capability);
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

impl<V: ImapRunIo + PimSecretIo> PimMessageGet<V> for ImapPimBackend {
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

impl<V: ImapRunIo + PimSecretIo> PimMessageAdd<V> for ImapPimBackend {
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

    /// `APPEND`s the copy of a message just sent, a failed UID lookup
    /// leaving its id unknown.
    async fn message_file(
        &mut self,
        io: Io<V>,
        mailbox: &str,
        message: &[u8],
        flags: &[PimFlag],
    ) -> Result<Option<String>> {
        self.append(io, mailbox, message, flags, false).await
    }
}

impl<V: ImapRunIo + PimSecretIo> PimFlagWrite<V> for ImapPimBackend {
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

impl<V: ImapRunIo + PimSecretIo> PimMessageCopy<V> for ImapPimBackend {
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

impl<V: ImapRunIo + PimSecretIo> PimMessageMove<V> for ImapPimBackend {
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

impl<V: ImapRunIo + PimSecretIo> PimMessageTrash<V> for ImapPimBackend {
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

/// Whether to sort client-side (RFC 5256): as `configured`, else when the
/// server lacks `SORT` or is iCloud, whose `SORT` ignores its keys and
/// `REVERSE`, told by its `X-APPLE-REMOTE-LINKS` capability.
pub fn imap_pim_sort_fallback(configured: Option<bool>, capabilities: &[Capability<'_>]) -> bool {
    if let Some(configured) = configured {
        return configured;
    }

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

#[cfg(test)]
mod tests {
    use core::{future::Future, pin::pin};

    use alloc::{boxed::Box, collections::VecDeque, format, string::String, vec, vec::Vec};

    use chrono::{DateTime, NaiveDate};
    use imap_codec::imap_types::{core::Atom, response::Capability};
    use io_free::{
        buffer::{Handle, ReadBuffer},
        io::Io,
        pump::{Pump, PumpState},
        vocab,
    };
    use io_net::{NetAnswer, NetOutput, NetYield};
    use io_pim::{
        error::{PimError, Result},
        mail::{
            flag::{PimFlag, PimFlagAdd},
            mailbox::{PimMailboxCreate, PimMailboxDelete, PimMailboxList},
            message::{
                PimDeletion, PimMessageAdd, PimMessageDelete, PimMessageGet, PimMessageMove,
            },
            search::{
                PimEnvelopeSearch, PimSearch, PimSearchFilter, PimSearchSort, PimSearchSortKey,
                PimSearchText,
            },
        },
        sasl::{PimSasl, PimSaslUser},
        secret::{PimSecretForget, PimSecretGet, PimSecretKey},
    };
    use io_random::RandomBytes;
    use secrecy::SecretString;

    use crate::{
        client::ImapSession,
        coroutine::IMAP_TAG_LEN,
        pim::*,
        session::{ImapSessionOpenOptions, ImapSessionTransport},
    };

    vocab! {
        Hand, HandYield, HandOutput {
            Net(group io_net::net_group),
            Random(RandomBytes),
            SecretGet(PimSecretGet),
            SecretForget(PimSecretForget),
        }
    }

    const IO: Io<Hand> = Io::new();

    /// Runs `coroutine` over [`Hand`], each read answered with the next of
    /// `reads`, the tags drawn `A1`, `A2` and so on, each secret asked
    /// `pass`: its output and the lines it wrote, with a line in angle
    /// brackets for each connection, closing and secret request.
    fn hand<F: Future>(reads: &[&str], coroutine: F) -> (F::Output, Vec<String>) {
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
                HandYield::Random(len) => {
                    assert_eq!(IMAP_TAG_LEN, len, "a binding draws tags only");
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
                HandYield::Net(NetYield::Connect(_)) => {
                    written.extend_from_slice(b"<connect>\r\n");
                    answer.reply(HandOutput::Net(NetOutput::Connect(Ok(Handle(0)))));
                }
                HandYield::Net(NetYield::Close(_)) => {
                    written.extend_from_slice(b"<close>\r\n");
                    answer.reply(HandOutput::Net(NetOutput::Close(Ok(()))));
                }
                HandYield::SecretGet(PimSecretKey(key)) => {
                    written.extend_from_slice(format!("<get {key}>\r\n").as_bytes());
                    let secret = SecretString::from("pass");
                    answer.reply(HandOutput::SecretGet(Ok(secret)));
                }
                HandYield::SecretForget(PimSecretKey(key)) => {
                    written.extend_from_slice(format!("<forget {key}>\r\n").as_bytes());
                    answer.reply(HandOutput::SecretForget(()));
                }
                _ => panic!("a binding asks no other request"),
            }
        };

        assert!(reads.is_empty(), "{} reads never asked", reads.len());
        let written = String::from_utf8(written).unwrap();
        let lines = written.split_terminator("\r\n").map(String::from);
        (output, lines.collect())
    }

    /// A backend over a kept session advertising `capabilities`, sorting
    /// on the server.
    fn backend(capabilities: &[&'static str]) -> ImapPimBackend {
        let mut session = ImapSession::new(Handle(0));
        session.capability = Vec::from_iter(capabilities.iter().map(|name| match *name {
            "MOVE" => Capability::Move,
            "UIDPLUS" => Capability::UidPlus,
            "SORT" => Capability::Sort(None),
            name => Capability::from(Atom::try_from(name).unwrap()),
        }));
        let transport = ImapSessionTransport::Tcp {
            host: String::from("localhost"),
            port: 143,
        };
        let config = ImapPimConfig {
            transport,
            session: ImapSessionOpenOptions::default(),
            sasl: None,
            sort_fallback: Some(false),
        };
        ImapPimBackend {
            config,
            session: Some(session),
        }
    }

    const SELECTED: &str = "* 3 EXISTS\r\nA1 OK [READ-WRITE] SELECT completed\r\n";

    fn word(text: &str) -> PimSearchText {
        let text = String::from(text);
        PimSearchText {
            text,
            phrase: false,
            prefix: false,
        }
    }

    fn day(day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(2026, 11, day).unwrap()
    }

    fn and(left: PimSearchFilter, right: PimSearchFilter) -> PimSearchFilter {
        PimSearchFilter::And(Box::new(left), Box::new(right))
    }

    fn not(inner: PimSearchFilter) -> PimSearchFilter {
        PimSearchFilter::Not(Box::new(inner))
    }

    /// The lines a search of INBOX writes, its `SORT` answering nothing,
    /// `extra` answering what follows.
    fn search(
        filter: Option<&PimSearchFilter>,
        sort: Option<&PimSearchSort>,
        extra: &[&str],
    ) -> (Result<PimEnvelopes>, Vec<String>) {
        let mut backend = backend(&["SORT"]);
        let search = PimSearch { filter, sort };
        let mut reads = vec![SELECTED, "* SORT\r\nA2 OK SORT completed\r\n"];
        reads.extend(extra);
        hand(
            &reads,
            backend.envelope_search(IO, "INBOX", &search, 1, Some(10), false),
        )
    }

    fn sort_line(filter: Option<&PimSearchFilter>, sort: Option<&PimSearchSort>) -> String {
        let (searched, lines) = search(filter, sort, &[]);
        assert!(searched.unwrap().envelopes.is_empty());
        assert_eq!(vec!["A1 SELECT INBOX"], lines[..1]);
        lines[1].clone()
    }

    #[test]
    fn a_search_without_filter_nor_order_sorts_all_by_reverse_date() {
        assert_eq!(
            "A2 UID SORT (REVERSE DATE) UTF-8 ALL",
            sort_line(None, None)
        );
        let sort = PimSearchSort {
            key: PimSearchSortKey::Subject,
            descending: false,
        };
        assert_eq!(
            "A2 UID SORT (SUBJECT) UTF-8 ALL",
            sort_line(None, Some(&sort))
        );
    }

    /// iCloud reads `NOT OR a b` as all and refuses `NOT (a b)`.
    #[test]
    fn a_negation_reaches_single_keys_alone() {
        use PimSearchFilter as Q;

        let both = |left, right| and(Q::From(word(left)), Q::Subject(word(right)));
        let either = Q::Or(Box::new(Q::From(word("a"))), Box::new(Q::To(word("b"))));
        let line = sort_line(Some(&not(both("a", "b"))), None);
        assert_eq!(
            "A2 UID SORT (REVERSE DATE) UTF-8 OR NOT FROM a NOT SUBJECT b",
            line
        );
        let line = sort_line(Some(&not(either)), None);
        assert_eq!("A2 UID SORT (REVERSE DATE) UTF-8 NOT FROM a NOT TO b", line);
    }

    #[test]
    fn an_address_searches_the_four_address_fields() {
        let address = PimSearchFilter::Address(word("bob"));
        let line = sort_line(Some(&address), None);
        let keys = "OR FROM bob OR TO bob OR CC bob BCC bob";
        assert_eq!(
            alloc::format!("A2 UID SORT (REVERSE DATE) UTF-8 {keys}"),
            line
        );
        let line = sort_line(Some(&not(PimSearchFilter::Address(word("bob")))), None);
        let keys = "NOT FROM bob NOT TO bob NOT CC bob NOT BCC bob";
        assert_eq!(
            alloc::format!("A2 UID SORT (REVERSE DATE) UTF-8 {keys}"),
            line
        );
    }

    /// A day after reads from the next one; a registered keyword by its
    /// canonical spelling; a message id bracketed.
    #[test]
    fn dates_flags_and_message_ids_lower_to_their_keys() {
        use PimSearchFilter as Q;

        let filter = and(
            and(Q::AfterDate(day(24)), Q::BeforeDate(day(24))),
            and(
                and(Q::Date(day(24)), Q::Flag(PimFlag::from_raw("junk"))),
                and(
                    Q::Flag(PimFlag::from_raw("\\seen")),
                    Q::MessageId("a@b".into()),
                ),
            ),
        );
        let keys = "SENTSINCE \"25-Nov-2026\" SENTBEFORE \"24-Nov-2026\" SENTON \
            \"24-Nov-2026\" KEYWORD $Junk SEEN HEADER Message-ID <a@b>";
        let line = sort_line(Some(&filter), None);
        assert_eq!(
            alloc::format!("A2 UID SORT (REVERSE DATE) UTF-8 {keys}"),
            line
        );
    }

    /// An instant on the chain of `and` from the root is searched by its
    /// band of days, then rechecked on the fetched dates.
    #[test]
    fn a_root_instant_searches_its_band_of_days() {
        let at = DateTime::parse_from_rfc3339("2026-11-24T23:30:00-02:00").unwrap();
        let filter = PimSearchFilter::AfterInstant(at);
        let band = "* SEARCH\r\nA3 OK SEARCH completed\r\n";
        let (searched, lines) = search(Some(&filter), None, &[band]);
        assert!(searched.unwrap().envelopes.is_empty());
        let sort = "A2 UID SORT (REVERSE DATE) UTF-8 SENTSINCE \"24-Nov-2026\"";
        let band = "A3 UID SEARCH SENTSINCE \"24-Nov-2026\" SENTSINCE \"24-Nov-2026\" \
            SENTBEFORE \"27-Nov-2026\"";
        assert_eq!(vec!["A1 SELECT INBOX", sort, band], lines);
    }

    #[test]
    fn an_instant_under_or_and_an_attachment_are_refused() {
        use PimSearchFilter as Q;

        let at = DateTime::parse_from_rfc3339("2026-11-24T10:00:00Z").unwrap();
        let either = Q::Or(Box::new(Q::BeforeInstant(at)), Box::new(Q::From(word("a"))));
        let refused = |filter: &PimSearchFilter| {
            let mut backend = backend(&["SORT"]);
            let search = PimSearch {
                filter: Some(filter),
                sort: None,
            };
            let run = backend.envelope_search(IO, "INBOX", &search, 1, None, false);
            let (searched, lines) = hand(&[SELECTED], run);
            assert_eq!(vec!["A1 SELECT INBOX"], lines);
            let Err(err) = searched else {
                panic!("searched");
            };
            (err.code.name(), err.text)
        };

        let reason = "IMAP searches days alone, so an instant holds on the chain of `and` \
            from the root alone";
        let text = alloc::format!("Cannot search `date:..2026-11-24T10:00:00+00:00`: {reason}");
        assert_eq!(("search-unsupported", text), refused(&either));
        let text =
            String::from("Cannot search `has:attachment`: IMAP SEARCH has no key for attachments");
        assert_eq!(("search-unsupported", text), refused(&Q::Attachment));
    }

    #[test]
    fn an_empty_mailbox_is_not_sorted() {
        let mut backend = backend(&["SORT"]);
        let search = PimSearch {
            filter: None,
            sort: None,
        };
        let selected = "* 0 EXISTS\r\nA1 OK SELECT completed\r\n";
        let run = backend.envelope_search(IO, "INBOX", &search, 1, None, false);
        let (searched, lines) = hand(&[selected], run);
        assert!(searched.unwrap().envelopes.is_empty());
        assert_eq!(vec!["A1 SELECT INBOX"], lines);
    }

    /// Fastmail can answer a `SORT` under `OR` and `NOT` with one UID
    /// twice.
    #[test]
    fn a_page_of_uids_keeps_each_once_at_its_first_place() {
        let uids =
            |uids: &[u32]| Vec::from_iter(uids.iter().map(|uid| NonZeroU32::new(*uid).unwrap()));
        let sorted = uids(&[5, 3, 5, 9, 3, 1]);
        assert_eq!((uids(&[5, 3]), true), page_uids(sorted.clone(), 1, Some(2)));
        assert_eq!((uids(&[5, 3]), true), page_uids(sorted.clone(), 0, Some(2)));
        assert_eq!(
            (uids(&[9, 1]), false),
            page_uids(sorted.clone(), 2, Some(2))
        );
        assert_eq!((uids(&[]), false), page_uids(sorted.clone(), 3, Some(2)));
        assert_eq!((uids(&[5, 3, 9, 1]), false), page_uids(sorted, 2, None));
    }

    /// iCloud's `SORT` ignores its keys and `REVERSE`; the configuration
    /// decides over the capabilities.
    #[test]
    fn a_search_sorts_client_side_without_sort_or_on_icloud() {
        let capabilities = |names: &[&'static str]| backend(names).session.unwrap().capability;
        let icloud = capabilities(&["SORT", "X-APPLE-REMOTE-LINKS"]);
        assert!(imap_pim_sort_fallback(None, &capabilities(&["IMAP4REV1"])));
        assert!(!imap_pim_sort_fallback(None, &capabilities(&["SORT"])));
        assert!(imap_pim_sort_fallback(None, &icloud));
        assert!(!imap_pim_sort_fallback(Some(false), &icloud));
        assert!(imap_pim_sort_fallback(Some(true), &capabilities(&["SORT"])));
    }

    /// As v3's refusal code: `NOPERM` and `OVERQUOTA` alone are coded.
    #[test]
    fn noperm_and_overquota_are_coded_inuse_is_not() {
        let list = |refusal: &str| {
            let mut backend = backend(&[]);
            let answer = alloc::format!("A1 NO [{refusal}] refused\r\n");
            let (listed, _) = hand(&[&answer], backend.mailbox_list(IO, false));
            let Err(err) = listed else {
                panic!("listed");
            };
            err.code.name()
        };
        assert_eq!("permission-denied", list("NOPERM"));
        assert_eq!("quota-exceeded", list("OVERQUOTA"));
        assert_eq!("backend", list("INUSE"));
    }

    fn get(reads: &[&str], mailbox: &str) -> (PimError, Vec<String>) {
        let mut backend = backend(&[]);
        let (got, lines) = hand(reads, backend.message_get(IO, mailbox, "7", false));
        let Err(err) = got else {
            panic!("read");
        };
        (err, lines)
    }

    #[test]
    fn a_select_refused_on_a_missing_mailbox_is_not_found() {
        for code in ["NONEXISTENT", "TRYCREATE"] {
            let answer = alloc::format!("A1 NO [{code}] no such mailbox\r\n");
            let (err, _) = get(&[&answer], "Nope");
            assert_eq!("mailbox-not-found", err.code.name());
            assert_eq!("IMAP mailbox `Nope` not found", err.text);
            assert_eq!(1, err.sources.len());
        }

        let listed = "* LIST () \"/\" INBOX\r\n* LIST () \"/\" Work\r\nA2 OK LIST done\r\n";
        let (err, lines) = get(&["A1 NO refused\r\n", listed], "Nope");
        assert_eq!("mailbox-not-found", err.code.name());
        assert_eq!(vec!["A1 SELECT Nope", "A2 LIST \"\" \"*\""], lines);
        let (err, _) = get(&["A1 NO refused\r\n", listed], "Work");
        assert_eq!("backend", err.code.name());
    }

    #[test]
    fn a_uid_the_mailbox_does_not_hold_is_not_found() {
        let (err, lines) = get(&[SELECTED, "A2 OK FETCH completed\r\n"], "INBOX");
        assert_eq!("message-not-found", err.code.name());
        assert_eq!("Message `7` not found in mailbox `INBOX`", err.text);
        assert_eq!("A2 UID FETCH 7 (FLAGS BODY.PEEK[])", lines[1]);
    }

    #[test]
    fn a_keyword_the_mailbox_cannot_keep_is_refused_before_any_write() {
        let selected = "* 3 EXISTS\r\n* OK [PERMANENTFLAGS (\\Seen $Junk)] kept\r\n\
            A1 OK SELECT completed\r\n";
        let add = |flag: &str| {
            let mut backend = backend(&[]);
            let flags = [PimFlag::from_raw(flag)];
            let run = backend.flag_add(IO, "INBOX", &["1"], &flags);
            let (added, lines) = hand(&[selected], run);
            assert_eq!(1, lines.len());
            let Err(err) = added else {
                panic!("added");
            };
            (err.code.name(), err.text)
        };

        let text = "Mailbox `INBOX` cannot keep `flags.important` (`$Important`): its \
            PERMANENTFLAGS list neither it nor `\\*`";
        assert_eq!(("unsupported", String::from(text)), add("$Important"));
        let text = "Mailbox `INBOX` cannot keep `Work`: its PERMANENTFLAGS list neither it \
            nor `\\*`";
        assert_eq!(("unsupported", String::from(text)), add("Work"));
    }

    const DELIMITER: &str = "* LIST (\\Noselect) \"/\" \"\"\r\nA1 OK LIST done\r\n";

    #[test]
    fn a_creation_refused_as_existing_is_a_duplicate() {
        let mut backend = backend(&[]);
        let exists = "A2 NO [ALREADYEXISTS] Mailbox exists\r\n";
        let run = backend.mailbox_create(IO, "Work", None);
        let (created, lines) = hand(&[DELIMITER, exists], run);
        assert_eq!(vec!["A1 LIST \"\" \"\"", "A2 CREATE Work"], lines);
        let err = created.unwrap_err();
        assert_eq!("mailbox-duplicate", err.code.name());
        assert_eq!("Cannot create mailbox `Work`: it exists already", err.text);

        let run = backend.mailbox_create(IO, "A/B", None);
        let (created, lines) = hand(&[DELIMITER], run);
        assert_eq!(1, lines.len());
        let text = "Mailbox name `A/B` must not hold `/`, the hierarchy delimiter: it names \
            one level of the hierarchy";
        assert_eq!(text, created.unwrap_err().text);
    }

    #[test]
    fn a_creation_under_a_missing_parent_is_not_found() {
        let mut backend = backend(&[]);
        let names = "* LIST () \"/\" INBOX\r\nA2 OK LIST done\r\n";
        let run = backend.mailbox_create(IO, "Sub", Some("Nope"));
        let (created, lines) = hand(&[DELIMITER, names], run);
        assert_eq!(2, lines.len());
        let err = created.unwrap_err();
        assert_eq!("mailbox-not-found", err.code.name());
        assert_eq!("IMAP mailbox `Nope` not found", err.text);
    }

    #[test]
    fn a_deletion_refused_names_the_children() {
        let mut backend = backend(&[]);
        let names = "* LIST () \"/\" INBOX\r\n* LIST () \"/\" Work\r\n\
            * LIST () \"/\" Work/A\r\n";
        let reads = [
            "A1 NO Mailbox has children\r\n",
            "* LIST (\\Noselect) \"/\" \"\"\r\nA2 OK LIST done\r\n",
            &alloc::format!("{names}A3 OK LIST done\r\n"),
            &alloc::format!("{names}A4 OK LIST done\r\n"),
        ];
        let (deleted, lines) = hand(&reads, backend.mailbox_delete(IO, "Work"));
        assert_eq!("A1 DELETE Work", lines[0]);
        let err = deleted.unwrap_err();
        assert_eq!("backend", err.code.name());
        let text = "Cannot delete IMAP mailbox `Work`: it holds `Work/A`; delete them first";
        assert_eq!(text, err.text);
    }

    const MESSAGE: &[u8] = b"Message-ID: <m@x>\r\nSubject: s\r\n\r\nbody\r\n";

    #[test]
    fn an_addition_takes_the_appenduid_else_the_highest_uid_found() {
        let mut backend = backend(&[]);
        let appended = "+ go\r\nA1 OK [APPENDUID 9 42] APPEND completed\r\n";
        let (added, lines) = hand(&[appended], backend.message_add(IO, "INBOX", MESSAGE, &[]));
        assert_eq!(Some(String::from("42")), added.unwrap());
        assert!(lines[0].starts_with("A1 APPEND INBOX "), "{lines:?}");

        let reads = [
            "+ go\r\nA1 OK APPEND completed\r\n",
            "* 3 EXISTS\r\nA2 OK SELECT completed\r\n",
            "* SEARCH 4 12 7\r\nA3 OK SEARCH completed\r\n",
        ];
        let (added, lines) = hand(&reads, backend.message_add(IO, "INBOX", MESSAGE, &[]));
        assert_eq!(Some(String::from("12")), added.unwrap());
        assert_eq!(
            "A3 UID SEARCH HEADER Message-ID <m@x>",
            lines[lines.len() - 1]
        );
    }

    /// imap-codec reads no `APPENDUID` naming UID 0, in v3 as here: the
    /// UID is searched, so v3-bugs.md's "trusts `APPENDUID 0`" does not
    /// happen on this path.
    #[test]
    fn an_appenduid_naming_uid_0_is_not_read_and_the_uid_is_searched() {
        let mut backend = backend(&[]);
        let reads = [
            "+ go\r\nA1 OK [APPENDUID 9 0] APPEND completed\r\n",
            "* 3 EXISTS\r\nA2 OK SELECT completed\r\n",
            "* SEARCH 5\r\nA3 OK SEARCH completed\r\n",
        ];
        let (added, lines) = hand(&reads, backend.message_add(IO, "INBOX", MESSAGE, &[]));
        assert_eq!("A2 SELECT INBOX", lines[lines.len() - 2]);
        assert_eq!(Some(String::from("5")), added.unwrap());
    }

    /// v3 bug kept: the message is stored, yet the addition fails, so a
    /// retry stores it twice; the copy of a sent message stays lenient.
    #[test]
    fn an_addition_whose_uid_lookup_fails_fails_but_a_filed_copy_does_not() {
        let reads = [
            "+ go\r\nA1 OK APPEND completed\r\n",
            "* 3 EXISTS\r\nA2 OK SELECT completed\r\n",
            "A3 NO SEARCH failed\r\n",
        ];
        let mut backend = backend(&[]);
        let (added, _) = hand(&reads, backend.message_add(IO, "INBOX", MESSAGE, &[]));
        assert_eq!("backend", added.unwrap_err().code.name());

        let mut backend = self::backend(&[]);
        let (filed, _) = hand(&reads, backend.message_file(IO, "INBOX", MESSAGE, &[]));
        assert_eq!(None, filed.unwrap());
    }

    #[test]
    fn a_move_onto_its_own_mailbox_moves_nothing() {
        let mut backend = backend(&["MOVE"]);
        let present = "* SEARCH 1\r\nA2 OK SEARCH completed\r\n";
        let run = backend.message_move(IO, "INBOX", "INBOX", &["1", "2"]);
        let (moved, lines) = hand(&[SELECTED, present], run);
        assert_eq!(vec!["A1 SELECT INBOX", "A2 UID SEARCH UID 1:2"], lines);
        let moved = moved.unwrap();
        assert_eq!(1, moved.count);
        let missing = Vec::from_iter(
            moved
                .errors
                .iter()
                .map(|(id, e)| (id.clone(), e.code.name())),
        );
        assert_eq!(
            vec![(Some(String::from("2")), "message-not-found")],
            missing
        );
    }

    #[test]
    fn a_move_without_move_copies_flags_and_expunges_with_uidplus() {
        let mut backend = backend(&["UIDPLUS"]);
        let reads = [
            SELECTED,
            "A2 OK [COPYUID 9 1:2 10:11] COPY completed\r\n",
            "* 1 FETCH (UID 1 FLAGS (\\Deleted))\r\n* 2 FETCH (UID 2 FLAGS (\\Deleted))\r\n\
            A3 OK STORE completed\r\n",
            "A4 OK EXPUNGE completed\r\n",
        ];
        let run = backend.message_move(IO, "INBOX", "Work", &["1", "2"]);
        let (moved, lines) = hand(&reads, run);
        let expected = [
            "A1 SELECT INBOX",
            "A2 UID COPY 1:2 Work",
            "A3 UID STORE 1:2 +FLAGS (\\Deleted)",
            "A4 UID EXPUNGE 1:2",
        ];
        assert_eq!(expected.as_slice(), lines);
        assert_eq!(2, moved.unwrap().count);
    }

    /// Without UIDPLUS the messages stay flagged, an expunge owing.
    #[test]
    fn a_deletion_in_the_trash_removes_with_uidplus_else_flags() {
        let reads = [
            SELECTED,
            "* 1 FETCH (UID 4 FLAGS (\\Deleted))\r\nA2 OK STORE completed\r\n",
            "A3 OK EXPUNGE completed\r\n",
        ];
        let mut backend = backend(&["UIDPLUS"]);
        let run = backend.message_delete(IO, "Bin", &["4"], Some("Bin"));
        let (deleted, lines) = hand(&reads, run);
        assert_eq!("A3 UID EXPUNGE 4", lines[2]);
        let deleted = deleted.unwrap().unwrap();
        assert_eq!((PimDeletion::Removed, 1), (deleted.deletion, deleted.count));

        let mut backend = self::backend(&[]);
        let run = backend.message_delete(IO, "Bin", &["4"], Some("Bin"));
        let (deleted, lines) = hand(&reads[..2], run);
        assert_eq!(2, lines.len());
        let deleted = deleted.unwrap().unwrap();
        assert_eq!((PimDeletion::Flagged, 1), (deleted.deletion, deleted.count));
    }

    /// A backend opening its session over TCP, authenticating with PLAIN
    /// under the secret of key 1.
    fn plain() -> ImapPimBackend {
        let mut backend = backend(&[]);
        backend.session = None;
        let user = PimSaslUser {
            username: String::from("me"),
            secret: PimSecretKey(1),
        };
        backend.config.sasl = Some(PimSasl::Plain {
            authzid: None,
            user,
        });
        backend
    }

    const GREETING: &str = "* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] ready\r\n";

    /// The secret is asked before connecting, once: a kept session asks
    /// nothing.
    #[test]
    fn a_session_asks_its_secret_before_connecting() {
        let mut backend = plain();
        let reads = [GREETING, "+ \r\n", "A1 OK [CAPABILITY IMAP4rev1] done\r\n"];
        let (opened, lines) = hand(&reads, backend.session(IO));
        assert!(opened.is_ok());
        assert_eq!(vec!["<get 1>", "<connect>"], lines[..2]);
        assert!(!lines.iter().any(|line| line.starts_with("<forget")));

        let (kept, lines) = hand(&[], backend.session(IO));
        assert!(kept.is_ok());
        assert!(lines.is_empty());
    }

    /// The host is told of a refused secret once the stream is closed.
    #[test]
    fn a_refused_authentication_tells_the_host_of_its_secret() {
        let mut backend = plain();
        let reads = [
            GREETING,
            "+ \r\n",
            "A1 NO [AUTHENTICATIONFAILED] refused\r\n",
        ];
        let (opened, lines) = hand(&reads, backend.session(IO));
        let Err(err) = opened else {
            panic!("a refused authentication opened a session");
        };
        assert_eq!("session", err.code.name());
        assert_eq!(vec!["<get 1>", "<connect>"], lines[..2]);
        assert_eq!(vec!["<close>", "<forget 1>"], lines[lines.len() - 2..]);
    }

    /// A failure other than a refusal keeps the secret.
    #[test]
    fn a_failed_connection_forgets_no_secret() {
        let mut backend = plain();
        let reads = [GREETING, "A1 BAD unexpected\r\n"];
        let (opened, lines) = hand(&reads, backend.session(IO));
        assert!(opened.is_err());
        assert!(!lines.iter().any(|line| line.starts_with("<forget")));
    }
}
