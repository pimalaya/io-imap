//! # PIM
//!
//! IMAP as a backend of io-pim's contract: [`ImapPimConfig`] lists the
//! mailboxes and the envelopes of an account, searches them, reads a
//! message and adds one to a mailbox, copies, moves and deletes messages
//! and writes their flags, on the [`ImapSession`] its caller lends.
//!
//! It declares what it serves, each capability with its level and its
//! note (io-pim's `PimCapabilities`), the others answered `Unsupported`.
//! It opens the session with the secret given in clear, keeps it alive
//! with `NOOP` and closes it with `LOGOUT` (`PimSessionOpen`); a session a
//! failure lost is never reopened, its commands failing. [`sync`] lists the
//! mailboxes for a caller keeping a copy of them.

pub mod sync;

use core::{error::Error, num::NonZeroU32, str, time::Duration};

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
use io_free::{
    buffer::{Handle, ReadView},
    io::Io,
    vocab::Emits,
};
use io_net::{NetAsk, NetError, NetTimeoutRefused};
use io_pim::{
    capability::{
        PimCapabilities, PimCapability as C, PimDomain, PimSearchOption as O,
        PimSupport::{self, Full, None as Not, Partial, Server},
    },
    error::{PimError, PimErrorCode, Result},
    mail::{
        envelope::{PimAddress, PimEnvelope, PimEnvelopeList, PimEnvelopeListParams, PimEnvelopes},
        flag::{
            PimFlag, PimFlagIana, PimFlagOp, PimFlagWrite, PimFlagWriteParams, PimFlagged,
            pim_flag_spellings, pim_flags,
        },
        header::{pim_date, pim_header_decode, pim_message_id, pim_message_ids},
        mailbox::{
            PimMailbox, PimMailboxCreate, PimMailboxCreateParams, PimMailboxCreated,
            PimMailboxDelete, PimMailboxDeleteParams, PimMailboxDeleted, PimMailboxList,
            PimMailboxListParams, PimMailboxRename, PimMailboxRenameParams, PimMailboxRenamed,
            PimMailboxRole, PimMailboxes, pim_mailbox_duplicate, pim_mailbox_holds,
            pim_mailbox_level, pim_mailbox_resolve, pim_mailbox_role,
        },
        message::{
            PimDeletion, PimMessage, PimMessageAdd, PimMessageAddParams, PimMessageAdded,
            PimMessageCopy, PimMessageCopyParams, PimMessageFileParams, PimMessageGet,
            PimMessageGetParams, PimMessageMove, PimMessageTrash, PimMessagesDeleted,
            PimMessagesDone, PimSubmit, pim_messages_found,
        },
        part::{pim_media_type, pim_part_is_protocol, pim_part_marks_attachment},
        search::{
            PimEnvelopeSearch, PimEnvelopeSearchParams, PimSearchFilter, PimSearchSort,
            PimSearchSortKey, pim_search_unsupported,
        },
        vacation::{PimVacationGet, PimVacationSet},
    },
    sasl::PimSasl,
    session::{PimBackend, PimSession, PimSessionOpen},
    watch::{
        PimChange, PimChanges, PimEvent, PimWatch, PimWatchEnd, PimWatchParams, PimWatchSession,
    },
};
use log::debug;
use mime::{header::marker::MESSAGE_ID, tree::cst::MimeCst};
use secrecy::SecretString;

use crate::{
    client::{ImapRunIo, ImapSession, error::ImapClientError},
    coroutine::imap_tag_next,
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
    watch::{
        ImapMailboxWatchChange, ImapMailboxWatchEvent, ImapMailboxWatchIo, ImapMailboxWatchOptions,
        ImapMailboxWatchState, imap_mailbox_watch,
    },
};

/// Where a server matching substrings differs from whole words.
const SUBSTRING: &str = "a substring, or whole words on some servers";

/// What a keyword flag needs.
const KEYWORD_PERMANENT: &str = "kept only if `PERMANENTFLAGS` allows the keyword";

/// How long the closing of a session waits on a server saying nothing
/// after its `LOGOUT`.
const LOGOUT_TIMEOUT: Duration = Duration::from_secs(5);

/// The listing a role is read off: no counts, no alias.
const LISTING: PimMailboxListParams<'static> = PimMailboxListParams {
    counts: false,
    aliases: &[],
};

/// The IMAP account: where to connect, the session options (STARTTLS,
/// SASL-IR, ALPN, the ID sent once signed in) and the SASL mechanism,
/// skipped over a local socket. It serves the capabilities on the session
/// its caller lends, on which the caller may also run any IMAP command.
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

impl ImapPimConfig {
    /// The mailbox a name stands for: a role other than the inbox read
    /// off the listing (the mailbox of that id, else the one carrying the
    /// role, else the name as is), any other name as is.
    async fn resolve<V: ImapRunIo>(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        mailbox: &str,
    ) -> Result<String> {
        let role = PimMailboxRole::known(mailbox);
        if role.is_none_or(|role| role == PimMailboxRole::Inbox) {
            return Ok(mailbox.to_string());
        }

        let listed = self.mailbox_list(io, session, &LISTING).await?.mailboxes;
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
    async fn append<V: ImapRunIo>(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimMessageAddParams<'_>,
        strict: bool,
    ) -> Result<PimMessageAdded> {
        let mailbox = self.resolve(io, session, params.mailbox).await?;
        let target = parse_mailbox(&mailbox)?;
        let opts = ImapMessageAppendOptions {
            flags: params.flags.iter().map(flag).collect(),
            ..Default::default()
        };

        let message = params.message;
        let append = imap_message_append(io, session.handle, target, message, opts);
        let appenduid = match session.run(append).await {
            Ok((_, appenduid)) => appenduid,
            Err(err) => return Err(refused(io, session, &mailbox, err).await),
        };
        if let Some((_, uid)) = appenduid {
            let id = Some(uid.to_string());
            return Ok(PimMessageAdded { id });
        }

        let id = match appended(io, session, &mailbox, message).await {
            Err(err) if !strict => {
                debug!("copy filed, its UID lookup failed: {err}");
                None
            }
            found => found?,
        };
        Ok(PimMessageAdded { id })
    }
}

impl PimBackend for ImapPimConfig {
    type Session = ImapSession;
}

impl PimSession for ImapSession {
    /// Whether an earlier command lost the connection.
    fn is_lost(&self) -> bool {
        ImapSession::is_lost(self)
    }

    /// The one stream the commands run on.
    fn handles(&self) -> Vec<Handle> {
        vec![self.handle]
    }
}

impl<V: ImapRunIo> PimSessionOpen<V> for ImapPimConfig {
    /// Connects, then starts the session with the credentials of `secret`,
    /// none over a local socket or without SASL. A start failing closes its
    /// stream, coded `secret` when the server refused the credentials.
    async fn session_open(&self, io: Io<V>, secret: Option<SecretString>) -> Result<ImapSession> {
        let (transport, opts) = (&self.transport, &self.session);
        let sasl = match (transport, &self.sasl) {
            (ImapSessionTransport::Unix(_), _) | (_, None) => None,
            (
                ImapSessionTransport::Tcp { host, port } | ImapSessionTransport::Tls { host, port },
                Some(sasl),
            ) => Some(sasl.creds(secret, host, *port)),
        };

        let session = |err: ImapSessionOpenError| {
            let err = ImapClientError::from(err);
            let code = match err.is_connection_lost() {
                true => PimErrorCode::Disconnected,
                false => PimErrorCode::Session,
            };
            PimError::originated(code, err)
        };
        let handle = imap_session_connect(io, transport, opts)
            .await
            .map_err(session)?;

        let started = imap_session_start(io, handle, transport, sasl, opts.clone()).await;
        let err = match started {
            Ok(data) => {
                let mut session = ImapSession::new(handle);
                session.capability = data.capability;
                session.qresync = data.qresync;
                return Ok(session);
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

        match refused {
            true => {
                let err = ImapClientError::from(err);
                Err(PimError::originated(PimErrorCode::Secret, err))
            }
            false => Err(session(err)),
        }
    }

    /// `NOOP` on the session.
    async fn session_keep(&self, io: Io<V>, session: &mut ImapSession) -> Result<()> {
        let noop = session.run(imap_noop(io, session.handle)).await;
        noop.map(drop)
            .map_err(|err| PimError::caused(PimErrorCode::Session, &err))
    }

    /// `LOGOUT` unless the session is lost, given up on a server silent for
    /// a few seconds, then closes its stream in any case: the `LOGOUT`
    /// failure first, else the close's.
    async fn session_close(&self, io: Io<V>, session: ImapSession) -> Result<()> {
        let logout = match session.is_lost() {
            true => Ok(()),
            false => logout(io, session.handle).await,
        };
        let closed = io.close(session.handle).await;
        let closed = closed.map_err(|err| PimError::caused(PimErrorCode::Session, &err));

        logout.and(closed)
    }
}

/// Writes `LOGOUT` and reads to its completion (RFC 3501 §3.4) or to the
/// end of the stream, whatever the server says. A host refusing a deadline
/// waits as it does for any read.
async fn logout<V: ImapRunIo>(io: Io<V>, handle: Handle) -> Result<()> {
    fn failed(err: impl Error) -> PimError {
        PimError::wrapped(PimErrorCode::Session, "IMAP LOGOUT failed", &err)
    }

    let tag = imap_tag_next(io).await.map_err(failed)?;
    let command = format!("{} LOGOUT\r\n", tag.as_ref());
    let tag = &command.as_bytes()[..=tag.as_ref().len()];
    debug!("send logout");
    io.write(handle, &[command.as_bytes()])
        .await
        .map_err(failed)?;

    let over = |view: ReadView<'_>| {
        let mut lines = view.data().split(|octet| *octet == b'\n');
        view.eof() || lines.any(|line| line.starts_with(tag))
    };

    loop {
        let read = match io.read_timeout(handle, LOGOUT_TIMEOUT, over).await {
            Err(NetError::Failed(err)) if err.is::<NetTimeoutRefused>() => {
                io.read(handle, over).await
            }
            read => read,
        };

        if read.map_err(failed)? {
            return Ok(());
        }
    }
}

impl PimCapabilities for ImapPimConfig {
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
            Partial("top-level `and` only, the server comparing days"),
        ),
        (
            C::Search(O::Mid),
            Partial("exact under `and`, a substring under `or` or `not`"),
        ),
        (C::Search(O::SortNewestFirst), Full),
        (C::Search(O::SortOldestFirst), Full),
        (C::Search(O::SortTitle), Full),
        (
            C::Search(O::SortSender),
            Partial("by the mailbox of the first `From:` address"),
        ),
        (
            C::Search(O::SortRelevance),
            Not("no ranking without a local index"),
        ),
        (C::EnvelopeSearch, Partial(SUBSTRING)),
        (C::MailboxCreate, Full),
        (C::MailboxRename, Full),
        (
            C::MailboxDelete,
            Partial("a mailbox with children refused by some servers"),
        ),
        (C::FlagsImportant, Server(KEYWORD_PERMANENT)),
        (C::FlagsJunk, Server(KEYWORD_PERMANENT)),
        (
            C::Vacation,
            Not("no auto-reply; a sieve script, without dates"),
        ),
        (C::MessageAdd, Full),
        (C::MessageCopy, Full),
        (
            C::MessageRemove,
            Server("needs UIDPLUS, else only flagged `\\Deleted`"),
        ),
        (
            C::MessageTrash,
            Server("`mailbox.alias.trash`, else the `\\Trash` mailbox"),
        ),
        (C::FlagsAnswered, Full),
        (C::FlagsDraft, Full),
    ];
}

impl<V> PimSubmit<V> for ImapPimConfig {}

impl<V> PimVacationGet<V> for ImapPimConfig {}

impl<V> PimVacationSet<V> for ImapPimConfig {}

impl<V: ImapRunIo> PimMailboxList<V> for ImapPimConfig {
    /// `LIST "" "*"` without the `\Noselect` rows, `INBOX` named `Inbox`,
    /// the role the first known special-use attribute but `\Subscribed`;
    /// with `counts`, a `STATUS (MESSAGES UNSEEN)` per mailbox. A line
    /// that does not decode or a refused `STATUS` is an item error.
    async fn mailbox_list(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimMailboxListParams<'_>,
    ) -> Result<PimMailboxes> {
        let counts = params.counts;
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

        Ok(PimMailboxes {
            mailboxes,
            errors,
            aliases: Vec::new(),
        })
    }
}

impl<V: ImapRunIo> PimMailboxCreate<V> for ImapPimConfig {
    /// `CREATE`s `name` at the top or under `parent`, a role other than the
    /// inbox read off the listing, joined by the server's delimiter;
    /// `mailbox-duplicate` on `ALREADYEXISTS` (RFC 5530 section 3) or on an
    /// uncoded refusal of a mailbox the server lists.
    async fn mailbox_create(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimMailboxCreateParams<'_>,
    ) -> Result<PimMailboxCreated> {
        let PimMailboxCreateParams { name, parent } = *params;
        let parent = match parent {
            Some(parent) => Some(self.resolve(io, session, parent).await?),
            None => None,
        };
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
            return Ok(PimMailboxCreated {
                id: Some(path.clone()),
                name: path,
            });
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

impl<V: ImapRunIo> PimMailboxRename<V> for ImapPimConfig {
    /// `RENAME`s the mailbox, a role other than the inbox read off the
    /// listing, its last level replaced by `name` along the server's
    /// delimiter. A refusal reads as a refused `SELECT`.
    async fn mailbox_rename(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimMailboxRenameParams<'_>,
    ) -> Result<PimMailboxRenamed> {
        let PimMailboxRenameParams { mailbox, name } = *params;
        let mailbox = self.resolve(io, session, mailbox).await?;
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
            Ok(()) => Ok(PimMailboxRenamed {
                id: Some(path.clone()),
                name: path,
            }),
            Err(err) => Err(refused(io, session, &mailbox, err).await),
        }
    }
}

impl<V: ImapRunIo> PimMailboxDelete<V> for ImapPimConfig {
    /// `DELETE`s the mailbox, a role other than the inbox read off the
    /// listing. A refusal reads as a refused `SELECT`, else a `NO` on a
    /// server keeping a hierarchy names the mailboxes it holds.
    async fn mailbox_delete(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimMailboxDeleteParams<'_>,
    ) -> Result<PimMailboxDeleted> {
        let mailbox = self.resolve(io, session, params.mailbox).await?;
        let delete = imap_mailbox_delete(io, session.handle, parse_mailbox(&mailbox)?);
        let Err(err) = session.run(delete).await else {
            return Ok(PimMailboxDeleted { id: mailbox });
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

impl<V: ImapRunIo> PimEnvelopeList<V> for ImapPimConfig {
    /// `SELECT`s the mailbox, a role other than the inbox read off the
    /// listing, then `FETCH`es the page counted back from its `EXISTS`,
    /// the most recent first, `BODYSTRUCTURE` only with `attachment`. A
    /// `FETCH` line that does not decode, whole or in part, is an item
    /// error, in the order of the envelopes.
    async fn envelope_list(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimEnvelopeListParams<'_>,
    ) -> Result<PimEnvelopes> {
        let (page, size, attachment) = (params.page, params.size, params.attachment);
        let mailbox = self.resolve(io, session, params.mailbox).await?;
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
        let envelopes =
            envelopes.map(|(seq, items)| imap_pim_envelope(seq.get(), items.into_inner()));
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

impl<V: ImapRunIo> PimEnvelopeSearch<V> for ImapPimConfig {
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
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimEnvelopeSearchParams<'_>,
    ) -> Result<PimEnvelopes> {
        let PimEnvelopeSearchParams {
            mailbox,
            search,
            page,
            size,
            attachment,
        } = *params;
        let mailbox = self.resolve(io, session, mailbox).await?;
        let fallback = self.sort_fallback;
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
            let envelope = imap_pim_envelope(seq.get(), items.into_inner());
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

impl<V: ImapRunIo> PimMessageGet<V> for ImapPimConfig {
    /// `SELECT`s the mailbox, a role other than the inbox read off the
    /// listing, then `UID FETCH`es the flags and `BODY[]`, peeking unless
    /// `seen`, the server then marking it seen. A line that does not decode
    /// makes it unreadable, no line not found.
    async fn message_get(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimMessageGetParams<'_>,
    ) -> Result<PimMessage> {
        let PimMessageGetParams { mailbox, id, seen } = *params;
        let mailbox = self.resolve(io, session, mailbox).await?;
        let set = uids(&[id])?;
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

impl<V: ImapRunIo> PimMessageAdd<V> for ImapPimConfig {
    /// `APPEND`s the message, a failed UID lookup failing the addition.
    async fn message_add(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimMessageAddParams<'_>,
    ) -> Result<PimMessageAdded> {
        self.append(io, session, params, true).await
    }

    /// `APPEND`s the copy of a message just sent, a failed UID lookup
    /// leaving its id unknown.
    async fn message_file(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimMessageFileParams<'_>,
    ) -> Result<PimMessageAdded> {
        self.append(io, session, &params.add, false).await
    }
}

impl<V: ImapRunIo> PimFlagWrite<V> for ImapPimConfig {
    /// `UID STORE`s `flags` on the UIDs of the mailbox, a role other than
    /// the inbox read off the listing, once `SELECT` showed it keeps every
    /// keyword: listed in `PERMANENTFLAGS` or under `\*` (RFC 3501 section
    /// 7.1). A UID neither echoed back nor found by a `UID SEARCH` is not
    /// found. A refused `SELECT` reads as in [`refused`]. Each flag is
    /// spelled as given.
    async fn flag_write(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimFlagWriteParams<'_>,
    ) -> Result<PimFlagged> {
        let PimFlagWriteParams {
            mailbox,
            ids,
            flags,
            op,
        } = *params;
        let mailbox = self.resolve(io, session, mailbox).await?;
        let set = uids(ids)?;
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
        let spellings = pim_flag_spellings(flags);
        Ok(PimFlagged {
            count,
            errors,
            spellings,
        })
    }
}

impl<V: ImapRunIo> PimMessageCopy<V> for ImapPimConfig {
    /// `UID COPY`s the UIDs from the mailbox `from` to `to`, each a role
    /// other than the inbox read off the listing; a UID neither `COPYUID`
    /// (RFC 4315 section 3) nor a `UID SEARCH` names is not found. A
    /// refused `SELECT` or `COPY` reads as in [`refused`].
    async fn message_copy(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimMessageCopyParams<'_>,
    ) -> Result<PimMessagesDone> {
        let PimMessageCopyParams { from, to, ids } = *params;
        let (from, to) = (
            self.resolve(io, session, from).await?,
            self.resolve(io, session, to).await?,
        );
        let target = parse_mailbox(&to)?;
        let set = uids(ids)?;
        select(io, session, &from).await?;

        let copied = copy(io, session, set, target, &to, ids.len()).await?;
        Ok(reached(ids, &copied))
    }
}

impl<V: ImapRunIo> PimMessageMove<V> for ImapPimConfig {
    /// `UID MOVE`s the UIDs a `UID SEARCH` finds from the mailbox `from` to
    /// `to` (RFC 6851), as many as `COPYUID` names when fewer; without
    /// `MOVE`, `UID COPY`, `\Deleted` and, with `UIDPLUS`, `UID EXPUNGE`
    /// (RFC 4315) of the UIDs copied. A move onto its own mailbox moves
    /// nothing. Refusals read as in [`PimMessageCopy`].
    async fn message_move(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimMessageCopyParams<'_>,
    ) -> Result<PimMessagesDone> {
        let PimMessageCopyParams { from, to, ids } = *params;
        let (from, to) = (
            self.resolve(io, session, from).await?,
            self.resolve(io, session, to).await?,
        );
        let target = parse_mailbox(&to)?;
        let set = uids(ids)?;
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

impl<V: ImapRunIo> PimMessageTrash<V> for ImapPimConfig {
    /// The one mailbox the listing marks `\Trash` (RFC 6154), refused when
    /// several are.
    async fn mailbox_trash(&self, io: Io<V>, session: &mut ImapSession) -> Result<Option<String>> {
        let listed = self.mailbox_list(io, session, &LISTING).await?.mailboxes;
        let listed = listed.iter().map(|m| (m.id.as_str(), m.role.clone()));
        pim_mailbox_role(PimMailboxRole::Trash, listed)
    }

    async fn mailbox_resolve(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        mailbox: &str,
    ) -> Result<String> {
        self.resolve(io, session, mailbox).await
    }

    /// `UID STORE`s `\Deleted` on the UIDs of the mailbox, then with
    /// `UIDPLUS` `UID EXPUNGE`s them when any was found (RFC 4315), else
    /// leaves them flagged. A refused `SELECT` reads as in [`refused`].
    async fn message_expunge(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        mailbox: &str,
        ids: &[&str],
    ) -> Result<PimMessagesDeleted> {
        let set = uids(ids)?;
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

impl<V> PimWatch<V> for ImapPimConfig
where
    V: ImapRunIo + ImapMailboxWatchIo + Emits<PimEvent>,
{
    /// What the watch knows of the mailbox: its UIDVALIDITY, its resync
    /// point and the flags of every message.
    type Cursor = ImapMailboxWatchState;

    /// Watches the one mailbox of `params`, a role other than the inbox
    /// read off the listing, with IDLE (RFC 2177) renewed every `idle` (the watch's
    /// default when `None`), or re-reads it every `poll`; the changes are
    /// keyed by UID. Without IDLE on the server and without `poll`,
    /// `unsupported`; so is any other set of collections, a session having
    /// one mailbox selected at a time.
    ///
    /// An interrupted wait ends the watch, the session lost so that it is
    /// closed rather than reused while still idling; so does a read
    /// interrupted in the middle of a command. A failure the network
    /// caused is coded `disconnected` and keeps the cursor, as one asking
    /// to wait does (`rate-limited`, `busy`); any other takes it away, the
    /// next watch reading the mailbox again.
    async fn watch(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        params: &PimWatchParams<'_>,
        cursor: &mut Option<ImapMailboxWatchState>,
    ) -> Result<PimWatchEnd> {
        let [collection] = params.collections else {
            let text = "IMAP watches one mailbox per session";
            return Err(PimError::new(PimErrorCode::Unsupported, text));
        };

        if collection.domain != PimDomain::Mail {
            let text = "IMAP watches mailboxes only";
            return Err(PimError::new(PimErrorCode::Unsupported, text));
        }

        let idles = session.capability.contains(&Capability::Idle);
        if !idles && params.poll.is_none() {
            let text = "IMAP server without IDLE, watch it with a poll interval";
            return Err(PimError::new(PimErrorCode::Unsupported, text));
        }

        let watched = self
            .follow(io, session, collection.name, params, cursor)
            .await;

        if let Err(err) = &watched {
            match err.code {
                PimErrorCode::Disconnected | PimErrorCode::RateLimited | PimErrorCode::Busy => {}
                _ => *cursor = None,
            }
        }

        watched.map(|()| PimWatchEnd::Interrupted)
    }
}

impl ImapPimConfig {
    /// Watches the mailbox `collection` names until the host interrupts
    /// it.
    async fn follow<V>(
        &self,
        io: Io<V>,
        session: &mut ImapSession,
        collection: &str,
        params: &PimWatchParams<'_>,
        cursor: &mut Option<ImapMailboxWatchState>,
    ) -> Result<()>
    where
        V: ImapRunIo + ImapMailboxWatchIo + Emits<PimEvent>,
    {
        let name = self.resolve(io, session, collection).await?;
        let mailbox = parse_mailbox(&name)?;
        let capability = session.capability.clone();
        let opts = ImapMailboxWatchOptions {
            idle_timeout: params.idle,
            poll: params.poll,
        };

        session.selected = None;
        let watch = imap_mailbox_watch(
            io,
            session.handle,
            &capability,
            mailbox,
            cursor,
            opts,
            |event| pim_event(collection, event),
        );

        match session.run(watch).await {
            Ok(Some(_)) => {
                debug!("watch interrupted while idling, dropping the session");
                session.lose();
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(err) if interrupted(&err) => {
                debug!("watch interrupted in a command, dropping the session");
                Ok(())
            }
            Err(err) => Err(refused(io, session, &name, err).await),
        }
    }
}

/// The PIM event of a watch event on the mailbox `collection` names: its
/// opening reads as watching, its changes keyed by UID.
fn pim_event(collection: &str, event: ImapMailboxWatchEvent) -> PimEvent {
    let changes = match event {
        ImapMailboxWatchEvent::Opened => return PimEvent::Session(PimWatchSession::Watching),
        ImapMailboxWatchEvent::Changes(changes) => changes,
    };

    let flags = |flags: Vec<Flag<'static>>| {
        let flags = flags.into_iter();
        flags
            .map(|flag| PimFlag::from_raw(flag.to_string()))
            .collect()
    };

    let changes = changes.into_iter().map(|change| match change {
        ImapMailboxWatchChange::EnvelopeAdded { uid, .. } => PimChange::Added(uid.to_string()),
        ImapMailboxWatchChange::EnvelopeRemoved { uid } => PimChange::Removed(uid.to_string()),
        ImapMailboxWatchChange::FlagsAdded { uid, flags: added } => PimChange::FlagsAdded {
            id: uid.to_string(),
            flags: flags(added),
        },
        ImapMailboxWatchChange::FlagsRemoved {
            uid,
            flags: removed,
        } => PimChange::FlagsRemoved {
            id: uid.to_string(),
            flags: flags(removed),
        },
    });

    PimEvent::Changes(PimChanges {
        domain: PimDomain::Mail,
        collection: String::from(collection),
        changes: changes.collect(),
    })
}

/// Whether the host interrupted a read of `err`'s command.
fn interrupted(err: &ImapClientError) -> bool {
    let mut source: Option<&(dyn Error + 'static)> = Some(err);

    while let Some(err) = source {
        if let Some(NetError::Interrupted) = err.downcast_ref() {
            return true;
        }

        source = err.source();
    }

    false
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
    session.selected = None;
    match session.run(select).await {
        Ok(selected) => {
            session.selected = Some(mailbox.to_string());
            Ok(selected.into_data("SELECT"))
        }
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

/// A command that failed, kept as the origin: `disconnected` when it lost the
/// connection (the stream ended, the network failed, a timeout), else
/// `permission-denied` on `NOPERM`, `quota-exceeded` on `OVERQUOTA` (RFC
/// 5530 section 3), else `backend`.
fn failed(err: ImapClientError) -> PimError {
    let code = match err.status().and_then(|status| status.code.as_ref()) {
        _ if err.is_connection_lost() => PimErrorCode::Disconnected,
        Some(Code::Other(code)) if code.inner().eq_ignore_ascii_case(b"NOPERM") => {
            PimErrorCode::PermissionDenied
        }
        Some(Code::OverQuota) => PimErrorCode::QuotaExceeded,
        _ => PimErrorCode::Backend,
    };
    PimError::originated(code, err)
}

/// The envelope of one `FETCH` row (RFC 3501 section 7.4.2), as the
/// envelope listing and search give it.
///
/// Its id is the `UID`, else the sequence number `seq`. Its header
/// strings are decoded as a message's are, the markers of a group left
/// out of its addresses. A flag spelled twice keeps its last spelling.
/// `hasAttachment` is read off the `BODYSTRUCTURE`, `None` without one.
pub fn imap_pim_envelope(seq: u32, items: Vec<MessageDataItem<'static>>) -> PimEnvelope {
    let mut envelope = PimEnvelope {
        id: seq.to_string(),
        ..Default::default()
    };

    for item in items {
        match item {
            MessageDataItem::Uid(uid) => envelope.id = uid.to_string(),
            MessageDataItem::Flags(flags) => {
                let flags = flags.into_iter().rev().filter_map(|flag| match flag {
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
        Q::Date(date) => SearchKey::SentOn(imap_date(date.day)?),
        Q::AfterDate(date) => {
            let day = date.day;
            SearchKey::SentSince(imap_date(day.succ_opt().unwrap_or(day))?)
        }
        Q::BeforeDate(date) => SearchKey::SentBefore(imap_date(date.day)?),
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
            let envelope = imap_pim_envelope(seq.get(), items.into_inner());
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
    use core::{fmt, future::Future, pin::pin, time::Duration};

    use alloc::{boxed::Box, collections::VecDeque, format, string::String, vec, vec::Vec};

    use chrono::{DateTime, NaiveDate};
    use imap_codec::{
        ResponseCodec,
        decode::Decoder,
        imap_types::{
            IntoStatic,
            core::Atom,
            response::{Capability, Data, Response},
        },
    };
    use io_free::{
        buffer::{Handle, ReadBuffer},
        io::Io,
        pump::{Pump, PumpState},
        vocab,
    };
    use io_net::{NetAnswer, NetError, NetOutput, NetRead, NetYield};
    use io_pim::{
        error::{PimError, Result},
        mail::{
            envelope::PimEnvelope,
            flag::{PimFlag, PimFlagOp, PimFlagWrite, PimFlagWriteParams},
            mailbox::{
                PimMailboxCreate, PimMailboxCreateParams, PimMailboxDelete, PimMailboxDeleteParams,
                PimMailboxList,
            },
            message::{
                PimDeletion, PimMessageAdd, PimMessageAddParams, PimMessageCopyParams,
                PimMessageDelete, PimMessageDeleteParams, PimMessageFileParams, PimMessageGet,
                PimMessageGetParams, PimMessageMove, PimSubmitOutput,
            },
            search::{
                PimEnvelopeSearch, PimEnvelopeSearchParams, PimSearch, PimSearchDay,
                PimSearchFilter, PimSearchSort, PimSearchSortKey, PimSearchText,
            },
        },
        sasl::PimSasl,
        session::{PimSession, PimSessionOpen},
        watch::{PimChange, PimEvent, PimWatch, PimWatchCollection, PimWatchEnd, PimWatchParams},
    };
    use io_random::RandomBytes;
    use io_time::{TimeNow, TimeSleep};
    use secrecy::SecretString;

    use crate::{
        client::{ImapSession, error::ImapClientError},
        coroutine::IMAP_TAG_LEN,
        pim::*,
        session::{ImapSessionOpenOptions, ImapSessionTransport},
        watch::ImapMailboxWatchState,
    };

    vocab! {
        Hand, HandYield, HandOutput {
            Net(group io_net::net_group),
            Random(RandomBytes),
        }
    }

    const IO: Io<Hand> = Io::new();

    /// A read of [`hand`] refused for the deadline it asks.
    const REFUSED: &[u8] = b"<refused>";

    /// A read of [`hand`] failing with the stream.
    const FAILED: &[u8] = b"<failed>";

    /// Runs `coroutine` over [`Hand`], each read answered with the next of
    /// `reads`, then the end of the stream, a read asking a timeout timing
    /// out, the tags drawn `A1`, `A2` and so on: its output and the lines it
    /// wrote, with a line in angle brackets for each connection and closing.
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
                    let chunk = reads.pop_front();

                    if chunk == Some(REFUSED) {
                        assert!(params.timeout.is_some());
                        answer.fail::<NetRead>(NetError::failed(NetTimeoutRefused));
                        continue;
                    }

                    if chunk == Some(FAILED) {
                        answer.fail::<NetRead>(NetError::failed(fmt::Error));
                        continue;
                    }

                    if chunk.is_none() && params.timeout.is_some() {
                        answer.fail::<NetRead>(NetError::TimedOut);
                        continue;
                    }

                    let chunk = chunk.unwrap_or_default();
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
                _ => panic!("a binding asks no other request"),
            }
        };

        assert!(reads.is_empty(), "{} reads never asked", reads.len());
        let written = String::from_utf8(written).unwrap();
        let lines = written.split_terminator("\r\n").map(String::from);
        (output, lines.collect())
    }

    /// A configuration sorting on the server, and a session lent to it
    /// advertising `capabilities`.
    fn backend(capabilities: &[&'static str]) -> (ImapPimConfig, ImapSession) {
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
        (config, session)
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

    fn day(day: u32) -> PimSearchDay {
        let day = NaiveDate::from_ymd_opt(2026, 11, day).unwrap();
        PimSearchDay {
            day,
            start: 0,
            end: 0,
        }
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
        let (config, mut session) = backend(&["SORT"]);
        let search = PimSearch { filter, sort };
        let mut reads = vec![SELECTED, "* SORT\r\nA2 OK SORT completed\r\n"];
        reads.extend(extra);
        let params = PimEnvelopeSearchParams {
            mailbox: "INBOX",
            search: &search,
            page: 1,
            size: Some(10),
            attachment: false,
        };
        let run = config.envelope_search(IO, &mut session, &params);
        hand(&reads, run)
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
            let (config, mut session) = backend(&["SORT"]);
            let search = PimSearch {
                filter: Some(filter),
                sort: None,
            };
            let params = PimEnvelopeSearchParams {
                mailbox: "INBOX",
                search: &search,
                page: 1,
                size: None,
                attachment: false,
            };
            let run = config.envelope_search(IO, &mut session, &params);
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
        let (config, mut session) = backend(&["SORT"]);
        let search = PimSearch {
            filter: None,
            sort: None,
        };
        let selected = "* 0 EXISTS\r\nA1 OK SELECT completed\r\n";
        let params = PimEnvelopeSearchParams {
            mailbox: "INBOX",
            search: &search,
            page: 1,
            size: None,
            attachment: false,
        };
        let run = config.envelope_search(IO, &mut session, &params);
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
        let capabilities = |names: &[&'static str]| backend(names).1.capability;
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
            let (config, mut session) = backend(&[]);
            let answer = alloc::format!("A1 NO [{refusal}] refused\r\n");
            let (listed, _) = hand(&[&answer], config.mailbox_list(IO, &mut session, &LISTING));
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
        let (config, mut session) = backend(&[]);
        let params = PimMessageGetParams {
            mailbox,
            id: "7",
            seen: false,
        };
        let run = config.message_get(IO, &mut session, &params);
        let (got, lines) = hand(reads, run);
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
            let (config, mut session) = backend(&[]);
            let flags = [PimFlag::from_raw(flag)];
            let params = PimFlagWriteParams {
                mailbox: "INBOX",
                ids: &["1"],
                flags: &flags,
                op: PimFlagOp::Add,
            };
            let run = config.flag_write(IO, &mut session, &params);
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

    /// IMAP writes each flag as given, its casing kept.
    #[test]
    fn a_flag_write_spells_each_flag_as_given() {
        let (config, mut session) = backend(&[]);
        let flags = ["\\seen", "$junk", "Work"].map(PimFlag::from_raw);
        let params = PimFlagWriteParams {
            mailbox: "INBOX",
            ids: &["1"],
            flags: &flags,
            op: PimFlagOp::Add,
        };
        let stored = "* 1 FETCH (UID 1 FLAGS (\\Seen $junk Work))\r\nA2 OK STORE completed\r\n";
        let run = config.flag_write(IO, &mut session, &params);
        let (written, lines) = hand(&[SELECTED, stored], run);
        assert_eq!("A2 UID STORE 1 +FLAGS (\\Seen $junk Work)", lines[1]);
        let written = written.unwrap();
        assert_eq!(1, written.count);
        assert_eq!(["\\seen", "$junk", "Work"].as_slice(), written.spellings);
    }

    const DELIMITER: &str = "* LIST (\\Noselect) \"/\" \"\"\r\nA1 OK LIST done\r\n";

    #[test]
    fn a_creation_refused_as_existing_is_a_duplicate() {
        let (config, mut session) = backend(&[]);
        let exists = "A2 NO [ALREADYEXISTS] Mailbox exists\r\n";
        let params = PimMailboxCreateParams {
            name: "Work",
            parent: None,
        };
        let run = config.mailbox_create(IO, &mut session, &params);
        let (created, lines) = hand(&[DELIMITER, exists], run);
        assert_eq!(vec!["A1 LIST \"\" \"\"", "A2 CREATE Work"], lines);
        let err = created.unwrap_err();
        assert_eq!("mailbox-duplicate", err.code.name());
        assert_eq!("Cannot create mailbox `Work`: it exists already", err.text);

        let params = PimMailboxCreateParams {
            name: "A/B",
            parent: None,
        };
        let run = config.mailbox_create(IO, &mut session, &params);
        let (created, lines) = hand(&[DELIMITER], run);
        assert_eq!(1, lines.len());
        let text = "Mailbox name `A/B` must not hold `/`, the hierarchy delimiter: it names \
            one level of the hierarchy";
        assert_eq!(text, created.unwrap_err().text);
    }

    #[test]
    fn a_creation_under_a_missing_parent_is_not_found() {
        let (config, mut session) = backend(&[]);
        let names = "* LIST () \"/\" INBOX\r\nA2 OK LIST done\r\n";
        let params = PimMailboxCreateParams {
            name: "Sub",
            parent: Some("Nope"),
        };
        let run = config.mailbox_create(IO, &mut session, &params);
        let (created, lines) = hand(&[DELIMITER, names], run);
        assert_eq!(2, lines.len());
        let err = created.unwrap_err();
        assert_eq!("mailbox-not-found", err.code.name());
        assert_eq!("IMAP mailbox `Nope` not found", err.text);
    }

    #[test]
    fn a_deletion_refused_names_the_children() {
        let (config, mut session) = backend(&[]);
        let names = "* LIST () \"/\" INBOX\r\n* LIST () \"/\" Work\r\n\
            * LIST () \"/\" Work/A\r\n";
        let reads = [
            "A1 NO Mailbox has children\r\n",
            "* LIST (\\Noselect) \"/\" \"\"\r\nA2 OK LIST done\r\n",
            &alloc::format!("{names}A3 OK LIST done\r\n"),
            &alloc::format!("{names}A4 OK LIST done\r\n"),
        ];
        let params = PimMailboxDeleteParams { mailbox: "Work" };
        let run = config.mailbox_delete(IO, &mut session, &params);
        let (deleted, lines) = hand(&reads, run);
        assert_eq!("A1 DELETE Work", lines[0]);
        let err = deleted.unwrap_err();
        assert_eq!("backend", err.code.name());
        let text = "Cannot delete IMAP mailbox `Work`: it holds `Work/A`; delete them first";
        assert_eq!(text, err.text);
    }

    const MESSAGE: &[u8] = b"Message-ID: <m@x>\r\nSubject: s\r\n\r\nbody\r\n";

    const INBOX: PimMessageAddParams<'static> = PimMessageAddParams {
        mailbox: "INBOX",
        message: MESSAGE,
        flags: &[],
    };

    #[test]
    fn an_addition_takes_the_appenduid_else_the_highest_uid_found() {
        let (config, mut session) = backend(&[]);
        let appended = "+ go\r\nA1 OK [APPENDUID 9 42] APPEND completed\r\n";
        let run = config.message_add(IO, &mut session, &INBOX);
        let (added, lines) = hand(&[appended], run);
        assert_eq!(Some(String::from("42")), added.unwrap().id);
        assert!(lines[0].starts_with("A1 APPEND INBOX "), "{lines:?}");

        let reads = [
            "+ go\r\nA1 OK APPEND completed\r\n",
            "* 3 EXISTS\r\nA2 OK SELECT completed\r\n",
            "* SEARCH 4 12 7\r\nA3 OK SEARCH completed\r\n",
        ];
        let run = config.message_add(IO, &mut session, &INBOX);
        let (added, lines) = hand(&reads, run);
        assert_eq!(Some(String::from("12")), added.unwrap().id);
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
        let (config, mut session) = backend(&[]);
        let reads = [
            "+ go\r\nA1 OK [APPENDUID 9 0] APPEND completed\r\n",
            "* 3 EXISTS\r\nA2 OK SELECT completed\r\n",
            "* SEARCH 5\r\nA3 OK SEARCH completed\r\n",
        ];
        let run = config.message_add(IO, &mut session, &INBOX);
        let (added, lines) = hand(&reads, run);
        assert_eq!("A2 SELECT INBOX", lines[lines.len() - 2]);
        assert_eq!(Some(String::from("5")), added.unwrap().id);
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
        let (config, mut session) = backend(&[]);
        let run = config.message_add(IO, &mut session, &INBOX);
        let (added, _) = hand(&reads, run);
        assert_eq!("backend", added.unwrap_err().code.name());

        let (config, mut session) = backend(&[]);
        let sent = PimSubmitOutput::default();
        let params = PimMessageFileParams {
            add: INBOX,
            sent: &sent,
        };
        let (filed, _) = hand(&reads, config.message_file(IO, &mut session, &params));
        assert_eq!(None, filed.unwrap().id);
    }

    #[test]
    fn a_move_onto_its_own_mailbox_moves_nothing() {
        let (config, mut session) = backend(&["MOVE"]);
        let present = "* SEARCH 1\r\nA2 OK SEARCH completed\r\n";
        let params = PimMessageCopyParams {
            from: "INBOX",
            to: "INBOX",
            ids: &["1", "2"],
        };
        let run = config.message_move(IO, &mut session, &params);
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
        let (config, mut session) = backend(&["UIDPLUS"]);
        let reads = [
            SELECTED,
            "A2 OK [COPYUID 9 1:2 10:11] COPY completed\r\n",
            "* 1 FETCH (UID 1 FLAGS (\\Deleted))\r\n* 2 FETCH (UID 2 FLAGS (\\Deleted))\r\n\
            A3 OK STORE completed\r\n",
            "A4 OK EXPUNGE completed\r\n",
        ];
        let params = PimMessageCopyParams {
            from: "INBOX",
            to: "Work",
            ids: &["1", "2"],
        };
        let run = config.message_move(IO, &mut session, &params);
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
        let params = PimMessageDeleteParams {
            mailbox: "Bin",
            ids: &["4"],
            trash: Some("Bin"),
        };
        let (config, mut session) = backend(&["UIDPLUS"]);
        let run = config.message_delete(IO, &mut session, &params);
        let (deleted, lines) = hand(&reads, run);
        assert_eq!("A3 UID EXPUNGE 4", lines[2]);
        let deleted = deleted.unwrap().unwrap();
        assert_eq!((PimDeletion::Removed, 1), (deleted.deletion, deleted.count));

        let (config, mut session) = backend(&[]);
        let run = config.message_delete(IO, &mut session, &params);
        let (deleted, lines) = hand(&reads[..2], run);
        assert_eq!(2, lines.len());
        let deleted = deleted.unwrap().unwrap();
        assert_eq!((PimDeletion::Flagged, 1), (deleted.deletion, deleted.count));
    }

    /// A session a failure lost runs no command: the capability fails
    /// without a line written nor a connection asked.
    #[test]
    fn a_capability_on_a_lost_session_fails_without_opening_one() {
        let (config, mut session) = backend(&[]);
        let lose = session.run(async { Err::<(), _>(ImapClientError::ConnectionLost) });
        let (lost, _) = hand(&[], lose);
        assert!(lost.is_err());
        assert!(PimSession::is_lost(&session));

        let (listed, lines) = hand(&[], config.mailbox_list(IO, &mut session, &LISTING));
        assert!(listed.is_err());
        assert!(lines.is_empty(), "{lines:?}");
    }

    /// A configuration opening its session over TCP, authenticating with
    /// PLAIN as `me`.
    fn plain() -> ImapPimConfig {
        let (mut config, _) = backend(&[]);
        config.sasl = Some(PimSasl::Plain {
            authzid: None,
            authcid: String::from("me"),
        });
        config
    }

    const GREETING: &str = "* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN] ready\r\n";

    /// The secret given in clear reaches the `AUTHENTICATE PLAIN`
    /// response, `\0me\0pass` in base64.
    #[test]
    fn a_session_opens_with_the_secret_given_in_clear() {
        let config = plain();
        let reads = [GREETING, "+ \r\n", "A1 OK [CAPABILITY IMAP4rev1] done\r\n"];
        let secret = Some(SecretString::from("pass"));
        let (opened, lines) = hand(&reads, config.session_open(IO, secret));
        let session = opened.unwrap();
        assert_eq!(vec![Handle(0)], session.handles());
        let expected = ["<connect>", "A1 AUTHENTICATE PLAIN", "AG1lAHBhc3M="];
        assert_eq!(expected.as_slice(), lines);
    }

    /// The credentials refused, the stream is closed and nothing follows.
    #[test]
    fn a_refused_authentication_fails_coded_secret() {
        let config = plain();
        let reads = [
            GREETING,
            "+ \r\n",
            "A1 NO [AUTHENTICATIONFAILED] refused\r\n",
        ];
        let secret = Some(SecretString::from("pass"));
        let (opened, lines) = hand(&reads, config.session_open(IO, secret));
        let Err(err) = opened else {
            panic!("a refused authentication opened a session");
        };
        assert_eq!("secret", err.code.name());
        assert_eq!(Some("<close>"), lines.last().map(String::as_str));
    }

    /// A start failing other than by a refusal, a command rejected, keeps
    /// the `session` code; the stream ending before the greeting is coded
    /// `disconnected`.
    #[test]
    fn a_failed_start_fails_coded_session_or_disconnected() {
        for (reads, code) in [
            ([GREETING, "A1 BAD unexpected\r\n"].as_slice(), "session"),
            (&[], "disconnected"),
        ] {
            let secret = Some(SecretString::from("pass"));
            let (opened, lines) = hand(reads, plain().session_open(IO, secret));
            let Err(err) = opened else {
                panic!("a failed start opened a session");
            };
            assert_eq!(code, err.code.name());
            assert_eq!(Some("<close>"), lines.last().map(String::as_str));
        }
    }

    /// `LOGOUT`, then the stream closed; a lost session is only closed.
    #[test]
    fn a_session_closes_with_logout_then_its_stream() {
        let (config, session) = backend(&[]);
        let bye = ["* BYE logging out\r\n", "A1 OK LOGOUT completed\r\n"];
        let (closed, lines) = hand(&bye, config.session_close(IO, session));
        assert!(closed.is_ok());
        assert_eq!(vec!["A1 LOGOUT", "<close>"], lines);

        let (config, mut session) = backend(&[]);
        let lose = session.run(async { Err::<(), _>(ImapClientError::ConnectionLost) });
        let _ = hand(&[], lose);
        let (closed, lines) = hand(&[], config.session_close(IO, session));
        assert!(closed.is_ok());
        assert_eq!(vec!["<close>"], lines);
    }

    /// A server that never answers `LOGOUT` holds the closing for a time
    /// only, whatever the host waits for a reply.
    #[test]
    fn a_closing_does_not_wait_for_ever() {
        let (config, session) = backend(&[]);
        let (closed, lines) = hand(&[], config.session_close(IO, session));
        let err = closed.unwrap_err();
        assert_eq!("IMAP LOGOUT failed", err.text);
        assert_eq!(vec!["Network request timed out"], err.sources);
        assert_eq!(vec!["A1 LOGOUT", "<close>"], lines);
    }

    /// A host refusing a deadline reads the answer to `LOGOUT` under its
    /// own.
    #[test]
    fn a_closing_reads_on_a_host_without_deadlines() {
        let (config, session) = backend(&[]);
        let bye = "* BYE logging out\r\n";
        let reads = ["<refused>", bye, "<refused>", "A1 OK LOGOUT completed\r\n"];
        let (closed, lines) = hand(&reads, config.session_close(IO, session));
        closed.unwrap();
        assert_eq!(vec!["A1 LOGOUT", "<close>"], lines);
    }

    /// A stream that failed is not read again: its next read could wait as
    /// long as the host does.
    #[test]
    fn a_closing_reads_a_failed_stream_once() {
        let (config, session) = backend(&[]);
        let (closed, lines) = hand(&["<failed>"], config.session_close(IO, session));
        assert_eq!("IMAP LOGOUT failed", closed.unwrap_err().text);
        assert_eq!(vec!["A1 LOGOUT", "<close>"], lines);
    }

    /// The envelope of an untagged `FETCH` answer.
    fn fetched_envelope(line: &[u8]) -> PimEnvelope {
        let (_, response) = ResponseCodec::new().decode(line).unwrap();
        let Response::Data(Data::Fetch { seq, items }) = response else {
            panic!("not a FETCH answer: {response:?}");
        };
        imap_pim_envelope(seq.get(), items.into_static().into_inner())
    }

    #[test]
    fn an_envelope_decodes_its_header_strings_as_a_message() {
        let envelope = fetched_envelope(
            b"* 1 FETCH (UID 7 ENVELOPE (NIL \
            \"=?UTF-8?Q?=F0=9F?= =?UTF-8?Q?=98=82?=\" \
            (({24}\r\n\x93Ann\x94 =?UTF-8?Q?=C3=A9?= NIL \"a\" \"example.org\")) \
            NIL NIL NIL NIL NIL NIL NIL))\r\n",
        );

        assert_eq!("7", envelope.id);
        assert_eq!(Some("\u{1f602}"), envelope.subject.as_deref());
        let from = &envelope.from[0];
        assert_eq!(Some("\u{201c}Ann\u{201d} \u{e9}"), from.name.as_deref());
        assert_eq!("a@example.org", from.email);
    }

    /// RFC 3501 section 7.4.2: a group lists its members alone, an empty
    /// one none.
    #[test]
    fn an_envelope_group_lists_its_members_alone() {
        let envelope = fetched_envelope(
            b"* 1 FETCH (ENVELOPE (NIL NIL \
            ((NIL NIL \"a\" \"x.org\")) NIL NIL \
            ((NIL NIL \"undisclosed-recipients\" NIL)(NIL NIL NIL NIL)\
            (NIL NIL \"Team\" NIL)(\"Bob\" NIL \"b\" \"x.org\")(NIL NIL NIL NIL)) \
            NIL NIL NIL NIL))\r\n",
        );

        assert_eq!("1", envelope.id);
        let to = Vec::from_iter(envelope.to.iter().map(|a| (a.name.as_deref(), &*a.email)));
        assert_eq!(vec![(Some("Bob"), "b@x.org")], to);
    }

    /// The last of two spellings of one flag is kept, a `\Recent` dropped.
    #[test]
    fn a_flag_spelled_twice_keeps_its_last_spelling() {
        let envelope = fetched_envelope(b"* 1 FETCH (FLAGS (\\Seen Work \\Recent $seen work))\r\n");

        let flags = Vec::from_iter(envelope.flags.iter().map(|flag| flag.raw.as_str()));
        assert_eq!(vec!["$seen", "work"], flags);
    }

    /// The `BODYSTRUCTURE` answers of Dovecot 2.4.5, each with whether it
    /// marks the message as holding an attachment.
    #[test]
    fn an_attachment_is_read_off_the_body_structure() {
        const TEXT: &str =
            r#"("text" "plain" ("charset" "utf-8") NIL NIL "7bit" 5 0 NIL NIL NIL NIL)"#;
        let mixed = |part: &str| format!(r#"({TEXT}{part} "mixed" ("boundary" "b") NIL NIL NIL)"#);
        let rows = [
            (
                "a part disposed as attachment",
                mixed(
                    r#"("application" "pdf" ("name" "a.pdf") NIL NIL "base64" 12 NIL ("attachment" ("filename" "a.pdf")) NIL NIL)"#,
                ),
                true,
            ),
            (
                "a single binary part without disposition",
                String::from(
                    r#"("application" "pdf" ("name" "a.pdf") NIL NIL "base64" 14 NIL NIL NIL NIL)"#,
                ),
                true,
            ),
            (
                "an attached message without disposition",
                mixed(
                    r#"("message" "rfc822" NIL NIL NIL "7bit" 44 (NIL "inner" ((NIL NIL "c" "example.org")) ((NIL NIL "c" "example.org")) ((NIL NIL "c" "example.org")) NIL NIL NIL NIL NIL) ("text" "plain" ("charset" "us-ascii") NIL NIL "7bit" 5 0 NIL NIL NIL NIL) 3 NIL NIL NIL NIL)"#,
                ),
                true,
            ),
            (
                "a binary part disposed inline",
                mixed(
                    r#"("application" "pdf" ("name" "a.pdf") NIL NIL "base64" 12 NIL ("inline" ("filename" "a.pdf")) NIL NIL)"#,
                ),
                false,
            ),
            (
                "an image disposed inline",
                String::from(
                    r#"(("text" "html" ("charset" "utf-8") NIL NIL "7bit" 17 0 NIL NIL NIL NIL)("image" "png" NIL "<i>" NIL "base64" 12 NIL ("inline" NIL) NIL NIL) "related" ("boundary" "b") NIL NIL NIL)"#,
                ),
                false,
            ),
            (
                "a text part disposed as attachment",
                mixed(
                    r#"("text" "csv" ("name" "a.csv" "charset" "us-ascii") NIL NIL "7bit" 3 0 NIL ("attachment" ("filename" "a.csv")) NIL NIL)"#,
                ),
                true,
            ),
            (
                "a text body",
                String::from(
                    r#"("text" "plain" ("charset" "utf-8") NIL NIL "7bit" 7 1 NIL NIL NIL NIL)"#,
                ),
                false,
            ),
            (
                "the bodies of an alternative",
                format!(
                    r#"({TEXT}("text" "html" ("charset" "utf-8") NIL NIL "7bit" 12 0 NIL NIL NIL NIL) "alternative" ("boundary" "b") NIL NIL NIL)"#
                ),
                false,
            ),
            (
                "an image named by a content id",
                String::from(
                    r#"(("text" "html" ("charset" "utf-8") NIL NIL "7bit" 17 0 NIL NIL NIL NIL)("image" "png" NIL "<i>" NIL "base64" 12 NIL NIL NIL NIL) "related" ("boundary" "b") NIL NIL NIL)"#,
                ),
                false,
            ),
            (
                "a bare image",
                mixed(r#"("image" "png" ("name" "a.png") NIL NIL "base64" 12 NIL NIL NIL NIL)"#),
                true,
            ),
            (
                "a bare signature",
                format!(
                    r#"({TEXT}("application" "pgp-signature" ("name" "signature.asc") NIL NIL "7bit" 29 NIL NIL NIL NIL) "signed" ("protocol" "application/pgp-signature" "micalg" "pgp-sha256" "boundary" "b") NIL NIL NIL)"#
                ),
                false,
            ),
            (
                "a signature disposed as attachment",
                format!(
                    r#"({TEXT}("application" "pkcs7-signature" ("name" "smime.p7s") NIL NIL "base64" 12 NIL ("attachment" ("filename" "smime.p7s")) NIL NIL) "signed" ("protocol" "application/pkcs7-signature" "micalg" "sha-256" "boundary" "b") NIL NIL NIL)"#
                ),
                false,
            ),
            (
                "an attachment under a signature",
                format!(
                    r#"(({TEXT}("application" "pdf" ("name" "a.pdf") NIL NIL "base64" 12 NIL ("attachment" ("filename" "a.pdf")) NIL NIL) "mixed" ("boundary" "c") NIL NIL NIL)("application" "pgp-signature" ("name" "signature.asc") NIL NIL "7bit" 29 NIL NIL NIL NIL) "signed" ("protocol" "application/pgp-signature" "micalg" "pgp-sha256" "boundary" "b") NIL NIL NIL)"#
                ),
                true,
            ),
            (
                "the parts of an encrypted message",
                String::from(
                    r#"(("application" "pgp-encrypted" NIL NIL NIL "7bit" 10 NIL NIL NIL NIL)("application" "octet-stream" NIL NIL NIL "7bit" 27 NIL NIL NIL NIL) "encrypted" ("protocol" "application/pgp-encrypted" "boundary" "b") NIL NIL NIL)"#,
                ),
                false,
            ),
            (
                "an unknown disposition",
                mixed(
                    r#"("text" "plain" ("charset" "us-ascii") NIL NIL "7bit" 3 0 NIL ("x-foo" NIL) NIL NIL)"#,
                ),
                true,
            ),
            (
                "an empty type, a Content-Type the server cannot read",
                mixed(r#"("" "" NIL NIL NIL "base64" 12 NIL NIL NIL NIL)"#),
                false,
            ),
            (
                "a binary part without extension data",
                String::from(r#"("application" "pdf" NIL NIL NIL "base64" 14)"#),
                true,
            ),
            (
                "a text part without extension data",
                String::from(r#"("text" "csv" NIL NIL NIL "7bit" 3 0)"#),
                false,
            ),
            (
                "a multipart sent as a single part",
                String::from(r#"("multipart" "mixed" NIL NIL NIL "7bit" 3)"#),
                false,
            ),
            (
                "a text body in upper case",
                String::from(
                    r#"("TEXT" "PLAIN" ("CHARSET" "UTF-8") NIL NIL "7BIT" 7 1 NIL NIL NIL NIL)"#,
                ),
                false,
            ),
            (
                "a binary part in upper case",
                String::from(r#"("APPLICATION" "PDF" NIL NIL NIL "BASE64" 14 NIL NIL NIL NIL)"#),
                true,
            ),
            (
                "a binary part disposed inline in upper case",
                String::from(
                    r#"("APPLICATION" "PDF" NIL NIL NIL "BASE64" 14 NIL ("INLINE" NIL) NIL NIL)"#,
                ),
                false,
            ),
        ];

        for (row, structure, expected) in rows {
            let line = format!("* 1 FETCH (BODYSTRUCTURE {structure})\r\n");
            let envelope = fetched_envelope(line.as_bytes());
            assert_eq!(Some(expected), envelope.has_attachment, "{row}");
        }
        assert_eq!(
            None,
            fetched_envelope(b"* 1 FETCH (UID 2)\r\n").has_attachment
        );
    }

    vocab! {
        Watching, WatchingYield, WatchingOutput {
            Net(group io_net::net_group),
            Random(RandomBytes),
            Now(TimeNow),
            Sleep(TimeSleep),
        }
        events: PimEvent
    }

    /// Watches INBOX on `session` over [`Watching`], each read answered
    /// with the next of `reads`, then interrupted: its output, the lines
    /// it wrote and the events it emitted, each named.
    fn watched(
        session: &mut ImapSession,
        reads: &[&str],
        cursor: &mut Option<ImapMailboxWatchState>,
    ) -> (Result<PimWatchEnd>, Vec<String>, Vec<String>) {
        let inbox = PimWatchCollection {
            domain: PimDomain::Mail,
            name: "INBOX",
        };
        watched_all(session, reads, cursor, &[inbox])
    }

    /// Watches `collections` as [`watched`] does INBOX.
    fn watched_all(
        session: &mut ImapSession,
        reads: &[&str],
        cursor: &mut Option<ImapMailboxWatchState>,
        collections: &[PimWatchCollection<'_>],
    ) -> (Result<PimWatchEnd>, Vec<String>, Vec<String>) {
        let (config, _) = backend(&[]);
        let params = PimWatchParams {
            collections,
            poll: None,
            idle: None,
        };
        let io = Io::<Watching>::new();
        let watch = pin!(config.watch(io, session, &params, cursor));
        let mut buffer = ReadBuffer::new(1024, 64 * 1024);
        let mut pump = Pump::<Watching, _, _>::new(watch, &mut buffer);
        let mut reads = VecDeque::from_iter(reads.iter().map(|read| read.as_bytes()));
        let (mut written, mut events, mut tags) = (Vec::new(), Vec::new(), 0u64);

        let output = loop {
            let (request, mut answer) = match pump.resume_with(|event| events.push(named(event))) {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            match request {
                WatchingYield::Random(len) => {
                    tags += 1;
                    assert_eq!(IMAP_TAG_LEN, len, "a binding draws tags only");
                    answer.reply(WatchingOutput::Random(Ok(tags.to_be_bytes().to_vec())));
                }
                WatchingYield::Now(()) => answer.reply(WatchingOutput::Now(Duration::ZERO)),
                WatchingYield::Net(NetYield::Write(params)) => {
                    written.extend_from_slice(&params.bytes);
                    answer.reply(WatchingOutput::Net(NetOutput::Write(Ok(()))));
                }
                WatchingYield::Net(NetYield::Read(params)) => match reads.pop_front() {
                    Some(chunk) => {
                        let spare = answer.spare(params.handle).expect("read buffer full");
                        spare[..chunk.len()].copy_from_slice(chunk);
                        answer.filled(params.handle, chunk.len());
                    }
                    None => answer.fail::<NetRead>(NetError::Interrupted),
                },
                _ => panic!("a watch asks no other request"),
            }
        };

        let written = String::from_utf8(written).unwrap();
        let lines = written.lines().map(String::from).collect();
        (output, lines, events)
    }

    fn named(event: PimEvent) -> String {
        match event {
            PimEvent::Session(session) => format!("{session:?}"),
            PimEvent::Changes(batch) => {
                assert_eq!("INBOX", batch.collection);
                let changes = batch.changes.iter().map(|change| match change {
                    PimChange::Added(id) => format!("+{id}"),
                    PimChange::Removed(id) => format!("-{id}"),
                    PimChange::Edited(id) => format!("~{id}"),
                    PimChange::FlagsAdded { id, flags } => format!("{id}+{}", flags[0].raw),
                    PimChange::FlagsRemoved { id, flags } => format!("{id}-{}", flags[0].raw),
                });
                changes.collect::<Vec<_>>().join(" ")
            }
        }
    }

    fn examined(tag: &str) -> String {
        format!(
            "* 1 EXISTS\r\n\
             * OK [UIDVALIDITY 7] uid validity\r\n\
             {tag} OK [READ-ONLY] EXAMINE completed\r\n"
        )
    }

    /// An arrival reaches the application as a PIM change keyed by UID,
    /// the opening as watching; an IDLE the host interrupts ends the
    /// watch, the session lost so that it is closed rather than reused.
    #[test]
    fn a_watch_emits_pim_changes_and_ends_when_interrupted() {
        let (_, mut session) = backend(&["IDLE"]);
        let mut cursor = None;
        let reads = [
            examined("A1"),
            String::from("* 1 FETCH (UID 1 FLAGS ())\r\nA2 OK done\r\n"),
            String::from("+ idling\r\n"),
            String::from("* 2 EXISTS\r\n"),
            String::from("A3 OK IDLE terminated\r\n"),
            examined("A4"),
            String::from("* 1 FETCH (UID 1 FLAGS (\\Seen))\r\n"),
            String::from("* 2 FETCH (UID 2 FLAGS ())\r\nA5 OK done\r\n"),
            String::from("+ idling\r\n"),
        ];
        let reads: Vec<_> = reads.iter().map(String::as_str).collect();
        let (output, lines, events) = watched(&mut session, &reads, &mut cursor);

        assert!(output.is_ok(), "{output:?}");
        assert_eq!(["Watching", "1+\\Seen +2"], events[..]);
        assert_eq!(Some("A6 IDLE"), lines.last().map(String::as_str));
        assert!(session.is_lost());
        assert_eq!(2, cursor.unwrap().flags.len());
    }

    /// What a watch of INBOX knows, one message read.
    fn known() -> ImapMailboxWatchState {
        let (_, mut session) = backend(&["IDLE"]);
        let mut cursor = None;
        let first = examined("A1");
        let reads = [
            first.as_str(),
            "* 1 FETCH (UID 1 FLAGS ())\r\nA2 OK done\r\n",
        ];
        let _ = watched(&mut session, &reads, &mut cursor);
        cursor.unwrap()
    }

    /// The stream ending in a command fails the watch `disconnected`, its
    /// cursor kept.
    #[test]
    fn a_watch_losing_its_stream_fails_disconnected() {
        let (_, mut session) = backend(&["IDLE"]);
        let mut cursor = Some(known());
        let (output, _, events) = watched(&mut session, &[""], &mut cursor);

        assert_eq!("disconnected", output.unwrap_err().code.name());
        assert!(events.is_empty());
        assert!(session.is_lost());
        assert!(cursor.is_some());
    }

    /// A refusal takes the cursor away, the next watch reading the mailbox
    /// again.
    #[test]
    fn a_watch_refused_drops_its_cursor() {
        let (_, mut session) = backend(&["IDLE"]);
        let mut cursor = Some(known());
        let reads = ["A1 NO [NOPERM] denied\r\n"];
        let (output, _, _) = watched(&mut session, &reads, &mut cursor);

        assert_eq!("permission-denied", output.unwrap_err().code.name());
        assert!(cursor.is_none());
    }

    /// Two mailboxes, or a collection that is none, are not one session's
    /// watch.
    #[test]
    fn a_watch_of_other_than_one_mailbox_is_unsupported() {
        let collection = |domain, name| PimWatchCollection { domain, name };
        let two = [
            collection(PimDomain::Mail, "INBOX"),
            collection(PimDomain::Mail, "Sent"),
        ];
        let calendar = [collection(PimDomain::Calendar, "Home")];

        for collections in [&two[..], &calendar[..], &[]] {
            let (_, mut session) = backend(&["IDLE"]);
            let (output, lines, _) = watched_all(&mut session, &[], &mut None, collections);
            assert_eq!("unsupported", output.unwrap_err().code.name());
            assert!(lines.is_empty());
        }
    }

    /// A server without IDLE is watched only with a poll interval.
    #[test]
    fn a_watch_without_idle_nor_poll_is_unsupported() {
        let (_, mut session) = backend(&[]);
        let (output, lines, _) = watched(&mut session, &[], &mut None);

        assert_eq!("unsupported", output.unwrap_err().code.name());
        assert!(lines.is_empty());
    }
}
