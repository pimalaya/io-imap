//! # IMAP client surfaces
//!
//! Two traits and one implementation of them. [`ImapClient`] and
//! [`ImapClientAsync`] carry the command surface (`client` feature):
//! implement one `run` method that pumps a coroutine against your
//! transport, and inherit every command. [`ImapClientStd`] (`std`
//! feature) is the opinionated blocking implementation, answering every
//! request with pimalaya-stream's [`NetHost`] on the stream its session
//! opened.
//!
//! Session state is intentionally not cached: callers retain what they
//! need (capability list, selected mailbox, ...).
//!
//! [`connect`] produces a ready-to-use authenticated client end-to-end,
//! its host opening the stream itself. It owns no protocol logic of its
//! own: the ordering, the scheme table and the SASL dispatch all live in
//! [`imap_session_open`], and the client only answers its transport,
//! tag, read and write requests with the host.
//!
//! The crate picks no TLS provider: the application enables one on
//! pimalaya-stream (`rustls-ring`, `rustls-aws` or `native-tls`), and
//! feature unification hands it to the host. Without one, a TLS connect
//! or upgrade fails.
//!
//! [`NetHost`]: pimalaya_stream::net::NetHost
//! [`connect`]: ImapClientStd::connect

#[cfg(feature = "std")]
mod connect;

use core::{
    error::Error,
    fmt,
    future::Future,
    num::{NonZeroU32, NonZeroU64},
};
#[cfg(feature = "std")]
use core::{
    pin::{Pin, pin},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use alloc::{borrow::Cow, boxed::Box, collections::BTreeMap, string::String, vec, vec::Vec};

#[cfg(feature = "std")]
use std::{
    io::{self, Read, Write},
    sync::{
        Arc,
        mpsc::{self, Receiver, RecvTimeoutError, TryRecvError},
    },
    thread::{self, JoinHandle},
    time::Instant,
};

#[cfg(feature = "std")]
use imap_codec::imap_types::core::TagGenerator;
use imap_codec::imap_types::{
    command::SelectParameter,
    core::Vec1,
    extensions::{
        enable::CapabilityEnable,
        sort::SortCriterion,
        thread::{Thread, ThreadingAlgorithm},
    },
    fetch::{MacroOrMessageDataItemNames, MessageDataItem},
    flag::{Flag, StoreType},
    mailbox::{ListMailbox, Mailbox},
    response::Capability,
    search::SearchKey,
    sequence::SequenceSet,
    status::{StatusDataItem, StatusDataItemName},
};
#[cfg(feature = "std")]
use io_free::{
    buffer::ReadBuffer,
    net::{NetRead, NetYield},
    pump::{Pump, PumpState},
    time::TimeInterrupted,
};
use io_free::{
    io::Io,
    net::{Handle, NetError, NetProfile},
};
use io_sasl::mechanism::Sasl;
#[cfg(feature = "std")]
use pimalaya_stream::net::NetHost;
use secrecy::{ExposeSecret, SecretString};

#[cfg(feature = "std")]
use crate::send::IMAP_MAX_MESSAGE_LEN;
use crate::{
    coroutine::*,
    rfc2971::id::*,
    rfc3501::{
        append::*, append_stream::*, authenticate::*, capability::*, check::*, close::*, copy::*,
        create::*, delete::*, examine::*, expunge::*, fetch::*, fetch_stream::*,
        fetch_stream_batch::*, greeting::*, list::*, login::*, logout::*, lsub::*, noop::*, raw::*,
        rename::*, search::*, select::*, starttls::*, status::*, store::*, subscribe::*,
        unsubscribe::*, updates::*,
    },
    rfc3691::unselect::*,
    rfc4315::expunge_uid::*,
    rfc5161::enable::*,
    rfc5256::{sort::*, thread::*},
    rfc6851::r#move::*,
    send::{ImapCommandError, ImapCommandOutput, ImapSendError, ImapStatusError},
    session::*,
    watch::*,
};

#[cfg(feature = "std")]
#[doc(inline)]
pub use connect::ImapClientStdConnectOptions;

/// Failure causes returned by the client surfaces.
#[derive(Debug)]
pub enum ImapClientError {
    /// The greeting coroutine failed.
    Greeting(ImapGreetingGetError),
    /// The LOGIN coroutine failed.
    Login(ImapLoginError),
    /// The AUTHENTICATE coroutine failed.
    Authenticate(ImapAuthenticateError),
    /// The session-opening coroutine failed.
    SessionOpen(ImapSessionOpenError),
    /// The LOGOUT coroutine failed.
    Logout(ImapLogoutError),
    /// The CAPABILITY coroutine failed.
    Capability(ImapCapabilityGetError),
    /// The NOOP coroutine failed.
    Noop(ImapNoopError),
    /// The raw-command coroutine failed.
    Raw(ImapRawError),
    /// The ID coroutine failed.
    ServerId(ImapServerIdError),
    /// The ENABLE coroutine failed.
    ExtensionEnable(ImapExtensionEnableError),
    /// The LIST coroutine failed.
    MailboxList(ImapMailboxListError),
    /// The LSUB coroutine failed.
    MailboxLsub(ImapMailboxLsubError),
    /// The STATUS coroutine failed.
    MailboxStatus(ImapMailboxStatusError),
    /// The CREATE coroutine failed.
    MailboxCreate(ImapMailboxCreateError),
    /// The DELETE coroutine failed.
    MailboxDelete(ImapMailboxDeleteError),
    /// The RENAME coroutine failed.
    MailboxRename(ImapMailboxRenameError),
    /// The SUBSCRIBE coroutine failed.
    MailboxSubscribe(ImapMailboxSubscribeError),
    /// The UNSUBSCRIBE coroutine failed.
    MailboxUnsubscribe(ImapMailboxUnsubscribeError),
    /// The SELECT coroutine failed.
    MailboxSelect(ImapMailboxSelectError),
    /// The EXAMINE coroutine failed.
    MailboxExamine(ImapMailboxExamineError),
    /// The mailbox watcher failed.
    MailboxWatch(ImapMailboxWatchError),
    /// The CLOSE coroutine failed.
    MailboxClose(ImapMailboxCloseError),
    /// The UNSELECT coroutine failed.
    MailboxUnselect(ImapMailboxUnselectError),
    /// The CHECK coroutine failed.
    MailboxCheck(ImapMailboxCheckError),
    /// The EXPUNGE coroutine failed.
    MailboxExpunge(ImapMailboxExpungeError),
    /// The UID EXPUNGE coroutine failed.
    MessageExpungeUid(ImapMessageExpungeUidError),
    /// The SORT coroutine failed.
    MessageSort(ImapMessageSortError),
    /// The FETCH coroutine failed.
    MessageFetch(ImapMessageFetchError),
    /// The streaming FETCH coroutine failed.
    MessageFetchStream(ImapMessageFetchStreamError),
    /// The batched streaming FETCH coroutine failed.
    MessageFetchStreamBatch(ImapMessageFetchStreamBatchError),
    /// The SEARCH coroutine failed.
    MessageSearch(ImapMessageSearchError),
    /// The STORE coroutine failed.
    MessageStore(ImapMessageStoreError),
    /// The COPY coroutine failed.
    MessageCopy(ImapMessageCopyError),
    /// The MOVE coroutine failed.
    MessageMove(ImapMessageMoveError),
    /// The buffered APPEND coroutine failed.
    MessageAppend(ImapMessageAppendError),
    /// The streaming APPEND coroutine failed.
    MessageAppendStream(ImapMessageAppendStreamError),
    /// The THREAD coroutine failed.
    MessageThread(ImapMessageThreadError),
    /// The caller's sink or source failed while a message body streamed,
    /// leaving the stream mid-response, or the watch worker panicked: a
    /// failure of the std client's own methods (`std` feature).
    #[cfg(feature = "std")]
    Io(io::Error),
    /// The STARTTLS coroutine failed.
    StartTls(ImapStartTlsError),
    /// QRESYNC was requested but the capability list lacks it.
    QresyncNotSupported,
    /// A QRESYNC SELECT was requested with a zero mod-sequence.
    InvalidModSeq,
    /// A streamed APPEND was given more octets than a literal can
    /// announce.
    MessageTooLong(usize),
    /// The ALPN protocols were set both in the TLS options and in the
    /// session options of `ImapClientStd::connect`, and differ: which to
    /// offer is ambiguous, so the connect fails before opening a socket.
    AlpnConflict {
        /// The protocols of `tls.rustls.alpn`.
        tls: Vec<String>,
        /// The protocols of `session.alpn`.
        session: Vec<String>,
    },
    /// The session options name a network profile other than the
    /// default, while [`ImapClientStd`] holds the settings of profile 0
    /// only: [`ImapClientStd::connect`] fails with it before opening a
    /// socket.
    ProfileUnsupported(NetProfile),
    /// The implementor's own transport failed.
    ///
    /// [`ImapClientStd`] answers its network failures to the coroutine,
    /// so they come back in its error; this variant is for failures
    /// outside any coroutine, such as a JNI upcall or a runtime-specific
    /// socket error.
    Transport(Box<dyn core::error::Error + Send + Sync>),
    /// An earlier command lost the connection (see
    /// [`is_connection_lost`](Self::is_connection_lost)), so this one was
    /// refused unwritten: what is left of a response on the stream would
    /// answer it.
    ConnectionLost,
}

impl fmt::Display for ImapClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Greeting(err) => fmt::Display::fmt(err, f),
            Self::Login(err) => fmt::Display::fmt(err, f),
            Self::Authenticate(err) => fmt::Display::fmt(err, f),
            Self::SessionOpen(err) => fmt::Display::fmt(err, f),
            Self::Logout(err) => fmt::Display::fmt(err, f),
            Self::Capability(err) => fmt::Display::fmt(err, f),
            Self::Noop(err) => fmt::Display::fmt(err, f),
            Self::Raw(err) => fmt::Display::fmt(err, f),
            Self::ServerId(err) => fmt::Display::fmt(err, f),
            Self::ExtensionEnable(err) => fmt::Display::fmt(err, f),
            Self::MailboxList(err) => fmt::Display::fmt(err, f),
            Self::MailboxLsub(err) => fmt::Display::fmt(err, f),
            Self::MailboxStatus(err) => fmt::Display::fmt(err, f),
            Self::MailboxCreate(err) => fmt::Display::fmt(err, f),
            Self::MailboxDelete(err) => fmt::Display::fmt(err, f),
            Self::MailboxRename(err) => fmt::Display::fmt(err, f),
            Self::MailboxSubscribe(err) => fmt::Display::fmt(err, f),
            Self::MailboxUnsubscribe(err) => fmt::Display::fmt(err, f),
            Self::MailboxSelect(err) => fmt::Display::fmt(err, f),
            Self::MailboxExamine(err) => fmt::Display::fmt(err, f),
            Self::MailboxWatch(err) => fmt::Display::fmt(err, f),
            Self::MailboxClose(err) => fmt::Display::fmt(err, f),
            Self::MailboxUnselect(err) => fmt::Display::fmt(err, f),
            Self::MailboxCheck(err) => fmt::Display::fmt(err, f),
            Self::MailboxExpunge(err) => fmt::Display::fmt(err, f),
            Self::MessageExpungeUid(err) => fmt::Display::fmt(err, f),
            Self::MessageSort(err) => fmt::Display::fmt(err, f),
            Self::MessageFetch(err) => fmt::Display::fmt(err, f),
            Self::MessageFetchStream(err) => fmt::Display::fmt(err, f),
            Self::MessageFetchStreamBatch(err) => fmt::Display::fmt(err, f),
            Self::MessageSearch(err) => fmt::Display::fmt(err, f),
            Self::MessageStore(err) => fmt::Display::fmt(err, f),
            Self::MessageCopy(err) => fmt::Display::fmt(err, f),
            Self::MessageMove(err) => fmt::Display::fmt(err, f),
            Self::MessageAppend(err) => fmt::Display::fmt(err, f),
            Self::MessageAppendStream(err) => fmt::Display::fmt(err, f),
            Self::MessageThread(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "std")]
            Self::Io(err) => fmt::Display::fmt(err, f),
            Self::StartTls(err) => fmt::Display::fmt(err, f),
            Self::QresyncNotSupported => {
                f.write_str("IMAP server does not advertise QRESYNC capability")
            }
            Self::InvalidModSeq => f.write_str("Invalid mod-sequence value: 0"),
            Self::MessageTooLong(len) => write!(
                f,
                "IMAP APPEND failed: message of {len} octets does not fit a literal"
            ),
            Self::AlpnConflict { tls, session } => write!(
                f,
                "ALPN set in the TLS options as {tls:?} and in the session options as {session:?}"
            ),
            Self::ProfileUnsupported(profile) => write!(
                f,
                "IMAP network profile {} unsupported: the std client connects with profile 0 only",
                profile.0
            ),
            Self::Transport(err) => fmt::Display::fmt(err, f),
            Self::ConnectionLost => {
                f.write_str("IMAP connection lost: reconnect before sending a command")
            }
        }
    }
}

impl Error for ImapClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Greeting(err) => err.source(),
            Self::Login(err) => err.source(),
            Self::Authenticate(err) => err.source(),
            Self::SessionOpen(err) => err.source(),
            Self::Logout(err) => err.source(),
            Self::Capability(err) => err.source(),
            Self::Noop(err) => err.source(),
            Self::Raw(err) => err.source(),
            Self::ServerId(err) => err.source(),
            Self::ExtensionEnable(err) => err.source(),
            Self::MailboxList(err) => err.source(),
            Self::MailboxLsub(err) => err.source(),
            Self::MailboxStatus(err) => err.source(),
            Self::MailboxCreate(err) => err.source(),
            Self::MailboxDelete(err) => err.source(),
            Self::MailboxRename(err) => err.source(),
            Self::MailboxSubscribe(err) => err.source(),
            Self::MailboxUnsubscribe(err) => err.source(),
            Self::MailboxSelect(err) => err.source(),
            Self::MailboxExamine(err) => err.source(),
            Self::MailboxWatch(err) => err.source(),
            Self::MailboxClose(err) => err.source(),
            Self::MailboxUnselect(err) => err.source(),
            Self::MailboxCheck(err) => err.source(),
            Self::MailboxExpunge(err) => err.source(),
            Self::MessageExpungeUid(err) => err.source(),
            Self::MessageSort(err) => err.source(),
            Self::MessageFetch(err) => err.source(),
            Self::MessageFetchStream(err) => err.source(),
            Self::MessageFetchStreamBatch(err) => err.source(),
            Self::MessageSearch(err) => err.source(),
            Self::MessageStore(err) => err.source(),
            Self::MessageCopy(err) => err.source(),
            Self::MessageMove(err) => err.source(),
            Self::MessageAppend(err) => err.source(),
            Self::MessageAppendStream(err) => err.source(),
            Self::MessageThread(err) => err.source(),
            #[cfg(feature = "std")]
            Self::Io(err) => err.source(),
            Self::StartTls(err) => err.source(),
            Self::Transport(err) => err.source(),
            _ => None,
        }
    }
}

impl From<ImapGreetingGetError> for ImapClientError {
    fn from(err: ImapGreetingGetError) -> Self {
        Self::Greeting(err)
    }
}

impl From<ImapLoginError> for ImapClientError {
    fn from(err: ImapLoginError) -> Self {
        Self::Login(err)
    }
}

impl From<ImapAuthenticateError> for ImapClientError {
    fn from(err: ImapAuthenticateError) -> Self {
        Self::Authenticate(err)
    }
}

impl From<ImapSessionOpenError> for ImapClientError {
    fn from(err: ImapSessionOpenError) -> Self {
        Self::SessionOpen(err)
    }
}

impl From<ImapLogoutError> for ImapClientError {
    fn from(err: ImapLogoutError) -> Self {
        Self::Logout(err)
    }
}

impl From<ImapCapabilityGetError> for ImapClientError {
    fn from(err: ImapCapabilityGetError) -> Self {
        Self::Capability(err)
    }
}

impl From<ImapNoopError> for ImapClientError {
    fn from(err: ImapNoopError) -> Self {
        Self::Noop(err)
    }
}

impl From<ImapRawError> for ImapClientError {
    fn from(err: ImapRawError) -> Self {
        Self::Raw(err)
    }
}

impl From<ImapServerIdError> for ImapClientError {
    fn from(err: ImapServerIdError) -> Self {
        Self::ServerId(err)
    }
}

impl From<ImapExtensionEnableError> for ImapClientError {
    fn from(err: ImapExtensionEnableError) -> Self {
        Self::ExtensionEnable(err)
    }
}

impl From<ImapMailboxListError> for ImapClientError {
    fn from(err: ImapMailboxListError) -> Self {
        Self::MailboxList(err)
    }
}

impl From<ImapMailboxLsubError> for ImapClientError {
    fn from(err: ImapMailboxLsubError) -> Self {
        Self::MailboxLsub(err)
    }
}

impl From<ImapMailboxStatusError> for ImapClientError {
    fn from(err: ImapMailboxStatusError) -> Self {
        Self::MailboxStatus(err)
    }
}

impl From<ImapMailboxCreateError> for ImapClientError {
    fn from(err: ImapMailboxCreateError) -> Self {
        Self::MailboxCreate(err)
    }
}

impl From<ImapMailboxDeleteError> for ImapClientError {
    fn from(err: ImapMailboxDeleteError) -> Self {
        Self::MailboxDelete(err)
    }
}

impl From<ImapMailboxRenameError> for ImapClientError {
    fn from(err: ImapMailboxRenameError) -> Self {
        Self::MailboxRename(err)
    }
}

impl From<ImapMailboxSubscribeError> for ImapClientError {
    fn from(err: ImapMailboxSubscribeError) -> Self {
        Self::MailboxSubscribe(err)
    }
}

impl From<ImapMailboxUnsubscribeError> for ImapClientError {
    fn from(err: ImapMailboxUnsubscribeError) -> Self {
        Self::MailboxUnsubscribe(err)
    }
}

impl From<ImapMailboxSelectError> for ImapClientError {
    fn from(err: ImapMailboxSelectError) -> Self {
        Self::MailboxSelect(err)
    }
}

impl From<ImapMailboxExamineError> for ImapClientError {
    fn from(err: ImapMailboxExamineError) -> Self {
        Self::MailboxExamine(err)
    }
}

impl From<ImapMailboxWatchError> for ImapClientError {
    fn from(err: ImapMailboxWatchError) -> Self {
        Self::MailboxWatch(err)
    }
}

impl From<ImapMailboxCloseError> for ImapClientError {
    fn from(err: ImapMailboxCloseError) -> Self {
        Self::MailboxClose(err)
    }
}

impl From<ImapMailboxUnselectError> for ImapClientError {
    fn from(err: ImapMailboxUnselectError) -> Self {
        Self::MailboxUnselect(err)
    }
}

impl From<ImapMailboxCheckError> for ImapClientError {
    fn from(err: ImapMailboxCheckError) -> Self {
        Self::MailboxCheck(err)
    }
}

impl From<ImapMailboxExpungeError> for ImapClientError {
    fn from(err: ImapMailboxExpungeError) -> Self {
        Self::MailboxExpunge(err)
    }
}

impl From<ImapMessageExpungeUidError> for ImapClientError {
    fn from(err: ImapMessageExpungeUidError) -> Self {
        Self::MessageExpungeUid(err)
    }
}

impl From<ImapMessageSortError> for ImapClientError {
    fn from(err: ImapMessageSortError) -> Self {
        Self::MessageSort(err)
    }
}

impl From<ImapMessageFetchError> for ImapClientError {
    fn from(err: ImapMessageFetchError) -> Self {
        Self::MessageFetch(err)
    }
}

impl From<ImapMessageFetchStreamError> for ImapClientError {
    fn from(err: ImapMessageFetchStreamError) -> Self {
        Self::MessageFetchStream(err)
    }
}

impl From<ImapMessageFetchStreamBatchError> for ImapClientError {
    fn from(err: ImapMessageFetchStreamBatchError) -> Self {
        Self::MessageFetchStreamBatch(err)
    }
}

impl From<ImapMessageSearchError> for ImapClientError {
    fn from(err: ImapMessageSearchError) -> Self {
        Self::MessageSearch(err)
    }
}

impl From<ImapMessageStoreError> for ImapClientError {
    fn from(err: ImapMessageStoreError) -> Self {
        Self::MessageStore(err)
    }
}

impl From<ImapMessageCopyError> for ImapClientError {
    fn from(err: ImapMessageCopyError) -> Self {
        Self::MessageCopy(err)
    }
}

impl From<ImapMessageMoveError> for ImapClientError {
    fn from(err: ImapMessageMoveError) -> Self {
        Self::MessageMove(err)
    }
}

impl From<ImapMessageAppendError> for ImapClientError {
    fn from(err: ImapMessageAppendError) -> Self {
        Self::MessageAppend(err)
    }
}

impl From<ImapMessageAppendStreamError> for ImapClientError {
    fn from(err: ImapMessageAppendStreamError) -> Self {
        Self::MessageAppendStream(err)
    }
}

impl From<ImapMessageThreadError> for ImapClientError {
    fn from(err: ImapMessageThreadError) -> Self {
        Self::MessageThread(err)
    }
}

#[cfg(feature = "std")]
impl From<io::Error> for ImapClientError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<ImapStartTlsError> for ImapClientError {
    fn from(err: ImapStartTlsError) -> Self {
        Self::StartTls(err)
    }
}

impl ImapClientError {
    /// The NO or BAD completion behind this error, with its response
    /// code.
    ///
    /// `None` for any other failure. It is the status of the command
    /// itself, or of the one that failed while opening a session or a
    /// watch; STARTTLS, read without a codec, gives none.
    ///
    /// Each command variant asks the error it wraps, and the match has
    /// no wildcard: a new variant does not compile before it answers.
    pub fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Login(err) => err.status(),
            Self::Authenticate(err) => err.status(),
            Self::SessionOpen(err) => err.status(),
            Self::Logout(err) => err.status(),
            Self::Capability(err) => err.status(),
            Self::Noop(err) => err.status(),
            Self::ServerId(err) => err.status(),
            Self::ExtensionEnable(err) => err.status(),
            Self::MailboxList(err) => err.status(),
            Self::MailboxLsub(err) => err.status(),
            Self::MailboxStatus(err) => err.status(),
            Self::MailboxCreate(err) => err.status(),
            Self::MailboxDelete(err) => err.status(),
            Self::MailboxRename(err) => err.status(),
            Self::MailboxSubscribe(err) => err.status(),
            Self::MailboxUnsubscribe(err) => err.status(),
            Self::MailboxSelect(err) => err.status(),
            Self::MailboxExamine(err) => err.status(),
            Self::MailboxWatch(err) => err.status(),
            Self::MailboxClose(err) => err.status(),
            Self::MailboxUnselect(err) => err.status(),
            Self::MailboxCheck(err) => err.status(),
            Self::MailboxExpunge(err) => err.status(),
            Self::MessageExpungeUid(err) => err.status(),
            Self::MessageSort(err) => err.status(),
            Self::MessageFetch(err) => err.status(),
            Self::MessageFetchStream(err) => err.status(),
            Self::MessageFetchStreamBatch(err) => err.status(),
            Self::MessageSearch(err) => err.status(),
            Self::MessageStore(err) => err.status(),
            Self::MessageCopy(err) => err.status(),
            Self::MessageMove(err) => err.status(),
            Self::MessageAppend(err) => err.status(),
            Self::MessageAppendStream(err) => err.status(),
            Self::MessageThread(err) => err.status(),
            #[cfg(feature = "std")]
            Self::Io(_) => None,
            Self::Greeting(_)
            | Self::Raw(_)
            | Self::StartTls(_)
            | Self::QresyncNotSupported
            | Self::InvalidModSeq
            | Self::MessageTooLong(_)
            | Self::AlpnConflict { .. }
            | Self::ProfileUnsupported(_)
            | Self::Transport(_)
            | Self::ConnectionLost => None,
        }
    }

    /// Whether the connection is gone: its stream failed or ended (a read
    /// deadline passed included), a response was left unread mid-way, the
    /// server closed the session with a BYE, or the command was refused
    /// with [`ConnectionLost`](Self::ConnectionLost).
    ///
    /// The client cannot be used again, whatever command failed. A BYE
    /// answering the CAPABILITY or ID chained after a login is not
    /// seen: the next command fails on the end of the stream.
    ///
    /// Past the lost stream found in the sources, each command variant
    /// asks the error it wraps, and the match has no wildcard: a new
    /// variant does not compile before it answers.
    pub fn is_connection_lost(&self) -> bool {
        let mut source: Option<&(dyn core::error::Error + 'static)> = Some(self);

        while let Some(err) = source {
            if let Some(
                ImapSendError::Eof
                | ImapSendError::MessageTooLong(_)
                | ImapSendError::ResponseTooLong(_),
            ) = err.downcast_ref()
            {
                return true;
            }

            if err.downcast_ref::<NetError>().is_some() {
                return true;
            }

            source = err.source();
        }

        match self {
            Self::Greeting(err) => err.ends_session(),
            Self::Login(err) => err.is_bye(),
            Self::Authenticate(err) => err.is_bye(),
            Self::SessionOpen(err) => err.ends_session(),
            Self::Capability(err) => err.is_bye(),
            Self::Noop(err) => err.is_bye(),
            Self::Raw(err) => err.ends_session(),
            Self::ServerId(err) => err.is_bye(),
            Self::ExtensionEnable(err) => err.is_bye(),
            Self::MailboxList(err) => err.is_bye(),
            Self::MailboxLsub(err) => err.is_bye(),
            Self::MailboxStatus(err) => err.is_bye(),
            Self::MailboxCreate(err) => err.is_bye(),
            Self::MailboxDelete(err) => err.is_bye(),
            Self::MailboxRename(err) => err.is_bye(),
            Self::MailboxSubscribe(err) => err.is_bye(),
            Self::MailboxUnsubscribe(err) => err.is_bye(),
            Self::MailboxSelect(err) => err.is_bye(),
            Self::MailboxExamine(err) => err.is_bye(),
            Self::MailboxWatch(err) => err.ends_session(),
            Self::MailboxClose(err) => err.is_bye(),
            Self::MailboxUnselect(err) => err.is_bye(),
            Self::MailboxCheck(err) => err.is_bye(),
            Self::MailboxExpunge(err) => err.is_bye(),
            Self::MessageExpungeUid(err) => err.is_bye(),
            Self::MessageSort(err) => err.is_bye(),
            Self::MessageFetch(err) => err.is_bye(),
            Self::MessageFetchStream(err) => err.ends_session(),
            Self::MessageFetchStreamBatch(err) => err.ends_session(),
            Self::MessageSearch(err) => err.is_bye(),
            Self::MessageStore(err) => err.is_bye(),
            Self::MessageCopy(err) => err.is_bye(),
            Self::MessageMove(err) => err.is_bye(),
            Self::MessageAppend(err) => err.is_bye(),
            Self::MessageAppendStream(err) => err.ends_session(),
            Self::MessageThread(err) => err.is_bye(),
            #[cfg(feature = "std")]
            Self::Io(_) => true,
            Self::StartTls(err) => err.ends_session(),
            Self::Transport(_) | Self::ConnectionLost => true,
            Self::Logout(_)
            | Self::QresyncNotSupported
            | Self::InvalidModSeq
            | Self::MessageTooLong(_)
            | Self::AlpnConflict { .. }
            | Self::ProfileUnsupported(_) => false,
        }
    }
}

/// Emits the [`ImapClient`] and [`ImapClientAsync`] command surfaces
/// from a single list of delegations.
///
/// Both traits carry the same forty-odd one-line bodies, differing only
/// in whether they hand back a value or a future. Writing them twice is
/// how two implementations of one thing drift apart, so the list is
/// written once and expanded twice.
///
/// The invocation opens with `|handle|`, the name its command expressions
/// give the stream they run on: each generated body binds it to
/// `self.handle()` first, hygiene keeping the expressions from naming
/// `self` themselves.
macro_rules! imap_client_commands {
    (
        |$h:ident|
        $(
            $(#[$meta:meta])*
            fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty {
                $coroutine:expr
            }
        )*
    ) => {
        /// Blocking IMAP command surface: implement [`run`] and inherit
        /// every command.
        ///
        /// [`ImapClientStd`] implements it over pimalaya-stream's
        /// `NetHost`; a caller whose transport is its own (a JNI upcall
        /// bridge, a pre-authenticated proxy socket, an in-memory test
        /// double) implements the same one method and gets the rest.
        ///
        /// The commands are coroutines over the [`Imap`] vocabulary on the
        /// stream [`handle`] names, [`HANDLE`] by default. The coroutines
        /// asking more than it holds (the mailbox watch, the streamed
        /// APPEND and FETCHes) are the ones implementations are expected
        /// to wire differently, so they are not defaulted here:
        /// [`ImapClientStd`] has them as methods of its own.
        ///
        /// [`run`] takes any future, as io-free pumps them: a coroutine of
        /// another vocabulary, or a future that is no coroutine at all,
        /// compiles and panics at its first resume. The commands below run
        /// over [`Imap`] only.
        ///
        /// A command failing after its write can leave the rest of its
        /// response on the stream: a late tagged completion is skipped, but
        /// its untagged data would land in the next command's result. An
        /// implementation of [`run`] on its own host must do what
        /// [`ImapClientStd`] does: once a command failed with an error whose
        /// [`is_connection_lost`] is true, refuse every command on that
        /// stream, with [`ImapClientError::ConnectionLost`], until it is
        /// reconnected.
        ///
        /// The trait is not dyn-compatible, because [`run`] is generic.
        ///
        /// [`run`]: Self::run
        /// [`handle`]: Self::handle
        /// [`is_connection_lost`]: ImapClientError::is_connection_lost
        pub trait ImapClient {
            /// Runs a coroutine to completion, answering its tag, read and
            /// write requests against the transport.
            ///
            /// The commands read with no deadline of their own (the IDLE
            /// of a watch asks its own): a host sets its own, as
            /// [`ImapClientStd`] does with the read timeout of its
            /// `NetHost`, or a silent server holds a command for ever.
            fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, ImapClientError>
            where
                F: Future<Output = Result<T, E>>,
                ImapClientError: From<E>;

            /// The handle the commands run on: [`HANDLE`] unless the
            /// implementation tracks the one its session opened.
            fn handle(&self) -> Handle {
                HANDLE
            }

            $(
                $(#[$meta])*
                fn $name(&mut self, $($arg: $ty),*) -> Result<$out, ImapClientError> {
                    let $h = self.handle();
                    self.run($coroutine)
                }
            )*

            /// `SELECT <mailbox> (QRESYNC ...)`.
            ///
            /// Errors with `QresyncNotSupported` when `capability` lacks
            /// QRESYNC, with `InvalidModSeq` when `highest_mod_seq` is 0.
            /// Needs QRESYNC enabled first, listed in what `enable` returned.
            fn select_qresync(
                &mut self,
                mailbox: Mailbox<'_>,
                uid_validity: NonZeroU32,
                highest_mod_seq: u64,
                capability: &[Capability<'_>],
            ) -> Result<ImapCommandOutput<ImapMailboxSelectData>, ImapClientError> {
                let parameters = qresync_parameters(uid_validity, highest_mod_seq, capability)?;
                self.select(mailbox, ImapMailboxSelectOptions { parameters })
            }
        }

        /// Async IMAP command surface, the [`ImapClient`] twin for
        /// callers whose transport is a future.
        ///
        /// The coroutines know nothing of the runtime: [`run`] answers
        /// their requests with the transport's own futures between two
        /// resumes. The `Send` bounds keep every command spawnable: a plain
        /// `async fn` in a trait cannot promise that the future it returns
        /// is `Send`, so the return types are spelled out as
        /// `impl Future<..> + Send`, with `Send` as a supertrait so
        /// `&mut Self` carries through. [`ImapClient`] carries no such
        /// bound: a blocking call returns a value, and requiring `Send`
        /// there would exclude a client built on a thread-affine handle.
        ///
        /// An implementation of [`run`] refuses every command once one lost
        /// the connection, as [`ImapClient`] says. A [`run`] future dropped
        /// before it completes (a timeout, a `select`) leaves a reply of
        /// its command on the stream, so an implementation must not run the
        /// next command on it: it opens a new stream, or refuses with
        /// io-free's [`RunGuard`], returned as a lost connection.
        ///
        /// [`run`]: Self::run
        /// [`RunGuard`]: io_free::run::RunGuard
        pub trait ImapClientAsync: Send {
            /// Runs a coroutine to completion, answering its tag, read and
            /// write requests against the transport.
            ///
            /// The commands read with no deadline of their own (the IDLE
            /// of a watch asks its own): a host sets its own, as
            /// [`ImapClientStd`] does with the read timeout of its
            /// `NetHost`, or a silent server holds a command for ever.
            fn run<F, T, E>(
                &mut self,
                coroutine: F,
            ) -> impl Future<Output = Result<T, ImapClientError>> + Send
            where
                F: Future<Output = Result<T, E>> + Send,
                T: Send,
                E: Send,
                ImapClientError: From<E>;

            /// The handle the commands run on: [`HANDLE`] unless the
            /// implementation tracks the one its session opened.
            fn handle(&self) -> Handle {
                HANDLE
            }

            $(
                $(#[$meta])*
                fn $name(
                    &mut self,
                    $($arg: $ty),*
                ) -> impl Future<Output = Result<$out, ImapClientError>> + Send {
                    let $h = self.handle();
                    async move { self.run($coroutine).await }
                }
            )*

            /// `SELECT <mailbox> (QRESYNC ...)`.
            ///
            /// Errors with `QresyncNotSupported` when `capability` lacks
            /// QRESYNC, with `InvalidModSeq` when `highest_mod_seq` is 0.
            /// Needs QRESYNC enabled first, listed in what `enable` returned.
            fn select_qresync(
                &mut self,
                mailbox: Mailbox<'_>,
                uid_validity: NonZeroU32,
                highest_mod_seq: u64,
                capability: &[Capability<'_>],
            ) -> impl Future<
                Output = Result<ImapCommandOutput<ImapMailboxSelectData>, ImapClientError>,
            > + Send {
                let parameters = qresync_parameters(uid_validity, highest_mod_seq, capability);

                async move {
                    let parameters = parameters?;
                    self.select(mailbox, ImapMailboxSelectOptions { parameters })
                        .await
                }
            }
        }
    };
}

/// The vocabulary token every client command runs with.
pub const IO: Io<Imap> = Io::new();

/// The handle a client runs its commands on by default, the first one a
/// host gives.
pub const HANDLE: Handle = Handle(0);

imap_client_commands! {
    |handle|

    /// Consumes the greeting and reports the advertised capabilities
    /// along with whether the session opened already authenticated.
    ///
    /// Forces a CAPABILITY round-trip when the greeting carried none.
    fn greeting() -> ImapGreetingOk {
        imap_greeting_get(IO, handle, ImapGreetingGetOptions { ensure_capabilities: true })
    }

    /// `STARTTLS`. The caller still has to upgrade the stream and
    /// refresh the capabilities; [`imap_session_open`] does both.
    ///
    /// Bytes the server sent past its tagged OK fail it with
    /// [`ImapStartTlsError::Injection`]: the upgrade must not happen.
    fn starttls() -> () {
        imap_start_tls(IO, handle)
    }

    /// `LOGIN`. Channel must be TLS-protected.
    fn login(
        user: &str,
        password: &SecretString,
        opts: ImapLoginOptions,
    ) -> Vec<Capability<'static>> {
        imap_login(IO, handle, user, password.expose_secret(), opts)
    }

    /// SASL `AUTHENTICATE` with the mechanism the credentials name:
    /// ANONYMOUS, LOGIN, PLAIN, OAUTHBEARER, XOAUTH2 or SCRAM-SHA-256.
    ///
    /// LOGIN credentials run the SASL mechanism, not the [`login`]
    /// command. SCRAM credentials carry the client nonce, at least 18
    /// bytes of printable ASCII without commas drawn from a cryptographic
    /// source, and the channel binding deciding whether the exchange
    /// announces `SCRAM-SHA-256` or `SCRAM-SHA-256-PLUS`. A mechanism
    /// this crate does not frame fails with
    /// [`ImapAuthenticateError::UnsupportedMechanism`] before anything is
    /// written.
    ///
    /// [`login`]: Self::login
    fn authenticate(
        sasl: Sasl,
        opts: ImapAuthenticateOptions,
    ) -> Vec<Capability<'static>> {
        imap_authenticate(IO, handle, sasl, opts)
    }

    /// `LOGOUT`; ends the session.
    fn logout() -> () {
        imap_logout(IO, handle)
    }

    /// `CAPABILITY`; returns the advertised capabilities.
    fn capability() -> Vec<Capability<'static>> {
        imap_capability_get(IO, handle)
    }

    /// `NOOP`; round-trips to keep the connection alive or poll for
    /// updates, which it returns.
    fn noop() -> ImapCommandOutput<ImapMailboxUpdates> {
        imap_noop(IO, handle)
    }

    /// `ID`. An `opts.parameters` of `None` sends `ID NIL`.
    fn id(opts: ImapServerIdOptions) -> ImapServerIdParameters {
        imap_server_id(IO, handle, opts)
    }

    /// `ENABLE`; returns the capabilities the server confirmed enabling.
    fn enable(
        capabilities: Vec1<CapabilityEnable<'_>>,
    ) -> Option<Vec<CapabilityEnable<'static>>> {
        imap_extension_enable(IO, handle, capabilities)
    }

    /// `LIST`; returns the mailboxes matching `reference` and `pattern`.
    fn list(
        reference: Mailbox<'_>,
        pattern: ListMailbox<'_>,
    ) -> ImapCommandOutput<ImapMailboxListing> {
        imap_mailbox_list(IO, handle, reference, pattern)
    }

    /// `LSUB`; returns the subscribed mailboxes matching `reference` and
    /// `pattern`.
    fn lsub(
        reference: Mailbox<'_>,
        pattern: ListMailbox<'_>,
    ) -> ImapCommandOutput<ImapMailboxListing> {
        imap_mailbox_lsub(IO, handle, reference, pattern)
    }

    /// `STATUS`; returns the requested status items for `mailbox`.
    fn status(
        mailbox: Mailbox<'_>,
        item_names: Cow<'_, [StatusDataItemName]>,
    ) -> ImapCommandOutput<Vec<StatusDataItem>> {
        imap_mailbox_status(IO, handle, mailbox, item_names)
    }

    /// `CREATE`; creates `mailbox`.
    fn create(mailbox: Mailbox<'_>) -> () {
        imap_mailbox_create(IO, handle, mailbox)
    }

    /// `DELETE`; deletes `mailbox`.
    fn delete(mailbox: Mailbox<'_>) -> () {
        imap_mailbox_delete(IO, handle, mailbox)
    }

    /// `RENAME`; renames mailbox `from` to `to`.
    fn rename(from: Mailbox<'_>, to: Mailbox<'_>) -> () {
        imap_mailbox_rename(IO, handle, from, to)
    }

    /// `SUBSCRIBE`; subscribes to `mailbox`.
    fn subscribe(mailbox: Mailbox<'_>) -> () {
        imap_mailbox_subscribe(IO, handle, mailbox)
    }

    /// `UNSUBSCRIBE`; unsubscribes from `mailbox`.
    fn unsubscribe(mailbox: Mailbox<'_>) -> () {
        imap_mailbox_unsubscribe(IO, handle, mailbox)
    }

    /// `SELECT`; opens `mailbox` for read-write and returns its state.
    fn select(
        mailbox: Mailbox<'_>,
        opts: ImapMailboxSelectOptions,
    ) -> ImapCommandOutput<ImapMailboxSelectData> {
        imap_mailbox_select(IO, handle, mailbox, opts)
    }

    /// `EXAMINE`; opens `mailbox` read-only and returns its state.
    fn examine(
        mailbox: Mailbox<'_>,
        opts: ImapMailboxExamineOptions,
    ) -> ImapCommandOutput<ImapMailboxSelectData> {
        imap_mailbox_examine(IO, handle, mailbox, opts)
    }

    /// `CLOSE`; expunges deleted messages and unselects the mailbox.
    fn close() -> () {
        imap_mailbox_close(IO, handle)
    }

    /// `UNSELECT`; unselects the mailbox without expunging.
    fn unselect() -> () {
        imap_mailbox_unselect(IO, handle)
    }

    /// `CHECK`; requests a mailbox checkpoint and returns the updates
    /// the server reports with it.
    fn check() -> ImapCommandOutput<ImapMailboxUpdates> {
        imap_mailbox_check(IO, handle)
    }

    /// `EXPUNGE`; returns the expunged sequence numbers.
    fn expunge() -> ImapCommandOutput<Vec<NonZeroU32>> {
        imap_mailbox_expunge(IO, handle)
    }

    /// `UID EXPUNGE <sequence_set>` (RFC 4315); permanently removes only
    /// the `\Deleted` messages whose UID is in `sequence_set`, leaving
    /// any other `\Deleted` message untouched.
    ///
    /// Requires the server to advertise `UIDPLUS`; returns the expunged
    /// sequence numbers.
    fn uid_expunge(sequence_set: SequenceSet) -> ImapCommandOutput<Vec<NonZeroU32>> {
        imap_message_expunge_uid(IO, handle, sequence_set)
    }

    /// `FETCH`; returns the requested items keyed by message id.
    fn fetch(
        sequence_set: SequenceSet,
        items: MacroOrMessageDataItemNames<'_>,
        opts: ImapMessageFetchOptions,
    ) -> ImapCommandOutput<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>> {
        imap_message_fetch(IO, handle, sequence_set, items, opts)
    }

    /// `SEARCH`; returns the ids matching `criteria`.
    fn search(
        criteria: Vec1<SearchKey<'_>>,
        opts: ImapMessageSearchOptions,
    ) -> ImapCommandOutput<Vec<NonZeroU32>> {
        imap_message_search(IO, handle, criteria, opts)
    }

    /// `STORE` (echo variant); returns the server-reported FETCH echoes.
    fn store(
        sequence_set: SequenceSet,
        kind: StoreType,
        flags: Vec<Flag<'_>>,
        opts: ImapMessageStoreOptions,
    ) -> ImapCommandOutput<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>> {
        imap_message_store(IO, handle, sequence_set, kind, flags, opts)
    }

    /// `COPY`; copies messages to `mailbox` and returns the optional
    /// COPYUID code.
    fn copy(
        sequence_set: SequenceSet,
        mailbox: Mailbox<'_>,
        opts: ImapMessageCopyOptions,
    ) -> Option<ImapCopyUid> {
        imap_message_copy(IO, handle, sequence_set, mailbox, opts)
    }

    /// `MOVE`; moves messages to `mailbox` and returns the optional
    /// COPYUID code.
    fn r#move(
        sequence_set: SequenceSet,
        mailbox: Mailbox<'_>,
        opts: ImapMessageMoveOptions,
    ) -> Option<ImapCopyUid> {
        imap_message_move(IO, handle, sequence_set, mailbox, opts)
    }

    /// `APPEND`; returns the optional EXISTS count and APPENDUID pair.
    ///
    /// Buffered: the whole `message` is held in memory. For large
    /// messages prefer [`ImapClientStd::append_stream`].
    fn append(
        mailbox: Mailbox<'_>,
        message: &[u8],
        opts: ImapMessageAppendOptions,
    ) -> ImapMessageAppendOutput {
        imap_message_append(IO, handle, mailbox, message, opts)
    }

    /// `SORT` with a client-side fallback.
    ///
    /// With `opts.fallback == false` this is a plain server SORT; with
    /// `opts.fallback == true` it SEARCHes, FETCHes the sort keys, and
    /// sorts locally. Feed `fallback` from a SORT capability check (the
    /// server SORT requires the extension).
    fn sort(
        sort_criteria: Vec1<SortCriterion>,
        search_criteria: Vec1<SearchKey<'_>>,
        opts: ImapMessageSortOptions,
    ) -> ImapCommandOutput<Vec<NonZeroU32>> {
        imap_message_sort(IO, handle, sort_criteria, search_criteria, opts)
    }

    /// `THREAD`; returns the message threads matching `search_criteria`.
    fn thread(
        algorithm: ThreadingAlgorithm<'_>,
        search_criteria: Vec1<SearchKey<'_>>,
        opts: ImapMessageThreadOptions,
    ) -> ImapCommandOutput<Vec<Thread>> {
        imap_message_thread(IO, handle, algorithm, search_criteria, opts)
    }

    /// Sends one or more caller-tagged command lines byte-for-byte and
    /// returns the server's responses, exact.
    ///
    /// The bytes are written exactly as given (no tag is injected, no
    /// CRLF is trimmed or appended), so callers must tag every command
    /// and separate them with CRLF. The responses, one entry each with
    /// its CRLF and literals, run up to and including the tagged
    /// completion of every command, which may arrive out of order.
    fn raw(command: &[u8]) -> Vec<Vec<u8>> {
        imap_raw(IO, handle, command.to_vec(), ImapRawOptions::default())
    }
}

/// Validates a QRESYNC SELECT against the advertised capabilities,
/// shared by both traits' `select_qresync`.
fn qresync_parameters(
    uid_validity: NonZeroU32,
    highest_mod_seq: u64,
    capability: &[Capability<'_>],
) -> Result<Vec<SelectParameter>, ImapClientError> {
    if !capability.contains(&Capability::QResync) {
        return Err(ImapClientError::QresyncNotSupported);
    }

    let Some(mod_sequence_value) = NonZeroU64::new(highest_mod_seq) else {
        return Err(ImapClientError::InvalidModSeq);
    };

    Ok(vec![SelectParameter::QResync {
        uid_validity,
        mod_sequence_value,
        known_uids: None,
        seq_match_data: None,
    }])
}

/// How long a read of [`ImapClientStd`] waits for the server, by default,
/// when the command asked no deadline of its own: 60 s, what the streams of
/// pimalaya-stream waited before.
#[cfg(feature = "std")]
pub const IMAP_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// The capacity the read buffer of [`ImapClientStd`] starts with.
#[cfg(feature = "std")]
const READ_BUFFER_SIZE: usize = 16 * 1024;

/// The most the read buffer of [`ImapClientStd`] grows to: past the
/// largest response a command reads, so that a response too long fails
/// in its coroutine, with [`ImapSendError::MessageTooLong`], before the
/// buffer is full.
#[cfg(feature = "std")]
const READ_BUFFER_LIMIT: usize = 2 * IMAP_MAX_MESSAGE_LEN;

/// The buffer a message body crosses between the stream and the
/// caller's sink or source.
///
/// Larger than [`READ_BUFFER_SIZE`] because a body transfer is bulk data,
/// not line-oriented parsing: 128 KiB cuts the read and write calls (and
/// TLS record crossings) on a large body. Allocated once per streamed
/// command.
#[cfg(feature = "std")]
const BODY_COPY_BUFFER_SIZE: usize = 128 * 1024;

/// Protocol constants rather than client state, they live next to the
/// scheme table in the session module and stay reachable without the std
/// feature; re-exported here for the config layers reaching them through
/// this path.
pub use crate::session::{default_alpn, default_port};

#[cfg(feature = "std")]
mod host {
    //! The vocabularies of the std client's own methods: the streamed
    //! bodies', and the mailbox watch's, each embedding io-free's network
    //! group as [`Imap`](crate::coroutine::Imap) does.

    use io_free::{
        time::{TimeNow, TimeSleep},
        vocab,
    };

    use crate::{
        coroutine::ImapTagNext,
        rfc3501::{
            append_stream::ImapMessageBodyWrite,
            fetch_stream::{ImapMessageBodyChunk, ImapMessageBodyStream},
            fetch_stream_batch::{ImapMessageBodyEnd, ImapMessageBodyStart},
        },
        watch::{ImapMailboxWatchEmit, ImapMailboxWatchOpen},
    };

    vocab! {
        ImapStd, ImapStdYield, ImapStdOutput {
            Net(group io_free::net_group),
            Tag(ImapTagNext),
            BodyChunk(ImapMessageBodyChunk),
            BodyStream(ImapMessageBodyStream),
            BodyStart(ImapMessageBodyStart),
            BodyEnd(ImapMessageBodyEnd),
            BodyWrite(ImapMessageBodyWrite),
        }
    }

    vocab! {
        ImapStdWatch, ImapStdWatchYield, ImapStdWatchOutput {
            Net(group io_free::net_group),
            Tag(ImapTagNext),
            Now(TimeNow),
            Sleep(TimeSleep),
            Emit(ImapMailboxWatchEmit),
            Open(ImapMailboxWatchOpen),
        }
    }
}

#[cfg(feature = "std")]
use host::{
    ImapStd, ImapStdOutput, ImapStdWatch, ImapStdWatchOutput, ImapStdWatchYield, ImapStdYield,
};

/// Std-blocking IMAP client: pimalaya-stream's [`NetHost`], the handle of
/// the stream its commands run on, the buffer the coroutines read its
/// responses in, and the generator of its command tags.
///
/// The buffer outlives every command, so bytes a response left unread
/// reach the next command, and a TLS upgrade asked while any is unread is
/// refused before the host sees it: plaintext never passes for bytes read
/// over TLS.
///
/// Once a command failed with an error whose
/// [`is_connection_lost`](ImapClientError::is_connection_lost) is true,
/// every command, streamed ones and the watch included, is refused
/// unwritten with [`ImapClientError::ConnectionLost`]: what is left of a
/// response on the stream would answer it. A new client from
/// [`connect`](Self::connect) reconnects.
#[cfg(feature = "std")]
pub struct ImapClientStd {
    host: NetHost,
    handle: Handle,
    buffer: ReadBuffer,
    tags: TagGenerator,
    lost: bool,
    /// Whether the server greeting was `PREAUTH`: the session opened
    /// already authenticated (a socket proxy such as sirup), so
    /// [`connect`](Self::connect) skipped the SASL step.
    pub pre_authenticated: bool,
}

#[cfg(feature = "std")]
impl ImapClient for ImapClientStd {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, ImapClientError>
    where
        F: Future<Output = Result<T, E>>,
        ImapClientError: From<E>,
    {
        if self.lost {
            return Err(ImapClientError::ConnectionLost);
        }

        let coroutine = pin!(coroutine);
        let output = self.pump(coroutine).map_err(ImapClientError::from);
        self.lost = output
            .as_ref()
            .is_err_and(ImapClientError::is_connection_lost);
        output
    }

    fn handle(&self) -> Handle {
        self.handle
    }
}

#[cfg(feature = "std")]
impl ImapClientStd {
    /// Builds a client running its commands on `handle` of `host`.
    fn with_host(host: NetHost, handle: Handle) -> Self {
        Self {
            host,
            handle,
            buffer: ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT),
            tags: TagGenerator::new(),
            lost: false,
            pre_authenticated: false,
        }
    }

    /// Default ALPN protocol identifier offered during the TLS handshake
    /// for IMAP connections (RFC 7595 registers the `imap` token).
    ///
    /// Delegates to [`session::default_alpn`], where the protocol
    /// constants live.
    ///
    /// [`session::default_alpn`]: crate::session::default_alpn
    pub fn default_alpn() -> Vec<String> {
        default_alpn()
    }

    /// Default IMAP port for `scheme`: 993 for `imaps`, 143 otherwise.
    ///
    /// Delegates to [`session::default_port`], where the scheme table
    /// lives.
    ///
    /// [`session::default_port`]: crate::session::default_port
    pub fn default_port(scheme: &str) -> u16 {
        default_port(scheme)
    }

    /// Runs a coroutine over [`Imap`] to completion, each network request
    /// answered by the host, a read asking no timeout waiting the host's
    /// read timeout at most, and each tag request by the tag generator.
    ///
    /// The coroutine comes behind a trait object, so this loop compiles
    /// once per output type, not once per command.
    fn pump<O>(&mut self, coroutine: Pin<&mut dyn Future<Output = O>>) -> O {
        let Self {
            host, buffer, tags, ..
        } = self;
        let mut pump = Pump::<Imap, _, _>::new(coroutine, buffer);

        loop {
            match pump.resume() {
                PumpState::Yielded { request, answer } => match request {
                    ImapYield::Net(ask) => host.answer(ask, answer),
                    ImapYield::Tag(()) => answer.reply(ImapOutput::Tag(tags.generate())),
                },
                PumpState::Complete(output) => break output,
            }
        }
    }

    /// Runs a coroutine moving message bodies to completion, the bodies
    /// crossing `body` between the stream and the caller's storage.
    ///
    /// The first failure of the caller's storage is kept and returned in
    /// place of the coroutine's, which only saw its request fail. A lost
    /// connection refuses it unwritten and a failure losing it is kept,
    /// as [`run`](ImapClient::run) does.
    fn pump_bodies<T, E>(
        &mut self,
        coroutine: Pin<&mut dyn Future<Output = Result<T, E>>>,
        body: &mut dyn BodyHost,
    ) -> Result<T, ImapClientError>
    where
        ImapClientError: From<E>,
    {
        if self.lost {
            return Err(ImapClientError::ConnectionLost);
        }

        let Self {
            host, buffer, tags, ..
        } = self;
        let mut pump = Pump::<ImapStd, _, _>::new(coroutine, buffer);
        let mut copy = vec![0u8; BODY_COPY_BUFFER_SIZE];
        let mut failed: Option<io::Error> = None;

        let output = loop {
            let (request, answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            let mut kept = |done: Result<(), BodyError>| match done {
                Ok(()) => Ok(()),
                Err(BodyError::Net(err)) => Err(err),
                Err(BodyError::Io(err)) => {
                    let net = NetError::failed(io::Error::new(err.kind(), "body storage failed"));
                    failed.get_or_insert(err);
                    Err(net)
                }
            };

            match request {
                ImapStdYield::Tag(()) => answer.reply(ImapStdOutput::Tag(tags.generate())),
                ImapStdYield::Net(ask) => host.answer(ask, answer),
                ImapStdYield::BodyChunk(bytes) => {
                    let done = kept(body.write(&bytes).map_err(BodyError::Io));
                    answer.reply(ImapStdOutput::BodyChunk(done));
                }
                ImapStdYield::BodyStart(uid) => {
                    let done = kept(body.start(uid).map_err(BodyError::Io));
                    answer.reply(ImapStdOutput::BodyStart(done));
                }
                ImapStdYield::BodyEnd(()) => {
                    let done = kept(body.end().map_err(BodyError::Io));
                    answer.reply(ImapStdOutput::BodyEnd(done));
                }
                ImapStdYield::BodyStream((handle, len)) => {
                    let stream = body_from_stream(host, handle, len, &mut copy, body);
                    let done = kept(stream);
                    answer.reply(ImapStdOutput::BodyStream(done));
                }
                ImapStdYield::BodyWrite((handle, len)) => {
                    let done = kept(body_to_stream(host, handle, len, &mut copy, body));
                    answer.reply(ImapStdOutput::BodyWrite(done));
                }
            }
        };

        let output = match failed {
            Some(err) => Err(err.into()),
            None => output.map_err(ImapClientError::from),
        };

        self.lost = output
            .as_ref()
            .is_err_and(ImapClientError::is_connection_lost);
        output
    }

    /// Consumes the client into a background watcher.
    ///
    /// Drop the returned stream (or call its `close`) to wind down: the
    /// worker interrupts its pending read or sleep, which ends the watch,
    /// then drops the connection. `capability` selects the QRESYNC path
    /// or the whole-mailbox fallback, and `opts.shutdown_poll` how long
    /// winding down may take. [`ImapMailboxWatchStream::wait_opened`]
    /// tells when the mailbox is open.
    pub fn mailbox_watch(
        self,
        mailbox: Mailbox<'static>,
        capability: &[Capability<'static>],
        opts: ImapMailboxWatchStreamOptions,
    ) -> Result<ImapMailboxWatchStream, ImapClientError> {
        if self.lost {
            return Err(ImapClientError::ConnectionLost);
        }

        let Self {
            mut host,
            handle,
            mut buffer,
            mut tags,
            ..
        } = self;

        let capability = capability.to_vec();
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = shutdown.clone();
        let (tx, rx) = mpsc::sync_channel::<Result<ImapMailboxWatchEvent, ImapClientError>>(256);
        let (opened_tx, opened_rx) = mpsc::sync_channel(1);

        let worker = thread::spawn(move || {
            let shutdown = worker_shutdown;
            let poll = opts.shutdown_poll;
            let start = Instant::now();
            let mut opened_tx = Some(opened_tx);
            let mut state = opts.resume_from;

            let watch_opts = ImapMailboxWatchOptions {
                idle_timeout: opts.idle_timeout,
                poll: opts.poll,
            };
            let io = Io::<ImapStdWatch>::new();
            let output = {
                let watch =
                    imap_mailbox_watch(io, handle, &capability, mailbox, &mut state, watch_opts);
                let watch = pin!(watch);
                let mut pump = Pump::<ImapStdWatch, _, _>::new(watch, &mut buffer);

                loop {
                    let (request, mut answer) = match pump.resume() {
                        PumpState::Yielded { request, answer } => (request, answer),
                        PumpState::Complete(output) => break Some(output),
                    };

                    match request {
                        ImapStdWatchYield::Tag(()) => {
                            answer.reply(ImapStdWatchOutput::Tag(tags.generate()));
                        }
                        ImapStdWatchYield::Net(NetYield::Read((handle, timeout))) => {
                            let read = match answer.spare(handle) {
                                Ok(spare) => {
                                    watch_read(&mut host, handle, spare, timeout, poll, &shutdown)
                                }
                                Err(err) => Err(err.into()),
                            };

                            match read {
                                Ok(n) => answer.filled(handle, n),
                                Err(err) => answer.fail::<NetRead>(err),
                            }
                        }
                        ImapStdWatchYield::Net(ask) => host.answer(ask, answer),
                        ImapStdWatchYield::Now(()) => {
                            answer.reply(ImapStdWatchOutput::Now(start.elapsed()));
                        }
                        ImapStdWatchYield::Sleep(duration) => {
                            let slept = watch_sleep(duration, poll, &shutdown);
                            answer.reply(ImapStdWatchOutput::Sleep(slept));
                        }
                        ImapStdWatchYield::Emit(event) => {
                            if tx.send(Ok(event)).is_err() {
                                break None;
                            }

                            answer.reply(ImapStdWatchOutput::Emit(()));
                        }
                        ImapStdWatchYield::Open(()) => {
                            if let Some(opened_tx) = opened_tx.take() {
                                opened_tx.send(()).ok();
                            }

                            answer.reply(ImapStdWatchOutput::Open(()));
                        }
                    }
                }
            };

            if let Some(Err(err)) = output {
                tx.send(Err(err.into())).ok();
            }

            state
        });

        Ok(ImapMailboxWatchStream {
            rx: Some(rx),
            handle: Some(worker),
            shutdown,
            opened_rx,
            opened: AtomicBool::new(false),
        })
    }

    /// `FETCH <id> (BODY.PEEK[])` streaming the message body straight
    /// into `sink`; the body never lands in memory whole.
    ///
    /// Peek leaves `\Seen` untouched. Returns once the tagged response
    /// is parsed; a missing id completes with an empty sink.
    pub fn fetch_body_stream(
        &mut self,
        id: NonZeroU32,
        uid: bool,
        sink: impl Write,
    ) -> Result<(), ImapClientError> {
        let opts = ImapMessageFetchStreamOptions {
            uid,
            ..Default::default()
        };
        let io = Io::<ImapStd>::new();
        let fetch = pin!(imap_message_fetch_stream(io, self.handle, id, opts));
        let mut body = BodySink(sink);
        self.pump_bodies(fetch, &mut body)
    }

    /// `UID FETCH <set> (UID BODY.PEEK[])` streaming every message body
    /// in one command: N bodies for one round trip.
    ///
    /// Each message is routed to its own sink: `open(uid)` returns a
    /// fresh sink when a message begins, its body is streamed into it,
    /// and `done(uid, sink)` commits it when the message ends. No body is
    /// held in memory whole. A requested UID absent on the server simply
    /// never calls `open` nor `done`.
    pub fn fetch_bodies_stream<S: Write>(
        &mut self,
        sequence_set: SequenceSet,
        uid: bool,
        open: impl FnMut(u32) -> io::Result<S>,
        done: impl FnMut(u32, S) -> io::Result<()>,
    ) -> Result<(), ImapClientError> {
        let opts = ImapMessageFetchStreamBatchOptions {
            uid,
            ..Default::default()
        };
        let io = Io::<ImapStd>::new();
        let fetch = imap_message_fetch_stream_batch(io, self.handle, sequence_set, opts);
        let fetch = pin!(fetch);
        let mut body = BodySinks {
            open,
            done,
            current: None,
        };
        self.pump_bodies(fetch, &mut body)
    }

    /// `APPEND` streaming `len` octets from `source` straight to the
    /// stream; the body never lands in memory whole.
    ///
    /// `len` must match the source exactly: IMAP declares the octet
    /// count up front, so a shorter source poisons the connection.
    /// Synchronising by default so the server can reject before the body
    /// is sent; set `opts.non_sync` to skip the wait. A `len` past what a
    /// literal can announce fails with [`ImapClientError::MessageTooLong`]
    /// before anything is written.
    pub fn append_stream(
        &mut self,
        mailbox: Mailbox<'_>,
        source: impl Read,
        len: usize,
        opts: ImapMessageAppendOptions,
    ) -> Result<ImapMessageAppendOutput, ImapClientError> {
        let Ok(literal_len) = u32::try_from(len) else {
            return Err(ImapClientError::MessageTooLong(len));
        };

        let io = Io::<ImapStd>::new();
        let append = imap_message_append_stream(io, self.handle, mailbox, literal_len, opts);
        let append = pin!(append);
        let mut body = BodySource(source);
        self.pump_bodies(append, &mut body)
    }
}

#[cfg(feature = "std")]
impl fmt::Debug for ImapClientStd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapClientStd")
            .field("handle", &self.handle)
            .field("pre_authenticated", &self.pre_authenticated)
            .finish_non_exhaustive()
    }
}

/// Reads `handle` for the mailbox watch, `timeout` at most, waking up
/// every `poll` to look at the `shutdown` flag.
///
/// A raised flag interrupts the read, which ends the watch; only the
/// timeout the coroutine asked for times it out, so that an IDLE is not
/// refreshed at every wakeup.
#[cfg(feature = "std")]
fn watch_read(
    host: &mut NetHost,
    handle: Handle,
    spare: &mut [u8],
    timeout: Option<Duration>,
    poll: Duration,
    shutdown: &AtomicBool,
) -> Result<usize, NetError> {
    let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));

    loop {
        if shutdown.load(Ordering::SeqCst) {
            return Err(NetError::Interrupted);
        }

        let step = match deadline {
            Some(deadline) => match deadline.checked_duration_since(Instant::now()) {
                Some(left) if !left.is_zero() => left.min(poll),
                _ => return Err(NetError::TimedOut),
            },
            None => poll,
        };

        match host.read(handle, spare, Some(step)) {
            Err(NetError::TimedOut) => continue,
            read => return read,
        }
    }
}

/// The shortest step of a polling watch's sleep between two looks at its
/// shutdown flag: a zero `shutdown_poll` would never sleep.
#[cfg(feature = "std")]
const WATCH_MIN_POLL: Duration = Duration::from_millis(1);

/// Sleeps `duration` for a polling mailbox watch, in `poll` steps; a
/// raised `shutdown` flag interrupts it.
#[cfg(feature = "std")]
fn watch_sleep(
    duration: Duration,
    poll: Duration,
    shutdown: &AtomicBool,
) -> Result<(), TimeInterrupted> {
    let mut left = duration;

    while !left.is_zero() {
        if shutdown.load(Ordering::SeqCst) {
            return Err(TimeInterrupted);
        }

        let step = left.min(poll.max(WATCH_MIN_POLL));
        thread::sleep(step);
        left -= step;
    }

    Ok(())
}

/// Options of [`ImapClientStd::mailbox_watch`].
#[derive(Clone, Debug)]
#[cfg(feature = "std")]
pub struct ImapMailboxWatchStreamOptions {
    /// The state a previous watch of the same mailbox ended with, from
    /// [`ImapMailboxWatchStream::into_state`], to resume from instead
    /// of taking a new baseline.
    pub resume_from: Option<ImapMailboxWatchState>,
    /// How long the worker may sit in a read or a sleep before it looks
    /// at the shutdown flag again.
    ///
    /// It is also the worst case for [`ImapMailboxWatchStream::close`]
    /// against a silent server. A caller that wants a prompt Ctrl+C picks
    /// a second or less and pays a wakeup per interval; the default of
    /// five seconds suits a long-running watch nobody is waiting on.
    pub shutdown_poll: Duration,
    /// How long an IDLE is held before it is re-issued, `None` taking
    /// io-imap's own default. Ignored when `poll` selects the polling
    /// watch, which holds no IDLE.
    pub idle_timeout: Option<Duration>,
    /// Re-read the mailbox on this interval instead of holding IDLE.
    ///
    /// `None`, the default, holds IDLE and lets the server speak first,
    /// which is what a server offering it deserves. A value picks the
    /// polling watch and sets how long it waits between two re-reads,
    /// for a server whose IDLE cannot be trusted.
    pub poll: Option<Duration>,
}

#[cfg(feature = "std")]
impl Default for ImapMailboxWatchStreamOptions {
    fn default() -> Self {
        Self {
            resume_from: None,
            shutdown_poll: Duration::from_secs(5),
            idle_timeout: None,
            poll: None,
        }
    }
}

/// Background-worker watch stream; drop or [`Self::close`] to wind down.
#[cfg(feature = "std")]
pub struct ImapMailboxWatchStream {
    rx: Option<Receiver<Result<ImapMailboxWatchEvent, ImapClientError>>>,
    handle: Option<JoinHandle<Option<ImapMailboxWatchState>>>,
    shutdown: Arc<AtomicBool>,
    opened_rx: Receiver<()>,
    opened: AtomicBool,
}

#[cfg(feature = "std")]
impl ImapMailboxWatchStream {
    /// Whether the worker opened the mailbox, its EXAMINE having succeeded.
    pub fn opened(&self) -> bool {
        self.wait_opened(Duration::ZERO).is_ok()
    }

    /// Waits up to `timeout` for the worker to open the mailbox.
    ///
    /// `Disconnected` tells a worker that ended unopened, its error
    /// waiting on the stream.
    pub fn wait_opened(&self, timeout: Duration) -> Result<(), RecvTimeoutError> {
        if self.opened.load(Ordering::SeqCst) {
            return Ok(());
        }

        self.opened_rx.recv_timeout(timeout)?;
        self.opened.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Non-blocking probe for the next event.
    pub fn try_recv(&self) -> Result<Result<ImapMailboxWatchEvent, ImapClientError>, TryRecvError> {
        match &self.rx {
            Some(rx) => rx.try_recv(),
            None => Err(TryRecvError::Disconnected),
        }
    }

    /// Waits up to `timeout` for the next event.
    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Result<ImapMailboxWatchEvent, ImapClientError>, RecvTimeoutError> {
        match &self.rx {
            Some(rx) => rx.recv_timeout(timeout),
            None => Err(RecvTimeoutError::Disconnected),
        }
    }

    /// Signals shutdown and joins the worker.
    pub fn close(self) -> Result<(), ImapClientError> {
        self.into_state()?;
        Ok(())
    }

    /// Signals shutdown, joins the worker and returns what the watch
    /// knew of its mailbox, `None` when it ended before its baseline.
    ///
    /// Called once the stream has yielded its error, it gives the state
    /// to resume from on a new connection, through
    /// [`ImapMailboxWatchStreamOptions::resume_from`].
    pub fn into_state(mut self) -> Result<Option<ImapMailboxWatchState>, ImapClientError> {
        match self.stop() {
            Some(Ok(state)) => Ok(state),
            Some(Err(_)) => Err(io::Error::other("IMAP watch worker panicked").into()),
            None => Ok(None),
        }
    }

    /// Winds the worker down and joins it, once.
    ///
    /// The receiver is dropped before the join, so a worker blocked on a
    /// full channel fails its send and returns.
    fn stop(&mut self) -> Option<thread::Result<Option<ImapMailboxWatchState>>> {
        self.shutdown.store(true, Ordering::SeqCst);
        self.rx.take();
        self.handle.take().map(JoinHandle::join)
    }
}

#[cfg(feature = "std")]
impl Iterator for ImapMailboxWatchStream {
    type Item = Result<ImapMailboxWatchEvent, ImapClientError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.rx.as_ref()?.recv().ok()
    }
}

#[cfg(feature = "std")]
impl Drop for ImapMailboxWatchStream {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Why moving a message body failed: the stream, or the caller's
/// storage.
#[cfg(feature = "std")]
enum BodyError {
    Net(NetError),
    Io(io::Error),
}

/// The caller's storage a streamed command moves message bodies to or
/// from.
///
/// Each method answers one request of the streaming coroutines; what a
/// storage has no use for fails as unsupported.
#[cfg(feature = "std")]
trait BodyHost {
    /// A message body begins, for the message `uid`.
    fn start(&mut self, uid: u32) -> io::Result<()> {
        let _ = uid;
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Octets of the current message body.
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let _ = bytes;
        Err(io::ErrorKind::Unsupported.into())
    }

    /// The current message body ended.
    fn end(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Reads the next octets of the message to append into `buf`.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let _ = buf;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// One body, into one sink.
#[cfg(feature = "std")]
struct BodySink<W>(W);

#[cfg(feature = "std")]
impl<W: Write> BodyHost for BodySink<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.write_all(bytes)
    }
}

/// Several bodies, each into the sink `open` gives and `done` commits.
#[cfg(feature = "std")]
struct BodySinks<S, O, D> {
    open: O,
    done: D,
    current: Option<(u32, S)>,
}

#[cfg(feature = "std")]
impl<S, O, D> BodyHost for BodySinks<S, O, D>
where
    S: Write,
    O: FnMut(u32) -> io::Result<S>,
    D: FnMut(u32, S) -> io::Result<()>,
{
    fn start(&mut self, uid: u32) -> io::Result<()> {
        self.current = Some((uid, (self.open)(uid)?));
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        match &mut self.current {
            Some((_, sink)) => sink.write_all(bytes),
            None => Err(io::Error::other("message body outside a message")),
        }
    }

    fn end(&mut self) -> io::Result<()> {
        match self.current.take() {
            Some((uid, sink)) => (self.done)(uid, sink),
            None => Err(io::Error::other("message end outside a message")),
        }
    }
}

/// One message to append, read from a source.
#[cfg(feature = "std")]
struct BodySource<R>(R);

#[cfg(feature = "std")]
impl<R: Read> BodyHost for BodySource<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

/// Moves exactly `len` octets of `handle` into the current body, through
/// `copy`, each read waiting the host's read timeout at most; the stream
/// ending first is [`NetError::Eof`].
#[cfg(feature = "std")]
fn body_from_stream(
    host: &mut NetHost,
    handle: Handle,
    len: u32,
    copy: &mut [u8],
    body: &mut dyn BodyHost,
) -> Result<(), BodyError> {
    let mut left = len as usize;

    while left > 0 {
        let want = left.min(copy.len());
        let n = host
            .read(handle, &mut copy[..want], None)
            .map_err(BodyError::Net)?;

        if n == 0 {
            return Err(BodyError::Net(NetError::Eof));
        }

        body.write(&copy[..n]).map_err(BodyError::Io)?;
        left -= n;
    }

    Ok(())
}

/// Moves exactly `len` octets of the message to append to `handle`,
/// through `copy`; the source ending first is [`NetError::Eof`].
#[cfg(feature = "std")]
fn body_to_stream(
    host: &mut NetHost,
    handle: Handle,
    len: u32,
    copy: &mut [u8],
    body: &mut dyn BodyHost,
) -> Result<(), BodyError> {
    let mut left = len as usize;

    while left > 0 {
        let want = left.min(copy.len());

        let n = match body.read(&mut copy[..want]) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(BodyError::Io(err)),
        };

        if n == 0 {
            return Err(BodyError::Net(NetError::Eof));
        }

        host.write(handle, &copy[..n]).map_err(BodyError::Net)?;
        left -= n;
    }

    Ok(())
}

#[cfg(all(test, feature = "std"))]
mod tests {
    use std::{
        io::{BufRead, BufReader},
        net::TcpListener,
    };

    use alloc::{format, string::ToString};

    use imap_codec::imap_types::{
        command::CommandBody,
        response::{Code, StatusKind},
        secret::Secret,
    };
    use pimalaya_stream::{proxy::Proxy, tls::Tls};
    use url::Url;

    use io_sasl::{login::SaslLoginCreds, mechanism::SaslMechanism};

    #[cfg(feature = "scram")]
    use crate::rfc7677::auth_scram_sha_256::*;
    use crate::{
        client::*,
        coroutine::script::{Scripted, Step, script},
        rfc2177::idle::ImapIdleError,
        rfc7628::auth_oauthbearer::*,
        sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
        send::imap_send,
    };

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn append_stream_over_u32_fails_before_writing() {
        let host = NetHost::new(Tls::default(), Proxy::None);
        let mut client = ImapClientStd::with_host(host, HANDLE);
        let len = u32::MAX as usize + 101;

        let err = client
            .append_stream(Mailbox::Inbox, io::empty(), len, Default::default())
            .unwrap_err();

        assert!(matches!(err, ImapClientError::MessageTooLong(n) if n == len));
    }

    #[test]
    fn status_gives_the_response_code_of_a_refused_command() {
        let status = ImapStatusError {
            kind: StatusKind::No,
            code: Some(Code::TryCreate),
            text: "mailbox does not exist".into(),
        };
        let err = ImapClientError::from(ImapMessageCopyError::No(status.clone()));
        assert_eq!(Some(&status), err.status());

        let err = ImapClientError::from(ImapMessageCopyError::MissingTagged);
        assert_eq!(None, err.status());
    }

    #[test]
    fn status_gives_the_response_code_of_a_refused_session() {
        let status = ImapStatusError {
            kind: StatusKind::No,
            code: Some(Code::Alert),
            text: "account disabled".into(),
        };

        let err = ImapAuthPlainError::No(status.clone());
        let err = ImapClientError::from(ImapSessionOpenError::from(err));
        assert_eq!(Some(&status), err.status());

        let err = ImapClientError::from(ImapMailboxCreateError::No(status.clone()));
        assert_eq!(Some(&status), err.status());
    }

    /// A failure of the host, whichever command it reached, loses the
    /// connection as the end of the stream does.
    #[test]
    fn connection_is_lost_on_eof_bye_and_io_error() {
        let eof = ImapAuthPlainError::Send(ImapSendError::Eof);
        let bye = ImapIdleError::Bye("going down".into());
        let io = io::Error::from(io::ErrorKind::BrokenPipe);
        let net = ImapSendError::Net(NetError::failed(io::Error::from(io::ErrorKind::BrokenPipe)));

        for err in [
            ImapClientError::from(ImapNoopError::Send(ImapSendError::Eof)),
            ImapClientError::from(ImapSessionOpenError::from(eof)),
            ImapClientError::from(ImapGreetingGetError::Eof),
            ImapClientError::from(ImapMessageFetchError::Bye("going down".into())),
            ImapClientError::from(ImapMailboxWatchError::from(bye)),
            ImapClientError::from(ImapMailboxWatchError::from(ImapIdleError::Eof)),
            ImapClientError::from(ImapMessageFetchStreamError::ShortBody),
            ImapClientError::from(ImapNoopError::Send(net)),
            ImapClientError::from(ImapSessionOpenError::Net(NetError::Interrupted)),
            ImapClientError::from(io),
        ] {
            assert!(err.is_connection_lost(), "{err:?}");
        }
    }

    #[test]
    fn connection_is_kept_on_a_refused_command() {
        let status = ImapStatusError {
            kind: StatusKind::No,
            code: None,
            text: "mailbox does not exist".into(),
        };

        let err = ImapClientError::from(ImapMessageCopyError::No(status));
        assert!(!err.is_connection_lost());

        let send = ImapSendError::DecodingFailure(Secret::new(Box::from(&b"A1 ?"[..])));
        let err = ImapClientError::from(ImapNoopError::Send(send));
        assert!(!err.is_connection_lost());
    }

    #[test]
    fn closing_a_watch_stream_nobody_drains_returns() {
        let (tx, rx) = mpsc::sync_channel(1);
        let handle = thread::spawn(move || {
            for _ in 0..3 {
                let uid = NonZeroU32::MIN;
                let event = ImapMailboxWatchEvent::EnvelopeRemoved { uid };

                if tx.send(Ok(event)).is_err() {
                    break;
                }
            }

            None
        });
        let stream = ImapMailboxWatchStream {
            rx: Some(rx),
            handle: Some(handle),
            shutdown: Arc::new(AtomicBool::new(false)),
            opened_rx: mpsc::sync_channel(1).1,
            opened: AtomicBool::new(false),
        };

        let (closed_tx, closed_rx) = mpsc::channel();
        thread::spawn(move || {
            stream.close().ok();
            closed_tx.send(()).ok();
        });

        let closed = closed_rx.recv_timeout(Duration::from_secs(2));
        assert!(closed.is_ok(), "close is still waiting for the worker");
    }

    #[test]
    fn a_watch_stream_opens_once_its_examine_succeeds() {
        let stream = watch_stream(|command| {
            if command.contains("EXAMINE") {
                "* OK [UIDVALIDITY 1] uid validity\r\n{tag} OK [READ-ONLY] done\r\n"
            } else if command.contains("IDLE") {
                "+ idling\r\n"
            } else {
                "{tag} OK done\r\n"
            }
        });

        assert_eq!(Ok(()), stream.wait_opened(Duration::from_secs(5)));
        assert!(stream.opened());
        stream.close().expect("worker wound down");
    }

    #[test]
    fn a_watch_stream_refused_its_examine_never_opens() {
        let mut stream = watch_stream(|command| {
            if command.contains("EXAMINE") {
                "{tag} NO no such mailbox\r\n"
            } else {
                "{tag} OK done\r\n"
            }
        });

        let opened = stream.wait_opened(Duration::from_secs(5));
        assert_eq!(Err(RecvTimeoutError::Disconnected), opened);
        assert!(!stream.opened());

        let err = stream
            .next()
            .expect("an error")
            .expect_err("examine refused");
        let status = err.status().expect("a refusal");
        assert_eq!(StatusKind::No, status.kind);
    }

    /// The fallback watch of INBOX over a loopback server greeting with
    /// PREAUTH, then answering each command line with `answer`, `{tag}`
    /// standing for its tag.
    fn watch_stream(answer: fn(&str) -> &'static str) -> ImapMailboxWatchStream {
        let opts = ImapMailboxWatchStreamOptions {
            shutdown_poll: Duration::from_millis(10),
            ..Default::default()
        };

        watch_stream_with(answer, opts)
    }

    /// The watch of [`watch_stream`] with `opts`.
    fn watch_stream_with(
        answer: fn(&str) -> &'static str,
        opts: ImapMailboxWatchStreamOptions,
    ) -> ImapMailboxWatchStream {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            writer
                .write_all(b"* PREAUTH [CAPABILITY IMAP4rev1] ready\r\n")
                .ok();

            for line in BufReader::new(stream).lines() {
                let Ok(line) = line else { break };
                let tag = line.split(' ').next().unwrap_or_default();
                let reply = answer(&line).replace("{tag}", tag);

                if writer.write_all(reply.as_bytes()).is_err() {
                    break;
                }
            }
        });

        let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
        let connect = ImapClientStdConnectOptions {
            proxy: Proxy::None,
            ..Default::default()
        };
        let (client, _) = ImapClientStd::connect(&url, connect).expect("connected");

        client
            .mailbox_watch(Mailbox::Inbox, &[], opts)
            .expect("watch started")
    }

    #[test]
    fn a_connected_client_runs_its_commands_on_the_opened_handle() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            writer
                .write_all(b"* OK [CAPABILITY IMAP4rev1] ready\r\n")
                .unwrap();
            let mut lines = BufReader::new(stream).lines();
            let line = lines.next().unwrap().unwrap();
            writer.write_all(b"* 3 EXISTS\r\n").unwrap();
            let tag = line.split(' ').next().unwrap();
            let reply = format!("{tag} OK done\r\n");
            writer.write_all(reply.as_bytes()).unwrap();
            line
        });

        let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
        let opts = ImapClientStdConnectOptions {
            proxy: Proxy::None,
            ..Default::default()
        };
        let (mut client, capability) = ImapClientStd::connect(&url, opts).unwrap();
        assert_eq!([Capability::Imap4Rev1], *capability);
        assert!(!client.pre_authenticated);

        let updates = client.noop().unwrap();
        assert_eq!(Some(3), updates.data.exists);
        assert!(server.join().unwrap().ends_with(" NOOP"));
    }

    /// The std client holds the settings of network profile 0 only: session
    /// options naming another fail the connect before any socket opens.
    #[test]
    fn a_profile_other_than_the_default_fails_the_connect_unopened() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();

        let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
        let opts = ImapClientStdConnectOptions {
            proxy: Proxy::None,
            session: ImapSessionOpenOptions {
                profile: NetProfile(3),
                ..Default::default()
            },
            read_timeout: Some(Duration::from_millis(200)),
            ..Default::default()
        };
        let err = ImapClientStd::connect(&url, opts).unwrap_err();

        assert!(
            matches!(err, ImapClientError::ProfileUnsupported(NetProfile(3))),
            "{err:?}"
        );
        assert_eq!(
            err.to_string(),
            "IMAP network profile 3 unsupported: the std client connects with profile 0 only"
        );
        assert!(!err.is_connection_lost());

        let accepted = listener.accept().map(drop);
        assert!(
            matches!(&accepted, Err(err) if err.kind() == io::ErrorKind::WouldBlock),
            "{accepted:?}"
        );
    }

    /// The vocabulary embeds io-free's whole network group, so the host
    /// answers a close as it answers the commands, and the stream is gone
    /// for the next one.
    #[test]
    fn a_connected_client_closes_its_stream_through_run() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .write_all(b"* OK [CAPABILITY IMAP4rev1] ready\r\n")
                .unwrap();
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).unwrap();
            rest
        });

        let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
        let opts = ImapClientStdConnectOptions {
            proxy: Proxy::None,
            ..Default::default()
        };
        let (mut client, _) = ImapClientStd::connect(&url, opts).unwrap();
        let handle = client.handle();

        client
            .run(async move {
                let close = IO.close(handle).await;
                close.map_err(ImapSessionOpenError::from)
            })
            .unwrap();
        assert!(server.join().unwrap().is_empty());

        let err = client.noop().unwrap_err();
        assert!(err.is_connection_lost(), "{err:?}");
    }

    impl ImapClient for Scripted<'_> {
        fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, ImapClientError>
        where
            F: Future<Output = Result<T, E>>,
            ImapClientError: From<E>,
        {
            Ok(self.pump(coroutine)?)
        }
    }

    /// `authenticate` runs the SASL exchange of the credentials, LOGIN
    /// credentials included, where `login` sends the LOGIN command, its
    /// password a secret.
    #[test]
    fn authenticate_runs_sasl_and_login_the_command() {
        let steps = [
            Step::Write(b"A1 AUTHENTICATE LOGIN\r\n"),
            Step::Read(b"+ VXNlcm5hbWU6\r\n"),
            Step::Write(b"YWxpY2U=\r\n"),
            Step::Read(b"+ UGFzc3dvcmQ6\r\n"),
            Step::Write(b"c2VjcmV0\r\n"),
            Step::Read(b"A1 OK done\r\n"),
            Step::Write(b"A2 LOGIN alice secret\r\n"),
            Step::Read(b"A2 OK done\r\n"),
        ];
        let mut client = Scripted::new(&steps);
        let sasl = Sasl::Login(SaslLoginCreds {
            username: String::from("alice"),
            password: SecretString::from("secret"),
        });

        client.authenticate(sasl, Default::default()).unwrap();

        let password = SecretString::from("secret");
        client
            .login("alice", &password, Default::default())
            .unwrap();
        client.finish();
    }

    /// Answers a watch of an empty mailbox holding IDLE.
    fn idle_answer(command: &str) -> &'static str {
        if command.contains("EXAMINE") {
            "* OK [UIDVALIDITY 1] uid validity\r\n{tag} OK [READ-ONLY] done\r\n"
        } else if command.contains("IDLE") {
            "+ idling\r\n"
        } else {
            "{tag} OK done\r\n"
        }
    }

    /// An IDLE held for as long as a duration can say is held, not a
    /// deadline overflowing the clock: the worker keeps the state it
    /// knew, for a later watch.
    #[test]
    fn a_watch_with_an_endless_idle_timeout_keeps_its_state() {
        let opts = ImapMailboxWatchStreamOptions {
            shutdown_poll: Duration::from_millis(10),
            idle_timeout: Some(Duration::MAX),
            ..Default::default()
        };
        let stream = watch_stream_with(idle_answer, opts);

        assert_eq!(Ok(()), stream.wait_opened(Duration::from_secs(5)));
        thread::sleep(Duration::from_millis(100));

        let state = stream.into_state().expect("worker wound down");
        assert!(state.is_some());
    }

    /// The EXAMINE commands a polling watch sent.
    static EXAMINED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

    /// A polling watch told to look at its shutdown flag continuously
    /// still sleeps its interval and re-reads, rather than spinning in
    /// place.
    #[test]
    fn a_polling_watch_with_a_zero_shutdown_poll_re_reads() {
        let opts = ImapMailboxWatchStreamOptions {
            shutdown_poll: Duration::ZERO,
            poll: Some(Duration::from_millis(20)),
            ..Default::default()
        };
        let stream = watch_stream_with(
            |command| {
                if command.contains("EXAMINE") {
                    EXAMINED.fetch_add(1, Ordering::SeqCst);
                }

                idle_answer(command)
            },
            opts,
        );

        let start = Instant::now();

        while EXAMINED.load(Ordering::SeqCst) < 2 && start.elapsed() < Duration::from_secs(5) {
            thread::sleep(Duration::from_millis(10));
        }

        assert!(
            EXAMINED.load(Ordering::SeqCst) >= 2,
            "the watch never re-read"
        );
        stream.close().expect("worker wound down");
    }

    /// A server going silent mid-command fails the command once the read
    /// deadline passed, the connection lost, rather than blocking for
    /// ever.
    #[test]
    fn a_silent_server_fails_the_command_at_its_read_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .write_all(b"* PREAUTH [CAPABILITY IMAP4rev1] ready\r\n")
                .unwrap();
            thread::sleep(Duration::from_secs(2));
        });

        let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
        let opts = ImapClientStdConnectOptions {
            proxy: Proxy::None,
            read_timeout: Some(Duration::from_millis(200)),
            ..Default::default()
        };
        let (mut client, _) = ImapClientStd::connect(&url, opts).unwrap();

        let start = Instant::now();
        let err = client.noop().unwrap_err();

        assert!(start.elapsed() < Duration::from_secs(1), "{err:?}");
        assert!(err.is_connection_lost(), "{err:?}");
        server.join().unwrap();
    }

    /// A command failing at its read deadline leaves its response on the
    /// stream: the commands after it are refused unwritten, never
    /// answered by the late untagged data of the one that timed out.
    #[test]
    fn a_late_response_answers_no_later_command() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .write_all(b"* PREAUTH [CAPABILITY IMAP4rev1] ready\r\n")
                .unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            let tag = first.split(' ').next().unwrap().to_string();
            thread::sleep(Duration::from_millis(400));
            let late = format!("* LIST () \"/\" Ghost\r\n{tag} OK done\r\n");
            stream.write_all(late.as_bytes()).unwrap();

            let mut second = String::new();
            let _ = reader.read_line(&mut second);

            if let Some(tag) = second.split(' ').next().filter(|tag| !tag.is_empty()) {
                let answer = format!("* LIST () \"/\" INBOX\r\n{tag} OK done\r\n");
                let _ = stream.write_all(answer.as_bytes());
            }

            second
        });

        let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
        let opts = ImapClientStdConnectOptions {
            proxy: Proxy::None,
            read_timeout: Some(Duration::from_millis(200)),
            ..Default::default()
        };
        let (mut client, _) = ImapClientStd::connect(&url, opts).unwrap();
        let pattern = || ListMailbox::try_from("*").unwrap();

        let err = client.list(Mailbox::Inbox, pattern()).unwrap_err();
        assert!(err.is_connection_lost(), "{err:?}");

        thread::sleep(Duration::from_millis(400));
        let again = client.list(Mailbox::Inbox, pattern());
        drop(client);
        let written = server.join().unwrap();

        assert!(
            matches!(again, Err(ImapClientError::ConnectionLost)),
            "{again:?}"
        );
        assert!(written.is_empty(), "written after the loss: {written}");
    }

    /// A server accepting the connection and never answering the
    /// ClientHello fails an implicit TLS connect once the read deadline
    /// passed, the handshake bounded as the reads are.
    #[test]
    fn a_silent_tls_peer_fails_the_connect_at_the_read_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let _server = thread::spawn(move || {
            let (_stream, _) = listener.accept().unwrap();
            thread::sleep(Duration::from_secs(5));
        });

        let (tx, rx) = std::sync::mpsc::channel();

        thread::spawn(move || {
            let url = Url::parse(&format!("imaps://127.0.0.1:{port}")).unwrap();
            let opts = ImapClientStdConnectOptions {
                proxy: Proxy::None,
                read_timeout: Some(Duration::from_millis(200)),
                ..Default::default()
            };
            let _ = tx.send(ImapClientStd::connect(&url, opts).map(|_| ()));
        });

        let res = rx.recv_timeout(Duration::from_secs(2));
        let res = res.expect("connect still blocked 2 s after a 200 ms deadline");
        let err = res.unwrap_err();

        assert!(
            matches!(
                err,
                ImapClientError::SessionOpen(ImapSessionOpenError::Net(NetError::TimedOut))
            ),
            "{err:?}"
        );
    }

    /// A server that stops reading fails a large APPEND once the read
    /// deadline passed, the write bounded as the reads are, and loses the
    /// connection.
    #[test]
    fn a_peer_not_reading_fails_a_write_at_the_read_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        let _server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .write_all(b"* PREAUTH [CAPABILITY IMAP4rev1] ready\r\n")
                .unwrap();
            let mut line = String::new();
            BufReader::new(&mut stream).read_line(&mut line).unwrap();
            stream.write_all(b"+ go\r\n").unwrap();
            thread::sleep(Duration::from_secs(5));
        });

        let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
        let opts = ImapClientStdConnectOptions {
            proxy: Proxy::None,
            read_timeout: Some(Duration::from_millis(200)),
            ..Default::default()
        };
        let (mut client, _) = ImapClientStd::connect(&url, opts).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();

        thread::spawn(move || {
            let mailbox = Mailbox::try_from("INBOX").unwrap();
            let message = alloc::vec![b'x'; 64 << 20];
            let opts = ImapMessageAppendOptions::default();
            let _ = tx.send(client.append(mailbox, &message, opts).map(|_| ()));
        });

        let res = rx.recv_timeout(Duration::from_secs(2));
        let res = res.expect("APPEND still writing 2 s after a 200 ms deadline");
        let err = res.unwrap_err();

        assert!(err.is_connection_lost(), "{err:?}");
        assert!(
            matches!(
                err,
                ImapClientError::MessageAppend(ImapMessageAppendError::Send(ImapSendError::Net(
                    NetError::TimedOut
                )))
            ),
            "{err:?}"
        );
    }

    /// An error leaving the stream inside a response, or a literal half
    /// sent, loses the connection: the next command would read the rest.
    #[test]
    fn connection_is_lost_mid_response() {
        let bytes = || ImapSendError::MessageTooLong(Secret::new(Box::from(&b"* 1 FETCH"[..])));
        let budget = crate::send::ImapSendBudget::default();

        for err in [
            ImapClientError::from(ImapNoopError::Send(bytes())),
            ImapClientError::from(ImapNoopError::Send(ImapSendError::ResponseTooLong(budget))),
            ImapClientError::from(ImapMessageFetchStreamError::MissingTagged),
            ImapClientError::from(ImapMessageFetchStreamBatchError::MissingTagged),
            ImapClientError::from(ImapMessageAppendStreamError::ShortMessage),
        ] {
            assert!(err.is_connection_lost(), "{err:?}");
        }
    }

    const IO: Io<Imap> = Io::new();

    /// What `status()` and `is_connection_lost()` answer for one error.
    type Answers = (Option<StatusKind>, bool);

    const KEPT: Answers = (None, false);
    const LOST: Answers = (None, true);
    const NO: Answers = (Some(StatusKind::No), false);
    const BAD: Answers = (Some(StatusKind::Bad), false);

    /// The answers for the six failures of a command, in the order
    /// `failures` builds them.
    const SEEN: [Answers; 6] = [NO, BAD, LOST, KEPT, LOST, KEPT];

    /// The answers for the six failures of a CAPABILITY or ID chained
    /// after another command: only the lost stream is seen.
    const CHAINED: [Answers; 6] = [KEPT, KEPT, KEPT, KEPT, LOST, KEPT];

    /// A NO, a BAD, a BYE, a missing completion, a lost stream and a
    /// decoding failure, built as a command builds them from its
    /// exchange.
    fn failures<E: ImapCommandError>() -> [E; 6] {
        let answers: [&[u8]; 6] = [
            b"A1 NO [TRYCREATE] refused\r\n",
            b"A1 BAD refused\r\n",
            b"* BYE going down\r\n",
            b"+ go ahead\r\n",
            b"",
            b"A1 ?\r\n",
        ];

        answers.map(|answer| {
            let steps = [Step::Write(b"A1 NOOP\r\n"), Step::Read(answer)];

            match script(imap_send(IO, HANDLE, CommandBody::Noop), &steps) {
                Ok(output) => output.completed::<E>().unwrap_err(),
                Err(err) => E::from(err),
            }
        })
    }

    fn assert_answers<E>(
        errs: impl IntoIterator<Item = E>,
        answers: impl IntoIterator<Item = Answers>,
        wrap: impl Fn(E) -> ImapClientError,
    ) {
        for (err, (status, lost)) in errs.into_iter().zip(answers) {
            let err = wrap(err);
            let kind = err.status().map(|status| status.kind);

            assert_eq!(status, kind, "status of {err:?}");
            assert_eq!(lost, err.is_connection_lost(), "lost on {err:?}");
        }
    }

    fn assert_seen<E: ImapCommandError>(wrap: impl Fn(E) -> ImapClientError) {
        assert_answers(failures(), SEEN, wrap);
    }

    fn assert_chained<E: ImapCommandError>(wrap: impl Fn(E) -> ImapClientError) {
        assert_answers(failures(), CHAINED, wrap);
    }

    #[test]
    fn failures_are_the_six_a_command_meets() {
        let [no, bad, bye, missing, eof, decoding] = failures::<ImapNoopError>();

        assert!(matches!(no, ImapNoopError::No(status) if status.code == Some(Code::TryCreate)));
        assert!(matches!(bad, ImapNoopError::Bad(_)));
        assert!(matches!(bye, ImapNoopError::Bye(text) if text == "going down"));
        assert!(matches!(missing, ImapNoopError::MissingTagged));
        assert!(matches!(eof, ImapNoopError::Send(ImapSendError::Eof)));

        let ImapNoopError::Send(decoding) = decoding else {
            panic!("expected a send error, got {decoding:?}");
        };
        assert!(matches!(decoding, ImapSendError::DecodingFailure(_)));
    }

    /// Every variant wrapping a command error, crossed with the six
    /// failures of a command.
    #[test]
    fn a_command_error_answers_status_and_connection_lost() {
        use ImapAuthenticateError as Auth;
        use ImapClientError as Client;
        use ImapMailboxWatchError as Watch;
        use ImapMessageSortError as Sort;
        use ImapSessionOpenError as Session;

        assert_seen(Client::Login);
        assert_seen(Client::Capability);
        assert_seen(Client::Noop);
        assert_seen(Client::ServerId);
        assert_seen(Client::ExtensionEnable);
        assert_seen(Client::MailboxList);
        assert_seen(Client::MailboxLsub);
        assert_seen(Client::MailboxStatus);
        assert_seen(Client::MailboxCreate);
        assert_seen(Client::MailboxDelete);
        assert_seen(Client::MailboxRename);
        assert_seen(Client::MailboxSubscribe);
        assert_seen(Client::MailboxUnsubscribe);
        assert_seen(Client::MailboxSelect);
        assert_seen(Client::MailboxExamine);
        assert_seen(Client::MailboxClose);
        assert_seen(Client::MailboxUnselect);
        assert_seen(Client::MailboxCheck);
        assert_seen(Client::MailboxExpunge);
        assert_seen(Client::MessageExpungeUid);
        assert_seen(Client::MessageSort);
        assert_seen(Client::MessageFetch);
        assert_seen(Client::MessageSearch);
        assert_seen(Client::MessageStore);
        assert_seen(Client::MessageCopy);
        assert_seen(Client::MessageMove);
        assert_seen(Client::MessageAppend);
        assert_seen(Client::MessageAppendStream);
        assert_seen(Client::MessageThread);

        assert_seen(|err| Client::MessageSort(Sort::Search(err)));
        assert_seen(|err| Client::MessageSort(Sort::Fetch(err)));

        assert_seen(|err| Client::Authenticate(Auth::Anonymous(err)));
        assert_seen(|err| Client::Authenticate(Auth::Login(err)));
        assert_seen(|err| Client::Authenticate(Auth::Plain(err)));
        assert_seen(|err| Client::Authenticate(Auth::Oauthbearer(err)));
        assert_seen(|err| Client::Authenticate(Auth::Xoauth2(err)));
        #[cfg(feature = "scram")]
        assert_seen(|err| Client::Authenticate(Auth::ScramSha256(err)));

        assert_seen(|err| Client::SessionOpen(Session::Capability(err)));
        assert_seen(|err| Client::SessionOpen(Session::Login(err)));
        assert_seen(|err| Client::SessionOpen(Session::AuthAnonymous(err)));
        assert_seen(|err| Client::SessionOpen(Session::AuthLogin(err)));
        assert_seen(|err| Client::SessionOpen(Session::AuthPlain(err)));
        assert_seen(|err| Client::SessionOpen(Session::AuthOauthbearer(err)));
        assert_seen(|err| Client::SessionOpen(Session::AuthXoauth2(err)));
        #[cfg(feature = "scram")]
        assert_seen(|err| Client::SessionOpen(Session::AuthScramSha256(err)));

        assert_seen(|err| Client::MailboxWatch(Watch::Examine(err)));
        assert_seen(|err| Client::MailboxWatch(Watch::Fetch(err)));
        assert_seen(|err| Client::MailboxWatch(Watch::Idle(err)));
        assert_seen(|err| Client::MailboxWatch(Watch::Enable(err)));
    }

    /// A CAPABILITY or ID chained after a greeting, a login or an
    /// authentication answers neither question, but for a lost stream.
    #[test]
    fn a_chained_command_error_answers_for_a_lost_stream_only() {
        use ImapAuthenticateError as Auth;
        use ImapClientError as Client;
        use ImapSessionOpenError as Session;

        let greeting = ImapGreetingGetError::Capability;
        assert_chained(|err| Client::Greeting(greeting(err)));
        assert_chained(|err| Client::SessionOpen(Session::Greeting(greeting(err))));

        let capability = ImapLoginError::Capability;
        let id = ImapLoginError::ServerId;
        assert_chained(|err| Client::Login(capability(err)));
        assert_chained(|err| Client::Login(id(err)));
        assert_chained(|err| Client::SessionOpen(Session::Login(capability(err))));
        assert_chained(|err| Client::SessionOpen(Session::Login(id(err))));

        let capability = ImapAuthAnonymousError::Capability;
        let id = ImapAuthAnonymousError::ServerId;
        assert_chained(|err| Client::Authenticate(Auth::Anonymous(capability(err))));
        assert_chained(|err| Client::Authenticate(Auth::Anonymous(id(err))));

        let capability = ImapAuthLoginError::Capability;
        let id = ImapAuthLoginError::ServerId;
        assert_chained(|err| Client::Authenticate(Auth::Login(capability(err))));
        assert_chained(|err| Client::Authenticate(Auth::Login(id(err))));

        let capability = ImapAuthPlainError::Capability;
        let id = ImapAuthPlainError::ServerId;
        assert_chained(|err| Client::Authenticate(Auth::Plain(capability(err))));
        assert_chained(|err| Client::Authenticate(Auth::Plain(id(err))));
        assert_chained(|err| Client::SessionOpen(Session::AuthPlain(capability(err))));
        assert_chained(|err| Client::SessionOpen(Session::AuthPlain(id(err))));

        let capability = ImapAuthOauthbearerError::Capability;
        let id = ImapAuthOauthbearerError::ServerId;
        assert_chained(|err| Client::Authenticate(Auth::Oauthbearer(capability(err))));
        assert_chained(|err| Client::Authenticate(Auth::Oauthbearer(id(err))));

        let capability = ImapAuthXoauth2Error::Capability;
        let id = ImapAuthXoauth2Error::ServerId;
        assert_chained(|err| Client::Authenticate(Auth::Xoauth2(capability(err))));
        assert_chained(|err| Client::Authenticate(Auth::Xoauth2(id(err))));

        #[cfg(feature = "scram")]
        {
            let capability = ImapAuthScramSha256Error::Capability;
            let id = ImapAuthScramSha256Error::ServerId;
            assert_chained(|err| Client::Authenticate(Auth::ScramSha256(capability(err))));
            assert_chained(|err| Client::Authenticate(Auth::ScramSha256(id(err))));
        }
    }

    /// The variants of every error with its own shape, and the variants
    /// of the client's own.
    #[test]
    fn an_error_of_its_own_shape_answers_status_and_connection_lost() {
        use ImapAuthenticateError as Auth;
        use ImapClientError as Client;
        use ImapGreetingGetError as Greeting;
        use ImapIdleError as Idle;
        use ImapMailboxWatchError as Watch;
        use ImapMessageFetchStreamBatchError as Batch;
        use ImapMessageFetchStreamError as Stream;
        use ImapRawError as Raw;
        use ImapSessionOpenError as Session;
        use ImapStartTlsError as StartTls;

        let refused = |kind| ImapStatusError {
            kind,
            code: None,
            text: "refused".into(),
        };
        let octets = || Secret::new(Box::from(&b"* ?"[..]));
        let text = || String::from("going down");
        let broken = || io::Error::from(io::ErrorKind::BrokenPipe);
        let cram = SaslMechanism::CramMd5;
        let uid = NonZeroU32::MIN;

        let logout = |answer: &[u8]| {
            let steps = [Step::Write(b"A1 LOGOUT\r\n"), Step::Read(answer)];
            Client::Logout(script(imap_logout(IO, HANDLE), &steps).unwrap_err())
        };

        let rows = [
            (logout(b"* BYE bye\r\nA1 NO refused\r\n"), NO),
            (logout(b"* BYE bye\r\nA1 BAD refused\r\n"), BAD),
            (logout(b"A1 OK done\r\n"), KEPT),
            (logout(b""), LOST),
            (logout(b"A1 ?\r\n"), KEPT),
            (Client::Greeting(Greeting::Bye(text())), LOST),
            (Client::Greeting(Greeting::Eof), LOST),
            (Client::Greeting(Greeting::DecodingFailure(octets())), KEPT),
            (Client::Greeting(Greeting::MessageTooLong(octets())), KEPT),
            (Client::Greeting(Greeting::Net(NetError::Eof)), LOST),
            (Client::StartTls(StartTls::No(text())), KEPT),
            (Client::StartTls(StartTls::Bad(text())), KEPT),
            (Client::StartTls(StartTls::Bye(text())), LOST),
            (Client::StartTls(StartTls::Eof), LOST),
            (Client::StartTls(StartTls::LineTooLong(1)), KEPT),
            (Client::StartTls(StartTls::Injection), KEPT),
            (Client::StartTls(StartTls::Net(NetError::Eof)), LOST),
            (Client::Raw(Raw::NoCommand), KEPT),
            (Client::Raw(Raw::MissingTag), KEPT),
            (Client::Raw(Raw::DuplicateTag(text())), KEPT),
            (Client::Raw(Raw::IncompleteCommand), KEPT),
            (Client::Raw(Raw::Eof), LOST),
            (Client::Raw(Raw::ResponseTooLong(1)), KEPT),
            (Client::Raw(Raw::MessageTooLong), KEPT),
            (Client::Raw(Raw::Net(NetError::Eof)), LOST),
            (
                Client::MessageFetchStream(Stream::No(refused(StatusKind::No))),
                NO,
            ),
            (
                Client::MessageFetchStream(Stream::Bad(refused(StatusKind::Bad))),
                BAD,
            ),
            (Client::MessageFetchStream(Stream::Bye(text())), LOST),
            (Client::MessageFetchStream(Stream::MissingTagged), LOST),
            (Client::MessageFetchStream(Stream::ShortBody), LOST),
            (Client::MessageFetchStream(Stream::UnexpectedLiteral), LOST),
            (Client::MessageFetchStream(Stream::LineTooLong(1)), LOST),
            (
                Client::MessageFetchStream(Stream::LiteralTooLong { len: 2, max: 1 }),
                LOST,
            ),
            (Client::MessageFetchStream(Stream::Net(NetError::Eof)), LOST),
            (
                Client::MessageFetchStreamBatch(Batch::No(refused(StatusKind::No))),
                NO,
            ),
            (
                Client::MessageFetchStreamBatch(Batch::Bad(refused(StatusKind::Bad))),
                BAD,
            ),
            (Client::MessageFetchStreamBatch(Batch::Bye(text())), LOST),
            (Client::MessageFetchStreamBatch(Batch::MissingTagged), LOST),
            (Client::MessageFetchStreamBatch(Batch::ShortBody), LOST),
            (Client::MessageFetchStreamBatch(Batch::UidMissing), LOST),
            (Client::MessageFetchStreamBatch(Batch::LineTooLong(1)), LOST),
            (
                Client::MessageFetchStreamBatch(Batch::LiteralTooLong {
                    uid: 1,
                    len: 2,
                    max: 1,
                }),
                LOST,
            ),
            (Client::MessageFetchStreamBatch(Batch::UidRepeated(1)), LOST),
            (
                Client::MessageFetchStreamBatch(Batch::Net(NetError::Eof)),
                LOST,
            ),
            (
                Client::MessageAppendStream(ImapMessageAppendStreamError::ShortMessage),
                LOST,
            ),
            (Client::MessageSort(ImapMessageSortError::MissingData), KEPT),
            (
                Client::MessageSort(ImapMessageSortError::InvalidSequenceSet),
                KEPT,
            ),
            (
                Client::MessageFetch(ImapMessageFetchError::MissingData),
                KEPT,
            ),
            (
                Client::MessageThread(ImapMessageThreadError::MissingData),
                KEPT,
            ),
            (
                Client::Capability(ImapCapabilityGetError::MissingCapability),
                KEPT,
            ),
            (Client::Authenticate(Auth::UnsupportedMechanism(cram)), KEPT),
            (
                Client::Authenticate(Auth::Oauthbearer(ImapAuthOauthbearerError::NoWithError {
                    info: text(),
                    err: text(),
                })),
                KEPT,
            ),
            (
                Client::Authenticate(Auth::Xoauth2(ImapAuthXoauth2Error::NoWithError {
                    info: text(),
                    err: text(),
                })),
                KEPT,
            ),
            (
                Client::Authenticate(Auth::Plain(ImapAuthPlainError::ExpectedContinuationRequest)),
                KEPT,
            ),
            (
                Client::Authenticate(Auth::Plain(ImapAuthPlainError::UnexpectedOk)),
                KEPT,
            ),
            (Client::SessionOpen(Session::StartTlsOverTls), KEPT),
            (Client::SessionOpen(Session::StartTlsOverUnix), KEPT),
            (Client::SessionOpen(Session::StartTlsInjection), KEPT),
            (
                Client::SessionOpen(Session::UnsupportedMechanism(cram)),
                KEPT,
            ),
            (Client::SessionOpen(Session::UrlMissingHost(text())), KEPT),
            (
                Client::SessionOpen(Session::UrlUnsupportedScheme(text(), text())),
                KEPT,
            ),
            (Client::SessionOpen(Session::Net(NetError::Eof)), LOST),
            (
                Client::SessionOpen(Session::StartTls(StartTls::No(text()))),
                KEPT,
            ),
            (
                Client::SessionOpen(Session::StartTls(StartTls::Bad(text()))),
                KEPT,
            ),
            (
                Client::SessionOpen(Session::StartTls(StartTls::Bye(text()))),
                LOST,
            ),
            (Client::SessionOpen(Session::StartTls(StartTls::Eof)), LOST),
            (
                Client::SessionOpen(Session::StartTls(StartTls::LineTooLong(1))),
                KEPT,
            ),
            (
                Client::SessionOpen(Session::StartTls(StartTls::Injection)),
                KEPT,
            ),
            (
                Client::SessionOpen(Session::StartTls(StartTls::Net(NetError::Eof))),
                LOST,
            ),
            (
                Client::SessionOpen(Session::Greeting(Greeting::Bye(text()))),
                LOST,
            ),
            (Client::SessionOpen(Session::Greeting(Greeting::Eof)), LOST),
            (
                Client::SessionOpen(Session::Greeting(Greeting::DecodingFailure(octets()))),
                KEPT,
            ),
            (
                Client::SessionOpen(Session::Greeting(Greeting::MessageTooLong(octets()))),
                KEPT,
            ),
            (
                Client::SessionOpen(Session::Greeting(Greeting::Net(NetError::Eof))),
                LOST,
            ),
            (Client::MailboxWatch(Watch::MissingUidValidity), KEPT),
            (Client::MailboxWatch(Watch::MissingHighestModSeq), KEPT),
            (
                Client::MailboxWatch(Watch::UidValidityChanged {
                    known: uid,
                    seen: uid,
                }),
                KEPT,
            ),
            (
                Client::MailboxWatch(Watch::Idle(Idle::UnexpectedTagged)),
                KEPT,
            ),
            (
                Client::MailboxWatch(Watch::Idle(Idle::ExpectedContinuationRequest)),
                KEPT,
            ),
            (Client::MailboxWatch(Watch::Idle(Idle::Eof)), LOST),
            (
                Client::MailboxWatch(Watch::Idle(Idle::DecodingFailure(octets()))),
                KEPT,
            ),
            (
                Client::MailboxWatch(Watch::Idle(Idle::MessageTooLong(octets()))),
                KEPT,
            ),
            (Client::Io(broken()), LOST),
            (Client::QresyncNotSupported, KEPT),
            (Client::InvalidModSeq, KEPT),
            (Client::MessageTooLong(1), KEPT),
            (
                Client::AlpnConflict {
                    tls: vec![text()],
                    session: Vec::new(),
                },
                KEPT,
            ),
            (Client::ProfileUnsupported(NetProfile(1)), KEPT),
            (Client::Transport(Box::new(broken())), LOST),
            (Client::ConnectionLost, LOST),
        ];

        let (errs, answers): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
        assert_answers(errs, answers, |err| err);
    }
}
