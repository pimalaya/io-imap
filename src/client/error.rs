//! # IMAP client error
//!
//! [`ImapClientError`], the error of every client surface, the status
//! behind it and the rule telling whether it lost the connection.

use core::{error::Error, fmt};

use alloc::{boxed::Box, string::String, vec::Vec};

#[cfg(feature = "std")]
use std::io;

use io_free::net::{NetError, NetProfile};

use crate::{
    rfc3501::{
        append_stream::*, authenticate::*, capability::*, fetch::*, fetch_stream::*,
        fetch_stream_batch::*, greeting::*, login::*, logout::*, raw::*, starttls::*,
    },
    rfc5256::{sort::*, thread::*},
    send::{ImapCommandError, ImapSendError, ImapStatusError},
    session::*,
    watch::*,
};

/// Failure causes returned by the client surfaces.
#[derive(Debug)]
pub enum ImapClientError {
    /// A command failed, one of those with no failure of their own.
    Command(ImapCommandError),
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
    /// The raw-command coroutine failed.
    Raw(ImapRawError),
    /// The mailbox watcher failed.
    MailboxWatch(ImapMailboxWatchError),
    /// The SORT coroutine failed.
    MessageSort(ImapMessageSortError),
    /// The FETCH coroutine failed.
    MessageFetch(ImapMessageFetchError),
    /// The streaming FETCH coroutine failed.
    MessageFetchStream(ImapMessageFetchStreamError),
    /// The batched streaming FETCH coroutine failed.
    MessageFetchStreamBatch(ImapMessageFetchStreamBatchError),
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
    /// session options of a connect, and differ: which to offer is
    /// ambiguous, so [`prepare`] fails before any socket.
    ///
    /// [`prepare`]: crate::client::connect::ImapClientConnectOptions::prepare
    AlpnConflict {
        /// The protocols of `tls.rustls.alpn`.
        tls: Vec<String>,
        /// The protocols of `session.alpn`.
        session: Vec<String>,
    },
    /// The session options name a network profile other than the
    /// default, while a host built from the connect options holds the
    /// settings of profile 0 only: [`prepare`] fails with it before any
    /// socket.
    ///
    /// [`prepare`]: crate::client::connect::ImapClientConnectOptions::prepare
    ProfileUnsupported(NetProfile),
    /// The implementor's own transport failed.
    ///
    /// [`ImapClientStd`] answers its network failures to the coroutine,
    /// so they come back in its error; this variant is for failures
    /// outside any coroutine, such as a JNI upcall or a runtime-specific
    /// socket error.
    ///
    /// [`ImapClientStd`]: crate::client::std::ImapClientStd
    Transport(Box<dyn core::error::Error + Send + Sync>),
    /// An earlier command lost the connection (see
    /// [`is_connection_lost`](Self::is_connection_lost)), so this one was
    /// refused unwritten: what is left of a response on the stream would
    /// answer it.
    ConnectionLost,
}

impl ImapClientError {
    /// The NO or BAD completion behind this error, with its response
    /// code.
    ///
    /// `None` for any other failure. It is the status of the command
    /// itself, or of the one that failed while opening a session or a
    /// watch; STARTTLS, read without a codec, gives none.
    ///
    /// Each variant holding the error of a command asks it, and the
    /// match has no wildcard: a new variant does not compile before it
    /// answers.
    pub fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Command(err) => err.status(),
            Self::Login(err) => err.status(),
            Self::Authenticate(err) => err.status(),
            Self::SessionOpen(err) => err.status(),
            Self::Logout(err) => err.status(),
            Self::Capability(err) => err.status(),
            Self::MailboxWatch(err) => err.status(),
            Self::MessageSort(err) => err.status(),
            Self::MessageFetch(err) => err.status(),
            Self::MessageFetchStream(err) => err.status(),
            Self::MessageFetchStreamBatch(err) => err.status(),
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
    /// Past the lost stream found in the sources, each variant holding
    /// the error of a command asks it, and the match has no wildcard: a
    /// new variant does not compile before it answers.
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
            Self::Command(err) => err.is_bye(),
            Self::Greeting(err) => err.ends_session(),
            Self::Login(err) => err.is_bye(),
            Self::Authenticate(err) => err.is_bye(),
            Self::SessionOpen(err) => err.ends_session(),
            Self::Capability(err) => err.is_bye(),
            Self::Raw(err) => err.ends_session(),
            Self::MailboxWatch(err) => err.ends_session(),
            Self::MessageSort(err) => err.is_bye(),
            Self::MessageFetch(err) => err.is_bye(),
            Self::MessageFetchStream(err) => err.ends_session(),
            Self::MessageFetchStreamBatch(err) => err.ends_session(),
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

impl fmt::Display for ImapClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::Greeting(err) => fmt::Display::fmt(err, f),
            Self::Login(err) => fmt::Display::fmt(err, f),
            Self::Authenticate(err) => fmt::Display::fmt(err, f),
            Self::SessionOpen(err) => fmt::Display::fmt(err, f),
            Self::Logout(err) => fmt::Display::fmt(err, f),
            Self::Capability(err) => fmt::Display::fmt(err, f),
            Self::Raw(err) => fmt::Display::fmt(err, f),
            Self::MailboxWatch(err) => fmt::Display::fmt(err, f),
            Self::MessageSort(err) => fmt::Display::fmt(err, f),
            Self::MessageFetch(err) => fmt::Display::fmt(err, f),
            Self::MessageFetchStream(err) => fmt::Display::fmt(err, f),
            Self::MessageFetchStreamBatch(err) => fmt::Display::fmt(err, f),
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
            Self::Command(err) => err.source(),
            Self::Greeting(err) => err.source(),
            Self::Login(err) => err.source(),
            Self::Authenticate(err) => err.source(),
            Self::SessionOpen(err) => err.source(),
            Self::Logout(err) => err.source(),
            Self::Capability(err) => err.source(),
            Self::Raw(err) => err.source(),
            Self::MailboxWatch(err) => err.source(),
            Self::MessageSort(err) => err.source(),
            Self::MessageFetch(err) => err.source(),
            Self::MessageFetchStream(err) => err.source(),
            Self::MessageFetchStreamBatch(err) => err.source(),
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

impl From<ImapCommandError> for ImapClientError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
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

impl From<ImapRawError> for ImapClientError {
    fn from(err: ImapRawError) -> Self {
        Self::Raw(err)
    }
}

impl From<ImapMailboxWatchError> for ImapClientError {
    fn from(err: ImapMailboxWatchError) -> Self {
        Self::MailboxWatch(err)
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
