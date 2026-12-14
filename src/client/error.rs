//! # IMAP command error
//!
//! [`ImapClientError`], the error of every command of the extension
//! traits, the status behind it and the rule telling whether it lost the
//! session.

use core::{error::Error, fmt};

use io_net::NetError;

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

/// Failure causes returned by the commands.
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
    /// The STARTTLS coroutine failed.
    StartTls(ImapStartTlsError),
    /// QRESYNC was requested but the capability list lacks it.
    QresyncNotSupported,
    /// A QRESYNC SELECT was requested with a zero mod-sequence.
    InvalidModSeq,
    /// A streamed APPEND was given more octets than a literal can
    /// announce.
    MessageTooLong(usize),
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
            Self::Greeting(_)
            | Self::Raw(_)
            | Self::StartTls(_)
            | Self::QresyncNotSupported
            | Self::InvalidModSeq
            | Self::MessageTooLong(_)
            | Self::ConnectionLost => None,
        }
    }

    /// Whether the connection is gone: its stream failed or ended (a read
    /// deadline passed included), a response was left unread mid-way, the
    /// server closed the session with a BYE, or the command was refused
    /// with [`ConnectionLost`](Self::ConnectionLost).
    ///
    /// The session cannot be used again, whatever command failed. A BYE
    /// answering the CAPABILITY chained after a login is not seen: the
    /// next command fails on the end of the stream.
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
            Self::StartTls(err) => err.ends_session(),
            Self::ConnectionLost => true,
            Self::Logout(_)
            | Self::QresyncNotSupported
            | Self::InvalidModSeq
            | Self::MessageTooLong(_) => false,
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
            Self::StartTls(err) => fmt::Display::fmt(err, f),
            Self::QresyncNotSupported => {
                f.write_str("IMAP server does not advertise QRESYNC capability")
            }
            Self::InvalidModSeq => f.write_str("Invalid mod-sequence value: 0"),
            Self::MessageTooLong(len) => write!(
                f,
                "IMAP APPEND failed: message of {len} octets does not fit a literal"
            ),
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
            Self::StartTls(err) => err.source(),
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

impl From<ImapStartTlsError> for ImapClientError {
    fn from(err: ImapStartTlsError) -> Self {
        Self::StartTls(err)
    }
}

#[cfg(test)]
mod tests {
    use core::num::NonZeroU32;

    use alloc::{boxed::Box, string::String, vec::Vec};
    extern crate std;

    use std::io;

    use imap_codec::imap_types::response::{Code, StatusKind};
    use io_free::{buffer::Handle, io::Io};
    use io_net::NetError;
    use io_random::RandomError;
    use io_sasl::mechanism::SaslMechanism;

    #[cfg(feature = "scram")]
    use crate::rfc7677::auth_scram_sha_256::*;
    use crate::{
        client::error::ImapClientError,
        coroutine::Imap,
        rfc2177::idle::*,
        rfc3501::{
            append_stream::*, authenticate::*, capability::*, fetch::*, fetch_stream::*,
            fetch_stream_batch::*, greeting::*, login::*, logout::*, noop::*, raw::*, starttls::*,
        },
        rfc5256::{sort::*, thread::*},
        rfc7628::auth_oauthbearer::*,
        sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
        send::*,
        session::*,
        tests::Hand,
        types::secret::Secret,
        watch::*,
    };

    const IO: Io<Imap> = Io::new();

    const HANDLE: Handle = Handle(0);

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

    #[test]
    fn status_gives_the_response_code_of_a_refused_command() {
        let status = ImapStatusError {
            kind: StatusKind::No,
            code: Some(Code::TryCreate),
            text: "mailbox does not exist".into(),
        };
        let copy = |failure| ImapCommandError {
            command: "COPY",
            failure,
        };

        let refused = ImapCommandFailure::No(Box::new(status.clone()));
        let err = ImapClientError::from(copy(refused));
        assert_eq!(Some(&status), err.status());

        let err = ImapClientError::from(copy(ImapCommandFailure::MissingTagged));
        assert_eq!(None, err.status());
    }

    #[test]
    fn status_gives_the_response_code_of_a_refused_session() {
        let status = ImapStatusError {
            kind: StatusKind::No,
            code: Some(Code::Alert),
            text: "account disabled".into(),
        };

        let err = ImapAuthPlainError::Command(ImapCommandError {
            command: "AUTHENTICATE PLAIN",
            failure: ImapCommandFailure::No(Box::new(status.clone())),
        });
        let err = ImapClientError::from(ImapSessionOpenError::from(err));
        assert_eq!(Some(&status), err.status());

        let err = ImapClientError::from(ImapCommandError {
            command: "CREATE",
            failure: ImapCommandFailure::No(Box::new(status.clone())),
        });
        assert_eq!(Some(&status), err.status());
    }

    /// A failure of the host, whichever command it reached, loses the
    /// connection as the end of the stream does.
    #[test]
    fn connection_is_lost_on_eof_bye_and_host_error() {
        let eof = ImapAuthPlainError::Command(ImapCommandError {
            command: "AUTHENTICATE PLAIN",
            failure: ImapCommandFailure::Send(ImapSendError::Eof),
        });
        let bye = ImapIdleError::Command(ImapCommandError {
            command: "IDLE",
            failure: ImapCommandFailure::Bye("going down".into()),
        });
        let net = ImapSendError::Net(NetError::failed(io::Error::from(io::ErrorKind::BrokenPipe)));
        let noop = |err| ImapCommandError {
            command: "NOOP",
            failure: ImapCommandFailure::Send(err),
        };

        for err in [
            ImapClientError::from(noop(ImapSendError::Eof)),
            ImapClientError::from(ImapSessionOpenError::from(eof)),
            ImapClientError::from(ImapGreetingGetError::Eof),
            ImapClientError::from(ImapMessageFetchError::Command(ImapCommandError {
                command: "FETCH",
                failure: ImapCommandFailure::Bye("going down".into()),
            })),
            ImapClientError::from(ImapMailboxWatchError::from(bye)),
            ImapClientError::from(ImapMailboxWatchError::from(ImapIdleError::Eof)),
            ImapClientError::from(ImapMessageFetchStreamError::ShortBody),
            ImapClientError::from(noop(net)),
            ImapClientError::from(ImapSessionOpenError::Net(NetError::Interrupted)),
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

        let err = ImapClientError::from(ImapCommandError {
            command: "COPY",
            failure: ImapCommandFailure::No(Box::new(status)),
        });
        assert!(!err.is_connection_lost());

        let send = ImapSendError::DecodingFailure(Secret::new(Box::from(&b"A1 ?"[..])));
        let err = ImapClientError::from(ImapCommandError {
            command: "NOOP",
            failure: ImapCommandFailure::Send(send),
        });
        assert!(!err.is_connection_lost());
    }

    /// An error leaving the stream inside a response, or a literal half
    /// sent, loses the connection: the next command would read the rest.
    #[test]
    fn connection_is_lost_mid_response() {
        let bytes = || ImapSendError::MessageTooLong(Secret::new(Box::from(&b"* 1 FETCH"[..])));
        let budget = ImapSendBudget::default();

        let noop = |err| ImapCommandError {
            command: "NOOP",
            failure: ImapCommandFailure::Send(err),
        };

        for err in [
            ImapClientError::from(noop(bytes())),
            ImapClientError::from(noop(ImapSendError::ResponseTooLong(budget))),
            ImapClientError::from(ImapMessageFetchStreamError::MissingTagged),
            ImapClientError::from(ImapMessageFetchStreamBatchError::MissingTagged),
            ImapClientError::from(ImapMessageAppendStreamError::ShortMessage),
        ] {
            assert!(err.is_connection_lost(), "{err:?}");
        }
    }

    /// What `status()` and `is_connection_lost()` answer for one error.
    type Answers = (Option<StatusKind>, bool);

    /// A NO, a BAD, a BYE, a missing completion, a lost stream and a
    /// decoding failure, built as a command builds them from its
    /// exchange.
    fn failures() -> [ImapCommandError; 6] {
        let answers: [&[u8]; 6] = [
            b"A1 NO [TRYCREATE] refused\r\n",
            b"A1 BAD refused\r\n",
            b"* BYE going down\r\n",
            b"+ go ahead\r\n",
            b"",
            b"A1 ?\r\n",
        ];

        answers.map(|answer| {
            Hand::new(&[answer])
                .pump(imap_noop(IO, HANDLE))
                .unwrap_err()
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

    fn assert_seen(wrap: impl Fn(ImapCommandError) -> ImapClientError) {
        assert_answers(failures(), SEEN, wrap);
    }

    fn assert_chained(wrap: impl Fn(ImapCommandError) -> ImapClientError) {
        assert_answers(failures(), CHAINED, wrap);
    }

    #[test]
    fn failures_are_the_six_a_command_meets() {
        let [no, bad, bye, missing, eof, decoding] = failures().map(|err| err.failure);

        assert!(
            matches!(no, ImapCommandFailure::No(status) if status.code == Some(Code::TryCreate))
        );
        assert!(matches!(bad, ImapCommandFailure::Bad(_)));
        assert!(matches!(bye, ImapCommandFailure::Bye(text) if text == "going down"));
        assert!(matches!(missing, ImapCommandFailure::MissingTagged));
        assert!(matches!(eof, ImapCommandFailure::Send(ImapSendError::Eof)));

        let ImapCommandFailure::Send(decoding) = decoding else {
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

        assert_seen(Client::Command);
        assert_seen(|err| Client::Login(ImapLoginError::Command(err)));
        assert_seen(|err| Client::Capability(ImapCapabilityGetError::Command(err)));
        assert_seen(|err| Client::MessageSort(Sort::Command(err)));
        assert_seen(|err| Client::MessageFetch(ImapMessageFetchError::Command(err)));
        assert_seen(|err| Client::MessageAppendStream(ImapMessageAppendStreamError::Command(err)));
        assert_seen(|err| Client::MessageThread(ImapMessageThreadError::Command(err)));

        assert_seen(|err| Client::MessageSort(Sort::Search(err)));
        assert_seen(|err| Client::MessageSort(Sort::Fetch(ImapMessageFetchError::Command(err))));

        assert_seen(|err| {
            Client::Authenticate(Auth::Anonymous(ImapAuthAnonymousError::Command(err)))
        });
        assert_seen(|err| Client::Authenticate(Auth::Login(ImapAuthLoginError::Command(err))));
        assert_seen(|err| Client::Authenticate(Auth::Plain(ImapAuthPlainError::Command(err))));
        assert_seen(|err| {
            Client::Authenticate(Auth::Oauthbearer(ImapAuthOauthbearerError::Command(err)))
        });
        assert_seen(|err| Client::Authenticate(Auth::Xoauth2(ImapAuthXoauth2Error::Command(err))));
        #[cfg(feature = "scram")]
        assert_seen(|err| {
            Client::Authenticate(Auth::ScramSha256(ImapAuthScramSha256Error::Command(err)))
        });

        assert_seen(|err| {
            Client::SessionOpen(Session::Capability(ImapCapabilityGetError::Command(err)))
        });
        assert_seen(|err| Client::SessionOpen(Session::Login(ImapLoginError::Command(err))));
        assert_seen(|err| {
            Client::SessionOpen(Session::AuthAnonymous(ImapAuthAnonymousError::Command(err)))
        });
        assert_seen(|err| {
            Client::SessionOpen(Session::AuthLogin(ImapAuthLoginError::Command(err)))
        });
        assert_seen(|err| {
            Client::SessionOpen(Session::AuthPlain(ImapAuthPlainError::Command(err)))
        });
        assert_seen(|err| {
            Client::SessionOpen(Session::AuthOauthbearer(ImapAuthOauthbearerError::Command(
                err,
            )))
        });
        assert_seen(|err| {
            Client::SessionOpen(Session::AuthXoauth2(ImapAuthXoauth2Error::Command(err)))
        });
        #[cfg(feature = "scram")]
        assert_seen(|err| {
            Client::SessionOpen(Session::AuthScramSha256(ImapAuthScramSha256Error::Command(
                err,
            )))
        });

        assert_seen(|err| Client::MailboxWatch(Watch::Examine(err)));
        assert_seen(|err| Client::MailboxWatch(Watch::Fetch(ImapMessageFetchError::Command(err))));
        assert_seen(|err| Client::MailboxWatch(Watch::Idle(ImapIdleError::Command(err))));
        assert_seen(|err| Client::MailboxWatch(Watch::Enable(err)));
    }

    /// A CAPABILITY chained after a greeting, a login or an
    /// authentication answers neither question, but for a lost stream.
    #[test]
    fn a_chained_command_error_answers_for_a_lost_stream_only() {
        use ImapAuthenticateError as Auth;
        use ImapClientError as Client;
        use ImapSessionOpenError as Session;

        let greeting = |err| ImapGreetingGetError::Capability(ImapCapabilityGetError::Command(err));
        assert_chained(|err| Client::Greeting(greeting(err)));
        assert_chained(|err| Client::SessionOpen(Session::Greeting(greeting(err))));

        let capability = |err| ImapLoginError::Capability(ImapCapabilityGetError::Command(err));
        assert_chained(|err| Client::Login(capability(err)));
        assert_chained(|err| Client::SessionOpen(Session::Login(capability(err))));

        let capability =
            |err| ImapAuthAnonymousError::Capability(ImapCapabilityGetError::Command(err));
        assert_chained(|err| Client::Authenticate(Auth::Anonymous(capability(err))));

        let capability = |err| ImapAuthLoginError::Capability(ImapCapabilityGetError::Command(err));
        assert_chained(|err| Client::Authenticate(Auth::Login(capability(err))));

        let capability = |err| ImapAuthPlainError::Capability(ImapCapabilityGetError::Command(err));
        assert_chained(|err| Client::Authenticate(Auth::Plain(capability(err))));
        assert_chained(|err| Client::SessionOpen(Session::AuthPlain(capability(err))));

        let capability =
            |err| ImapAuthOauthbearerError::Capability(ImapCapabilityGetError::Command(err));
        assert_chained(|err| Client::Authenticate(Auth::Oauthbearer(capability(err))));

        let capability =
            |err| ImapAuthXoauth2Error::Capability(ImapCapabilityGetError::Command(err));
        assert_chained(|err| Client::Authenticate(Auth::Xoauth2(capability(err))));

        #[cfg(feature = "scram")]
        {
            let capability =
                |err| ImapAuthScramSha256Error::Capability(ImapCapabilityGetError::Command(err));
            assert_chained(|err| Client::Authenticate(Auth::ScramSha256(capability(err))));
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
        let cram = SaslMechanism::CramMd5;
        let uid = NonZeroU32::MIN;

        let logout = |answer: &[u8]| {
            Client::Logout(
                Hand::new(&[answer])
                    .pump(imap_logout(IO, HANDLE))
                    .unwrap_err(),
            )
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
            (
                Client::StartTls(StartTls::Random(RandomError::Unavailable)),
                KEPT,
            ),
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
                Client::MessageFetchStream(Stream::Random(RandomError::Unavailable)),
                KEPT,
            ),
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
                Client::MessageFetchStreamBatch(Batch::Random(RandomError::Unavailable)),
                KEPT,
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
            (Client::QresyncNotSupported, KEPT),
            (Client::InvalidModSeq, KEPT),
            (Client::MessageTooLong(1), KEPT),
            (Client::ConnectionLost, LOST),
        ];

        let (errs, answers): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
        assert_answers(errs, answers, |err| err);
    }

    /// The URL errors of a session open, met before any connection.
    #[cfg(feature = "url")]
    #[test]
    fn a_url_error_answers_status_and_connection_lost() {
        use ImapClientError as Client;
        use ImapSessionOpenError as Session;

        let text = || String::from("imap.example.org");
        let rows = [
            (Client::SessionOpen(Session::UrlMissingHost(text())), KEPT),
            (
                Client::SessionOpen(Session::UrlUnsupportedScheme(text(), text())),
                KEPT,
            ),
        ];

        let (errs, answers): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
        assert_answers(errs, answers, |err| err);
    }
}
