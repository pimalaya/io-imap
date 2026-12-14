//! # Session
//!
//! The session the backend keeps between additions: reused while it answers
//! `NOOP`, opened and authenticated otherwise, ended by `close`. A session
//! the application lent is taken as is and left open.

use io_free::buffer::Handle;
use io_net::NetAsk;
use io_pim::{error::PimError, secret::PimSecret};
use log::debug;

use crate::{
    pim::{
        ImapPimBackend, ImapPimVocab,
        sasl::{imap_pim_auth_refused, imap_pim_sasl, imap_pim_sasl_forget},
    },
    rfc3501::{logout::imap_logout, noop::imap_noop},
    send::{ImapCommandError, ImapCommandFailure},
    session::{
        ImapSessionOpenError, ImapSessionTransport, imap_session_connect, imap_session_start,
    },
};

/// An open, authenticated IMAP session.
#[derive(Clone, Debug)]
pub(crate) struct ImapPimSession {
    pub(crate) handle: Handle,
    /// Whether the application opened the session and lent it: the
    /// backend then neither checks it with `NOOP` nor ends it.
    pub(crate) lent: bool,
}

/// What a session met, for [`imap_pim_session_fate`] to rule on.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ImapPimOutcome<'a> {
    /// The session is taken for an addition.
    Taken,
    /// Its `NOOP` check failed.
    CheckFailed,
    /// Its start failed with this error.
    StartFailed(&'a ImapSessionOpenError),
    /// Its APPEND ended so.
    Appended(Result<(), &'a ImapCommandError>),
    /// The backend closes.
    Closed,
}

/// What becomes of a session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ImapPimSessionFate {
    /// Kept as is.
    Keep,
    /// Checked with `NOOP` before it is used.
    Check,
    /// Closed: the stream is the backend's.
    Close,
    /// Closed, and the secret the server refused forgotten.
    CloseAndForget,
    /// Dropped unclosed: the stream is the application's.
    Drop,
}

/// The kept-session policy of the backend: what becomes of a session,
/// lent by the application or its own, after `outcome`.
///
/// A lent session is never checked nor closed. A session of its own is
/// checked before reuse, closed when its check or its start fails (the
/// secret forgotten when the server refused it), and logged out then
/// closed with the backend. A refused APPEND keeps either; an APPEND
/// failing otherwise drops a lent session and closes an own one.
pub(crate) fn imap_pim_session_fate(lent: bool, outcome: ImapPimOutcome<'_>) -> ImapPimSessionFate {
    match (lent, outcome) {
        (true, ImapPimOutcome::Taken) => ImapPimSessionFate::Keep,
        (false, ImapPimOutcome::Taken) => ImapPimSessionFate::Check,
        (_, ImapPimOutcome::StartFailed(err)) if imap_pim_auth_refused(err) => {
            ImapPimSessionFate::CloseAndForget
        }
        (_, ImapPimOutcome::StartFailed(_)) => ImapPimSessionFate::Close,
        (_, ImapPimOutcome::Appended(Ok(()))) => ImapPimSessionFate::Keep,
        (
            _,
            ImapPimOutcome::Appended(Err(ImapCommandError {
                failure: ImapCommandFailure::No(_) | ImapCommandFailure::Bad(_),
                ..
            })),
        ) => ImapPimSessionFate::Keep,
        (true, _) => ImapPimSessionFate::Drop,
        (false, _) => ImapPimSessionFate::Close,
    }
}

/// Takes the lent session, or the kept one if it still answers `NOOP`, else
/// opens one.
///
/// A kept session failing its `NOOP` is closed and reopened: nothing was
/// handed over on it yet.
pub(crate) async fn imap_pim_session_open<S: PimSecret<V>, V: ImapPimVocab>(
    backend: &mut ImapPimBackend<S, V>,
) -> Result<ImapPimSession, PimError> {
    let io = backend.io;

    if let Some(session) = backend.session.take() {
        let taken = imap_pim_session_fate(session.lent, ImapPimOutcome::Taken);

        if taken == ImapPimSessionFate::Keep || imap_noop(io, session.handle).await.is_ok() {
            return Ok(session);
        }

        debug!("reopen session failing its noop");
        let failed = imap_pim_session_fate(session.lent, ImapPimOutcome::CheckFailed);

        if failed == ImapPimSessionFate::Close {
            let _ = io.close(session.handle).await;
        }
    }

    let config = &backend.config;
    let sasl = match (&config.transport, &config.sasl) {
        (ImapSessionTransport::Unix(_), _) | (_, None) => None,
        (_, Some(sasl)) => Some(imap_pim_sasl(io, &config.transport, sasl).await?),
    };

    let handle = imap_session_connect(io, &config.transport, &config.session)
        .await
        .map_err(PimError::failed)?;

    let started =
        imap_session_start(io, handle, &config.transport, sasl, config.session.clone()).await;

    if let Err(err) = started {
        let fate = imap_pim_session_fate(false, ImapPimOutcome::StartFailed(&err));
        let _ = io.close(handle).await;

        if fate == ImapPimSessionFate::CloseAndForget
            && let Some(sasl) = &config.sasl
        {
            debug!("forget the secret the server refused");
            imap_pim_sasl_forget(sasl);
        }

        return Err(PimError::failed(err));
    }

    Ok(ImapPimSession {
        handle,
        lent: false,
    })
}

/// Ends the session the backend opened, if any; a lent one stays open.
pub(crate) async fn imap_pim_close<S: PimSecret<V>, V: ImapPimVocab>(
    backend: &mut ImapPimBackend<S, V>,
) {
    let Some(session) = backend.session.take() else {
        return;
    };

    if imap_pim_session_fate(session.lent, ImapPimOutcome::Closed) != ImapPimSessionFate::Close {
        return;
    }

    debug!("close session");
    let _ = imap_logout(backend.io, session.handle).await;
    let _ = backend.io.close(session.handle).await;
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use imap_codec::imap_types::mailbox::Mailbox;
    use io_free::{buffer::Handle, io::Io};
    use io_sasl::{mechanism::Sasl, rfc4616::plain::SaslPlainCreds};

    use crate::{
        coroutine::Imap,
        pim::session::*,
        rfc3501::append::imap_message_append,
        send::ImapCommandError,
        session::{ImapSessionOpenError, ImapSessionTransport, imap_session_start},
        tests::Hand,
    };

    const IO: Io<Imap> = Io::new();

    /// The error of an APPEND answered `reads`.
    fn appended(reads: &[&[u8]]) -> ImapCommandError {
        let append = imap_message_append(IO, Handle(0), Mailbox::Inbox, b"hi", Default::default());
        Hand::new(reads).pump(append).unwrap_err()
    }

    /// The error of a session start with PLAIN answered `reads`.
    fn started(reads: &[&[u8]]) -> ImapSessionOpenError {
        let transport = ImapSessionTransport::Tcp {
            host: String::from("imap.example.org"),
            port: 143,
        };
        let sasl = Sasl::Plain(SaslPlainCreds {
            authzid: None,
            authcid: String::from("alice"),
            passwd: String::from("s3cret").into(),
        });
        let start = imap_session_start(IO, Handle(0), &transport, Some(sasl), Default::default());
        Hand::new(reads).pump(start).unwrap_err()
    }

    fn fate(lent: bool, outcome: ImapPimOutcome<'_>) -> ImapPimSessionFate {
        imap_pim_session_fate(lent, outcome)
    }

    /// A session of the backend's own is checked with `NOOP` before an
    /// addition reuses it, and kept once its APPEND succeeded.
    #[test]
    fn a_kept_session_is_checked_before_reuse() {
        assert_eq!(
            ImapPimSessionFate::Check,
            fate(false, ImapPimOutcome::Taken)
        );
        assert_eq!(
            ImapPimSessionFate::Keep,
            fate(false, ImapPimOutcome::Appended(Ok(())))
        );
    }

    /// A kept session failing its `NOOP` is closed, the addition opening
    /// another.
    #[test]
    fn a_session_failing_its_check_is_closed() {
        assert_eq!(
            ImapPimSessionFate::Close,
            fate(false, ImapPimOutcome::CheckFailed)
        );
    }

    /// A start the server refused closes the handle and forgets the
    /// secret; a start failing otherwise only closes it.
    #[test]
    fn a_refused_authentication_closes_the_session_and_forgets_the_secret() {
        let greeting = b"* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR] ready\r\n";
        let refused = started(&[greeting, b"A1 NO [AUTHENTICATIONFAILED] invalid\r\n"]);
        let outcome = ImapPimOutcome::StartFailed(&refused);
        assert_eq!(ImapPimSessionFate::CloseAndForget, fate(false, outcome));

        let busy = started(&[b"* BYE too busy\r\n"]);
        let outcome = ImapPimOutcome::StartFailed(&busy);
        assert_eq!(ImapPimSessionFate::Close, fate(false, outcome));
    }

    /// A mailbox the server refuses is the request's fault, not the
    /// session's: it stays, lent or not, for the next addition.
    #[test]
    fn a_refused_append_keeps_the_session() {
        let no = appended(&[b"A1 NO [TRYCREATE] no such mailbox\r\n"]);
        let bad = appended(&[b"A1 BAD what\r\n"]);

        for err in [&no, &bad] {
            for lent in [false, true] {
                let outcome = ImapPimOutcome::Appended(Err(err));
                assert_eq!(ImapPimSessionFate::Keep, fate(lent, outcome), "{err:?}");
            }
        }
    }

    /// A lent session is taken unchecked, kept after an addition and left
    /// open when the backend closes; the backend's own is closed then.
    #[test]
    fn a_lent_session_is_used_and_left_open() {
        assert_eq!(ImapPimSessionFate::Keep, fate(true, ImapPimOutcome::Taken));
        assert_eq!(
            ImapPimSessionFate::Keep,
            fate(true, ImapPimOutcome::Appended(Ok(())))
        );
        assert_eq!(ImapPimSessionFate::Drop, fate(true, ImapPimOutcome::Closed));
        assert_eq!(
            ImapPimSessionFate::Close,
            fate(false, ImapPimOutcome::Closed)
        );
    }

    /// An APPEND failing on the stream drops a lent session unclosed, the
    /// application owning it, and closes the backend's own.
    #[test]
    fn a_lent_session_failing_is_dropped_not_closed() {
        let eof = appended(&[]);
        let outcome = ImapPimOutcome::Appended(Err(&eof));

        assert_eq!(ImapPimSessionFate::Drop, fate(true, outcome));
        assert_eq!(ImapPimSessionFate::Close, fate(false, outcome));
    }
}
