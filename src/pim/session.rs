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
    session::{ImapSessionTransport, imap_session_connect, imap_session_start},
};

/// An open, authenticated IMAP session.
#[derive(Clone, Debug)]
pub(crate) struct ImapPimSession {
    pub(crate) handle: Handle,
    /// Whether the application opened the session and lent it: the
    /// backend then neither checks it with `NOOP` nor ends it.
    pub(crate) lent: bool,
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
        if session.lent {
            return Ok(session);
        }

        match imap_noop(io, session.handle).await {
            Ok(_) => return Ok(session),
            Err(_) => {
                debug!("reopen session failing its noop");
                let _ = io.close(session.handle).await;
            }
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
        let _ = io.close(handle).await;

        if imap_pim_auth_refused(&err)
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
    let Some(session) = backend.session.take().filter(|session| !session.lent) else {
        return;
    };

    debug!("close session");
    let _ = imap_logout(backend.io, session.handle).await;
    let _ = backend.io.close(session.handle).await;
}
