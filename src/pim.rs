//! # io-pim backend
//!
//! IMAP as an io-pim backend serving `mail.message.add`. [`ImapPimBackend`]
//! keeps its session between additions, or adds on one the application
//! opened and lends it, and resolves its credentials through an io-pim
//! secret source when it opens one.
//!
//! [`sasl`] holds the credentials, [`message_add`] APPENDs, the private
//! session module opens and closes. The vocabulary carries every request:
//! the network, the random octets of the tags and of the SCRAM nonce, and
//! what the secret source asks.

pub mod message_add;
pub mod sasl;
mod session;

use core::fmt;

use io_free::{
    buffer::Handle,
    io::Io,
    vocab::{Vocab, Yields},
};
use io_net::NetClose;
use io_pim::{pim_impl, secret::PimSecret};
use io_random::RandomIo;

use crate::{
    coroutine::ImapSessionIo,
    pim::{
        message_add::imap_pim_message_add,
        sasl::ImapPimSasl,
        session::{ImapPimSession, imap_pim_close},
    },
    session::{ImapSessionOpenOptions, ImapSessionTransport},
};

/// What the backend asks: a session, its close, the bytes of a SCRAM nonce.
pub trait ImapPimVocab: ImapSessionIo + Yields<NetClose> + RandomIo {}

impl<V: ImapSessionIo + Yields<NetClose> + RandomIo> ImapPimVocab for V {}

/// An IMAP server as an io-pim backend, its secrets resolved through `S`.
pub struct ImapPimBackend<S, V> {
    /// How to reach and authenticate to the server.
    pub config: ImapPimConfig<S>,
    session: Option<ImapPimSession>,
    io: Io<V>,
}

impl<S, V: Vocab> ImapPimBackend<S, V> {
    /// A backend opening its session when it first adds a message.
    pub fn new(config: ImapPimConfig<S>) -> Self {
        Self {
            config,
            session: None,
            io: Io::new(),
        }
    }

    /// A backend adding on `handle`, an authenticated session the
    /// application opened on the same host, so a send and its copy need no
    /// second login.
    ///
    /// The application keeps the session alive and ends it: the backend
    /// checks it with no `NOOP` and its [`close`](io_pim::pim::Pim::close)
    /// leaves it open. A lent session failing other than by a refusal is
    /// dropped, not closed, and the next addition opens a session of the
    /// backend's own from `config`.
    pub fn with_session(config: ImapPimConfig<S>, handle: Handle) -> Self {
        Self {
            config,
            session: Some(ImapPimSession { handle, lent: true }),
            io: Io::new(),
        }
    }
}

impl<S, V> fmt::Debug for ImapPimBackend<S, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapPimBackend")
            .field("transport", &self.config.transport)
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

pim_impl! {
    impl[S, V] for ImapPimBackend<S, V> where [S: PimSecret<V>, V: ImapPimVocab] {
        mail_message_add => imap_pim_message_add,
    }
    close => imap_pim_close
}

/// How to reach and authenticate to an IMAP server.
#[derive(Clone, Debug)]
pub struct ImapPimConfig<S> {
    /// Where the server listens.
    pub transport: ImapSessionTransport,
    /// The STARTTLS, SASL-IR, ID and ALPN options of the session.
    pub session: ImapSessionOpenOptions,
    /// How to authenticate, if at all: `None`, a local socket (a proxy
    /// such as sirup) or a server greeting with PREAUTH skips it.
    pub sasl: Option<ImapPimSasl<S>>,
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use io_pim::{capability::MAIL_MESSAGE_ADD, pim::Pim, secret::raw::PimSecretRaw};

    use crate::{
        coroutine::Imap,
        pim::{ImapPimBackend, ImapPimConfig},
        session::ImapSessionTransport,
    };

    #[test]
    fn the_backend_states_message_add_only() {
        let config = ImapPimConfig::<PimSecretRaw> {
            transport: ImapSessionTransport::Tcp {
                host: String::from("imap.example.org"),
                port: 143,
            },
            session: Default::default(),
            sasl: None,
        };
        let backend = ImapPimBackend::<_, Imap>::new(config);

        assert_eq!(backend.capabilities(), [MAIL_MESSAGE_ADD]);
    }
}
