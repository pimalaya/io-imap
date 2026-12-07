//! # IMAP client connect
//!
//! The part of a connect no runtime changes, from the options to the session
//! coroutine: a runtime builds its host from what
//! [`ImapClientConnectOptions::prepare`] returns and pumps the session.

use core::{future::Future, time::Duration};

use io_free::net::{Handle, NetProfile};
use io_sasl::mechanism::Sasl;
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramCreds;
use pimalaya_stream::{proxy::Proxy, tls::Tls};
#[cfg(feature = "scram")]
use rand::{RngExt, distr::Alphanumeric, rng};
use url::Url;

use crate::{
    client::{IO, error::ImapClientError},
    session::{
        ImapSessionOpenData, ImapSessionOpenError, ImapSessionOpenOptions, ImapSessionTransport,
        imap_session_open,
    },
};

/// The default read timeout, 60 s, as the streams of pimalaya-stream had.
pub const IMAP_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// The output of [`imap_session_open`].
type SessionOpen = Result<(Handle, ImapSessionOpenData), ImapSessionOpenError>;

/// Optional settings of a connect.
///
/// The default secures with the TLS backend default, takes the proxy from the
/// environment, skips SASL and waits [`IMAP_READ_TIMEOUT`] at most.
#[derive(Clone, Debug)]
pub struct ImapClientConnectOptions {
    /// How TLS transports are secured, by the application's provider.
    ///
    /// Its `rustls.alpn` stands in for an empty
    /// [`ImapSessionOpenOptions::alpn`]; both set and different fail with
    /// [`ImapClientError::AlpnConflict`].
    pub tls: Tls,
    /// How TCP and TLS transports reach the server; a local socket ignores it.
    pub proxy: Proxy,
    /// The SASL mechanism, `None` skipping authentication.
    ///
    /// SCRAM credentials with an empty nonce get one drawn by
    /// [`prepare`](Self::prepare); the coroutines refuse an empty nonce.
    pub sasl: Option<Sasl>,
    /// The protocol options handed to [`imap_session_open`].
    pub session: ImapSessionOpenOptions,
    /// How long a read with no deadline of its own waits, `None` for ever.
    ///
    /// It bounds each socket operation of the connect, the TLS handshakes and
    /// each write too, but not the name resolution nor a Unix-domain connect.
    /// An IDLE waits on its own deadline.
    pub read_timeout: Option<Duration>,
}

impl ImapClientConnectOptions {
    /// Prepares a connect to `url`, before any socket.
    ///
    /// Fails on a profile other than 0, the only one a host built from these
    /// options holds, on an ALPN conflict, or on a URL error.
    pub fn prepare(
        self,
        url: &Url,
    ) -> Result<ImapClientConnect<impl Future<Output = SessionOpen> + use<>>, ImapClientError> {
        let Self {
            tls,
            proxy,
            sasl,
            mut session,
            read_timeout,
        } = self;

        if session.profile != NetProfile::default() {
            return Err(ImapClientError::ProfileUnsupported(session.profile));
        }

        if session.alpn.is_empty() {
            session.alpn = tls.rustls.alpn.clone();
        } else if !tls.rustls.alpn.is_empty() && tls.rustls.alpn != session.alpn {
            return Err(ImapClientError::AlpnConflict {
                tls: tls.rustls.alpn,
                session: session.alpn,
            });
        }

        let transport = ImapSessionTransport::from_url(url)?;
        let sasl = sasl.map(with_client_nonce);

        let open = async move { imap_session_open(IO, &transport, sasl, session).await };

        Ok(ImapClientConnect {
            tls,
            proxy,
            read_timeout,
            open,
        })
    }
}

impl Default for ImapClientConnectOptions {
    fn default() -> Self {
        Self {
            tls: Tls::default(),
            proxy: Proxy::default(),
            sasl: None,
            session: ImapSessionOpenOptions::default(),
            read_timeout: Some(IMAP_READ_TIMEOUT),
        }
    }
}

/// What a connect opens: the settings of the host (profile 0), the session.
pub struct ImapClientConnect<F> {
    /// How the TLS transports are secured.
    pub tls: Tls,
    /// How the TCP and TLS transports reach the server.
    pub proxy: Proxy,
    /// The read, connect and write timeout of the host.
    pub read_timeout: Option<Duration>,
    /// The [`imap_session_open`] coroutine, giving the handle and session data.
    pub open: F,
}

/// Draws the SCRAM-SHA-256 client nonce a caller left empty.
///
/// RFC 5802 wants printable ASCII without commas (hence alphanumeric) and at
/// least 18 bytes of randomness. The coroutines take the nonce as an input so
/// they stay free of randomness.
#[cfg(feature = "scram")]
fn with_client_nonce(sasl: Sasl) -> Sasl {
    match sasl {
        Sasl::ScramSha256(creds) if creds.nonce.is_empty() => {
            let nonce = rng().sample_iter(Alphanumeric).take(24).collect();
            Sasl::ScramSha256(SaslScramCreds { nonce, ..creds })
        }
        sasl => sasl,
    }
}

/// Stands in when the scram feature is off: no mechanism reads a nonce.
#[cfg(not(feature = "scram"))]
fn with_client_nonce(sasl: Sasl) -> Sasl {
    sasl
}
