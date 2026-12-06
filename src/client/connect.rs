//! End-to-end connect for the std client.
//!
//! It holds [`ImapClientStd::connect`] and the one decision the
//! coroutines cannot make for themselves: drawing a SCRAM client nonce
//! when the caller supplied none.

use core::time::Duration;

use alloc::vec::Vec;

use imap_codec::imap_types::response::Capability;
use io_free::net::NetProfile;
use io_sasl::mechanism::Sasl;
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramCreds;
use pimalaya_stream::{net::NetHost, proxy::Proxy, tls::Tls};
#[cfg(feature = "scram")]
use rand::{RngExt, distr::Alphanumeric, rng};
use url::Url;

use crate::{
    client::{HANDLE, IMAP_READ_TIMEOUT, IO, ImapClient, ImapClientError, ImapClientStd},
    session::*,
};

/// Optional settings for [`ImapClientStd::connect`].
///
/// The default uses the TLS backend default, resolves the proxy from
/// the environment, skips authentication and follows the session
/// defaults.
#[derive(Clone, Debug)]
pub struct ImapClientStdConnectOptions {
    /// How the TLS transports are secured, implicit or via STARTTLS.
    ///
    /// It carries the rustls/native-tls options; the provider itself is
    /// one the application enabled on pimalaya-stream. The session asks
    /// its ALPN protocols from [`ImapSessionOpenOptions::alpn`] (see
    /// [`ImapClientStd::default_alpn`] for the IMAP-conformant
    /// `["imap"]`); when that list is empty, the ALPN list of these
    /// options (`tls.rustls.alpn`) takes its place, and when both are set
    /// and differ, [`ImapClientStd::connect`] fails with
    /// [`ImapClientError::AlpnConflict`] before connecting.
    pub tls: Tls,
    /// How the TCP and TLS transports reach the server.
    ///
    /// [`Proxy::System`] resolves it from the environment,
    /// [`Proxy::None`] connects directly. A local socket ignores it.
    pub proxy: Proxy,
    /// The SASL mechanism to authenticate with, `None` skipping
    /// authentication.
    ///
    /// SCRAM credentials carrying an empty nonce are given one drawn at
    /// connect time; a caller wanting its own passes it in the
    /// credentials. Only `connect` draws one: the SCRAM coroutine and
    /// [`imap_session_open`] refuse an empty nonce.
    pub sasl: Option<Sasl>,
    /// The protocol options handed to [`imap_session_open`].
    pub session: ImapSessionOpenOptions,
    /// How long a read waits for the server when the command asked no
    /// deadline of its own, `None` waiting for ever.
    ///
    /// Defaults to [`IMAP_READ_TIMEOUT`], the read timeout of the client's
    /// [`NetHost`]: a server gone silent, or a connection a middle-box
    /// dropped, fails the command as lost rather than blocking it. An IDLE
    /// waits on its own deadline.
    ///
    /// It bounds the connect too, through a proxy or not, the TLS
    /// handshake of the connect or of STARTTLS, and each write to a server
    /// not reading, as the connect and write timeouts of the host. Each
    /// socket operation has the whole timeout (the TCP connect to each
    /// resolved address, each handshake read or write), not the connect as
    /// a whole. The name resolution and the connect of a Unix-domain socket
    /// wait for ever.
    pub read_timeout: Option<Duration>,
}

impl Default for ImapClientStdConnectOptions {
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

impl ImapClientStd {
    /// End-to-end connect: TCP/TLS, optional STARTTLS, greeting,
    /// optional SASL.
    ///
    /// `imap://` is plain TCP (143), `imaps://` is implicit TLS (993),
    /// `unix://` is a local socket. `opts.session.starttls = true` is
    /// only valid on a TCP transport.
    ///
    /// Every protocol decision belongs to [`imap_session_open`]; this
    /// method builds a [`NetHost`] from the TLS and proxy options and
    /// runs the session through the client's own pump, which answers its
    /// requests with the host. The commands then run on the handle the
    /// session opened. A caller on another runtime pumps the same
    /// coroutine with its own sockets.
    ///
    /// The host holds the TLS and proxy options as network profile 0,
    /// its only one: session options naming another fail with
    /// [`ImapClientError::ProfileUnsupported`] before any connection.
    ///
    /// Returns the client and the capabilities of the session.
    pub fn connect(
        url: &Url,
        opts: ImapClientStdConnectOptions,
    ) -> Result<(Self, Vec<Capability<'static>>), ImapClientError> {
        let ImapClientStdConnectOptions {
            tls,
            proxy,
            sasl,
            mut session,
            read_timeout,
        } = opts;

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
        let mut host = NetHost::new(tls, proxy);
        host.set_read_timeout(read_timeout);
        host.set_connect_timeout(read_timeout);
        host.set_write_timeout(read_timeout);
        let mut client = Self::with_host(host, HANDLE);
        let open = imap_session_open(IO, &transport, sasl, session);
        let (handle, data) = client.run(open)?;
        client.handle = handle;
        client.pre_authenticated = data.pre_authenticated;
        Ok((client, data.capability))
    }
}

/// Draws the SCRAM-SHA-256 client nonce a caller left empty.
///
/// RFC 5802 asks for printable ASCII without commas, hence the
/// alphanumeric sample, and at least 18 bytes of randomness. The
/// coroutines take the nonce as an input so they stay free of
/// randomness; this is where the std client makes that decision.
#[cfg(feature = "scram")]
pub(crate) fn with_client_nonce(sasl: Sasl) -> Sasl {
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
pub(crate) fn with_client_nonce(sasl: Sasl) -> Sasl {
    sasl
}
