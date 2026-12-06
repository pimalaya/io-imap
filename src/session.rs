//! Session opening: everything between a bare address and an
//! authenticated IMAP session.
//!
//! The handshake is where the protocol knowledge accumulates: which
//! transport a scheme implies, that the greeting precedes STARTTLS, that
//! CAPABILITY must be re-issued after the upgrade, that a PREAUTH
//! greeting means authentication is already done, whether the RFC 4959
//! initial response may be inlined, and which providers lie about it.
//! Holding all of that in a std client would put it out of reach of
//! every other runtime, so it lives here as a coroutine instead.
//!
//! Unlike a command coroutine, [`imap_session_open`] asks transport
//! requests as well as tags, reads and writes: connect this socket,
//! upgrade that one to TLS. Any host answers them with whatever sockets
//! its runtime has, and inherits the ordering and the provider quirks for
//! free. It runs [`imap_session_connect`], then [`imap_session_start`] on
//! the handle the connection gave: a host kept alive after a failed start
//! runs the two itself and closes that handle.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::pin::pin;
//!
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::NetYield,
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapYield},
//!     session::{
//!         ImapSessionOpenOptions, ImapSessionTransport, imap_session_open,
//!     },
//! };
//! use io_sasl::rfc4616::plain::SaslPlainCreds;
//!
//! let transport = ImapSessionTransport::Tcp {
//!     host: String::from("localhost"),
//!     port: 143,
//! };
//!
//! let sasl = SaslPlainCreds {
//!     authzid: None,
//!     authcid: String::from("alice"),
//!     passwd: String::from("secret").into(),
//! };
//!
//! let opts = ImapSessionOpenOptions::default();
//! let session =
//!     imap_session_open(Io::<Imap>::new(), &transport, Some(sasl), opts);
//! let session = pin!(session);
//! let mut pump = Pump::<Imap, _, _>::new(
//!     session,
//!     ReadBuffer::new(4096, 1024 * 1024),
//! );
//!
//! let (handle, data) = loop {
//!     match pump.resume() {
//!         PumpState::Yielded { request, answer } => match request {
//!             ImapYield::Net(NetYield::Connect(connect)) => {
//!                 todo!("open {connect:?}, reply its handle")
//!             }
//!             ImapYield::Net(NetYield::TlsUpgrade(_)) => {
//!                 todo!("upgrade the stream")
//!             }
//!             ImapYield::Tag(()) => todo!("reply the next tag"),
//!             ImapYield::Net(NetYield::Read(_)) => {
//!                 todo!("read into the answer's spare bytes")
//!             }
//!             ImapYield::Net(NetYield::Write(_)) => {
//!                 todo!("write the bytes")
//!             }
//!             ImapYield::Net(NetYield::Close(_)) => {
//!                 todo!("close the stream")
//!             }
//!         },
//!         PumpState::Complete(output) => break output.unwrap(),
//!     }
//! };
//!
//! println!("{handle:?}: {:?}", data.capability);
//! ```

use core::{error::Error, fmt};

#[cfg(feature = "url")]
use alloc::format;
use alloc::{string::String, vec, vec::Vec};

use imap_codec::imap_types::{
    core::{IString, NString},
    response::Capability,
};
use io_free::{
    io::Io,
    net::{Handle, NetEndpoint, NetError, NetProfile},
};
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramOptions;
use io_sasl::{
    login::SaslLoginCreds,
    mechanism::{Sasl, SaslMechanism},
};
use log::debug;
use secrecy::ExposeSecret;
#[cfg(feature = "url")]
use url::Url;

#[cfg(feature = "scram")]
use crate::rfc7677::auth_scram_sha_256::*;
use crate::{
    coroutine::ImapSessionIo,
    rfc3501::{authenticate::*, capability::*, greeting::*, login::*, starttls::*},
    rfc7628::auth_oauthbearer::*,
    sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
};

/// Failure causes while opening an IMAP session.
#[derive(Debug)]
pub enum ImapSessionOpenError {
    /// STARTTLS was requested on a transport that is already TLS.
    StartTlsOverTls,
    /// STARTTLS was requested on a local socket, which has no host name
    /// for TLS to verify.
    StartTlsOverUnix,
    /// The server sent bytes past the STARTTLS tagged response.
    ///
    /// RFC 3501 §6.2.1 forbids them, so their presence means an attacker
    /// injected plaintext commands the server will replay inside the TLS
    /// session. The upgrade is refused rather than performed.
    StartTlsInjection,
    /// Credentials were given for a mechanism this crate does not
    /// frame.
    ///
    /// io-sasl computes more mechanisms than IMAP wires up here; the
    /// ones left out are named rather than silently skipped, so a
    /// caller learns which of its credentials this crate cannot use.
    UnsupportedMechanism(SaslMechanism),
    /// Credentials that a passive observer could reuse were about to
    /// travel over a cleartext connection.
    ///
    /// The LOGIN command and the PLAIN and LOGIN mechanisms send the
    /// password, OAUTHBEARER and XOAUTH2 send a bearer token, so the
    /// session refuses them before any write unless the transport is
    /// encrypted; see [`ImapSessionOpenOptions::allow_cleartext_auth`].
    CleartextAuth(SaslMechanism),
    /// The URL carries no host to connect to; holds its scheme.
    #[cfg(feature = "url")]
    UrlMissingHost(String),
    /// The URL scheme is none of imap, imaps and unix; holds the
    /// scheme, host and port of the URL, then its scheme.
    #[cfg(feature = "url")]
    UrlUnsupportedScheme(String, String),
    /// The host failed to connect, or to upgrade the stream to TLS.
    Net(NetError),
    /// The STARTTLS coroutine failed.
    StartTls(ImapStartTlsError),
    /// The greeting coroutine failed.
    Greeting(ImapGreetingGetError),
    /// The CAPABILITY coroutine failed.
    Capability(ImapCapabilityGetError),
    /// The LOGIN coroutine failed.
    Login(ImapLoginError),
    /// The SASL ANONYMOUS coroutine failed.
    AuthAnonymous(ImapAuthAnonymousError),
    /// The SASL LOGIN coroutine failed.
    AuthLogin(ImapAuthLoginError),
    /// The SASL PLAIN coroutine failed.
    AuthPlain(ImapAuthPlainError),
    /// The SASL OAUTHBEARER coroutine failed.
    AuthOauthbearer(ImapAuthOauthbearerError),
    /// The SASL XOAUTH2 coroutine failed.
    AuthXoauth2(ImapAuthXoauth2Error),
    /// The SASL SCRAM-SHA-256 coroutine failed.
    #[cfg(feature = "scram")]
    AuthScramSha256(ImapAuthScramSha256Error),
}

impl fmt::Display for ImapSessionOpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StartTlsOverTls => {
                f.write_str("STARTTLS requested on an already-encrypted transport: TLS is active")
            }
            Self::StartTlsOverUnix => {
                f.write_str("STARTTLS requested on a local socket: no host name to verify")
            }
            Self::StartTlsInjection => f.write_str(
                "IMAP STARTTLS response carried trailing bytes: refusing the TLS upgrade",
            ),
            Self::UnsupportedMechanism(mechanism) => write!(
                f,
                "{} SASL mechanism is not supported by this crate",
                mechanism.as_str()
            ),
            Self::CleartextAuth(mechanism) => write!(
                f,
                "{} SASL mechanism refuses to travel over a cleartext connection",
                mechanism.as_str()
            ),
            #[cfg(feature = "url")]
            Self::UrlMissingHost(url) => write!(f, "IMAP URL `{url}` has no host"),
            #[cfg(feature = "url")]
            Self::UrlUnsupportedScheme(url, scheme) => write!(
                f,
                "IMAP URL `{url}` has unsupported scheme `{scheme}` (expected `imap`, `imaps` or `unix`)"
            ),
            Self::Net(_) => f.write_str("IMAP session failed"),
            Self::StartTls(err) => fmt::Display::fmt(err, f),
            Self::Greeting(err) => fmt::Display::fmt(err, f),
            Self::Capability(err) => fmt::Display::fmt(err, f),
            Self::Login(err) => fmt::Display::fmt(err, f),
            Self::AuthAnonymous(err) => fmt::Display::fmt(err, f),
            Self::AuthLogin(err) => fmt::Display::fmt(err, f),
            Self::AuthPlain(err) => fmt::Display::fmt(err, f),
            Self::AuthOauthbearer(err) => fmt::Display::fmt(err, f),
            Self::AuthXoauth2(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "scram")]
            Self::AuthScramSha256(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for ImapSessionOpenError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            Self::StartTls(err) => err.source(),
            Self::Greeting(err) => err.source(),
            Self::Capability(err) => err.source(),
            Self::Login(err) => err.source(),
            Self::AuthAnonymous(err) => err.source(),
            Self::AuthLogin(err) => err.source(),
            Self::AuthPlain(err) => err.source(),
            Self::AuthOauthbearer(err) => err.source(),
            Self::AuthXoauth2(err) => err.source(),
            #[cfg(feature = "scram")]
            Self::AuthScramSha256(err) => err.source(),
            _ => None,
        }
    }
}

impl From<NetError> for ImapSessionOpenError {
    fn from(err: NetError) -> Self {
        Self::Net(err)
    }
}

impl From<ImapGreetingGetError> for ImapSessionOpenError {
    fn from(err: ImapGreetingGetError) -> Self {
        Self::Greeting(err)
    }
}

impl From<ImapCapabilityGetError> for ImapSessionOpenError {
    fn from(err: ImapCapabilityGetError) -> Self {
        Self::Capability(err)
    }
}

impl From<ImapLoginError> for ImapSessionOpenError {
    fn from(err: ImapLoginError) -> Self {
        Self::Login(err)
    }
}

impl From<ImapAuthAnonymousError> for ImapSessionOpenError {
    fn from(err: ImapAuthAnonymousError) -> Self {
        Self::AuthAnonymous(err)
    }
}

impl From<ImapAuthLoginError> for ImapSessionOpenError {
    fn from(err: ImapAuthLoginError) -> Self {
        Self::AuthLogin(err)
    }
}

impl From<ImapAuthPlainError> for ImapSessionOpenError {
    fn from(err: ImapAuthPlainError) -> Self {
        Self::AuthPlain(err)
    }
}

impl From<ImapAuthOauthbearerError> for ImapSessionOpenError {
    fn from(err: ImapAuthOauthbearerError) -> Self {
        Self::AuthOauthbearer(err)
    }
}

impl From<ImapAuthXoauth2Error> for ImapSessionOpenError {
    fn from(err: ImapAuthXoauth2Error) -> Self {
        Self::AuthXoauth2(err)
    }
}

#[cfg(feature = "scram")]
impl From<ImapAuthScramSha256Error> for ImapSessionOpenError {
    fn from(err: ImapAuthScramSha256Error) -> Self {
        Self::AuthScramSha256(err)
    }
}

impl From<ImapStartTlsError> for ImapSessionOpenError {
    fn from(err: ImapStartTlsError) -> Self {
        match err {
            ImapStartTlsError::Injection => Self::StartTlsInjection,
            err => Self::StartTls(err),
        }
    }
}

/// Lifts the failure of the mechanism to the session, each to its own
/// variant.
impl From<ImapAuthenticateError> for ImapSessionOpenError {
    fn from(err: ImapAuthenticateError) -> Self {
        match err {
            ImapAuthenticateError::UnsupportedMechanism(mechanism) => {
                Self::UnsupportedMechanism(mechanism)
            }
            ImapAuthenticateError::Anonymous(err) => Self::AuthAnonymous(err),
            ImapAuthenticateError::Login(err) => Self::AuthLogin(err),
            ImapAuthenticateError::Plain(err) => Self::AuthPlain(err),
            ImapAuthenticateError::Oauthbearer(err) => Self::AuthOauthbearer(err),
            ImapAuthenticateError::Xoauth2(err) => Self::AuthXoauth2(err),
            #[cfg(feature = "scram")]
            ImapAuthenticateError::ScramSha256(err) => Self::AuthScramSha256(err),
        }
    }
}

/// Where and how the connection is opened.
///
/// The scheme table that maps an IMAP URL onto one of these variants is
/// protocol knowledge, so it lives here rather than in the transport
/// layer; see [`ImapSessionTransport::from_url`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ImapSessionTransport {
    /// Plain TCP, the `imap://` scheme. Pair it with
    /// [`ImapSessionOpenOptions::starttls`] to reach a TLS session.
    Tcp {
        /// The server host name.
        host: String,
        /// The server port, conventionally 143.
        port: u16,
    },
    /// Implicit TLS, the `imaps://` scheme.
    Tls {
        /// The server host name.
        host: String,
        /// The server port, conventionally 993.
        port: u16,
    },
    /// A local unix domain socket, the `unix://` scheme, typically a
    /// pre-authenticated socket proxy answering with a PREAUTH greeting.
    Unix(String),
}

impl ImapSessionTransport {
    /// Whether the transport protects what travels over it before any
    /// upgrade.
    ///
    /// A local socket counts: it does not cross a network, and the
    /// proxy behind it is what the caller pointed at.
    fn is_protected(&self) -> bool {
        !matches!(self, Self::Tcp { .. })
    }
}

#[cfg(feature = "url")]
impl ImapSessionTransport {
    /// Reads the transport out of an IMAP URL.
    ///
    /// `imap://` is plain TCP on port 143, `imaps://` is implicit TLS on
    /// port 993 and `unix://` is a local socket path; an explicit port in
    /// the URL wins over the default.
    pub fn from_url(url: &Url) -> Result<Self, ImapSessionOpenError> {
        let scheme = url.scheme();

        if scheme.eq_ignore_ascii_case("unix") {
            return Ok(Self::Unix(String::from(url.path())));
        }

        let Some(host) = url.host_str() else {
            let url = url_location(url);
            return Err(ImapSessionOpenError::UrlMissingHost(url));
        };

        let host = String::from(host);
        let port = url.port().unwrap_or_else(|| default_port(scheme));

        if scheme.eq_ignore_ascii_case("imap") {
            Ok(Self::Tcp { host, port })
        } else if scheme.eq_ignore_ascii_case("imaps") {
            Ok(Self::Tls { host, port })
        } else {
            let scheme = String::from(scheme);
            let url = url_location(url);
            Err(ImapSessionOpenError::UrlUnsupportedScheme(url, scheme))
        }
    }
}

/// The scheme, host and port of `url`, all an error shows of it: its
/// userinfo, path and query may hold credentials.
#[cfg(feature = "url")]
fn url_location(url: &Url) -> String {
    let scheme = url.scheme();

    match (url.host_str(), url.port()) {
        (Some(host), Some(port)) => format!("{scheme}://{host}:{port}"),
        (Some(host), None) => format!("{scheme}://{host}"),
        (None, _) => format!("{scheme}:"),
    }
}

/// Provider-quirk and policy options for [`imap_session_open`].
///
/// The default upgrades nothing, sends no `ID`, offers no ALPN protocol,
/// follows the server's advertised capabilities and refuses to send a
/// reusable credential in the clear.
#[derive(Clone, Debug, Default)]
pub struct ImapSessionOpenOptions {
    /// Whether to upgrade the connection with `STARTTLS` after the
    /// greeting. Only valid on a TCP transport, since
    /// [`ImapSessionTransport::Tls`] is already encrypted and a local
    /// socket has no host name to verify.
    pub starttls: bool,
    /// ID parameters consumed by the authentication step, required by a
    /// few providers (mail.qq.com, Fastmail).
    ///
    /// `None` skips, `Some(empty)` sends `ID NIL`, `Some(params)` sends
    /// `ID (k v ...)`.
    pub auto_id: Option<Vec<(IString<'static>, NString<'static>)>>,
    /// Forces the RFC 4959 SASL-IR initial response on or off.
    ///
    /// `Some(true)` inlines it with the `AUTHENTICATE` command,
    /// `Some(false)` waits for the server's continuation request, and
    /// `None` follows the advertised `SASL-IR` capability. Coremail
    /// (126.com, 163.com) advertises it falsely, and no capability
    /// inspection can predict that.
    pub sasl_ir: Option<bool>,
    /// Whether a mechanism disclosing a reusable credential may run
    /// over a cleartext connection.
    ///
    /// The LOGIN command, PLAIN, LOGIN, OAUTHBEARER and XOAUTH2 hand a
    /// passive observer something it can replay, so the session refuses
    /// them by default. SCRAM discloses no password and is unaffected,
    /// and so is ANONYMOUS, which sends no credential at all.
    pub allow_cleartext_auth: bool,
    /// The bounds on the iteration count a SCRAM server may announce.
    ///
    /// Defaults to those of io-sasl, 4096 to five million.
    #[cfg(feature = "scram")]
    pub scram: SaslScramOptions,
    /// The application protocols offered through ALPN on the TLS
    /// session, implicit or after STARTTLS, none skipping ALPN (see
    /// [`default_alpn`] for the IMAP one).
    pub alpn: Vec<String>,
    /// The network settings the connection opens with, as the
    /// application numbers them; the host maps it to its TLS and proxy.
    pub profile: NetProfile,
}

/// An opened IMAP session.
#[derive(Clone, Debug)]
pub struct ImapSessionOpenData {
    /// The capabilities advertised once the session reached its final
    /// state, after authentication when one took place.
    pub capability: Vec<Capability<'static>>,
    /// Whether the greeting was `PREAUTH`: the session opened already
    /// authenticated, so the SASL step was skipped.
    pub pre_authenticated: bool,
}

/// Opens an IMAP session: connects as `transport` says, then starts the
/// session on that connection (see [`imap_session_start`]).
///
/// It runs [`imap_session_connect`] then [`imap_session_start`]. A
/// failure after the connection leaves its handle with the host: a host
/// kept alive after the failure runs the two itself and closes it.
pub async fn imap_session_open<V: ImapSessionIo>(
    io: Io<V>,
    transport: &ImapSessionTransport,
    sasl: Option<impl Into<Sasl>>,
    opts: ImapSessionOpenOptions,
) -> Result<(Handle, ImapSessionOpenData), ImapSessionOpenError> {
    let handle = imap_session_connect(io, transport, &opts).await?;
    let data = imap_session_start(io, handle, transport, sasl, opts).await?;

    Ok((handle, data))
}

/// Opens the connection `transport` names, returning its handle.
///
/// Fails before connecting when `opts.starttls` is asked on a transport
/// that cannot upgrade.
pub async fn imap_session_connect<V: ImapSessionIo>(
    io: Io<V>,
    transport: &ImapSessionTransport,
    opts: &ImapSessionOpenOptions,
) -> Result<Handle, ImapSessionOpenError> {
    starttls_host(transport, opts)?;

    let endpoint = match transport {
        ImapSessionTransport::Tcp { host, port } => NetEndpoint::Tcp {
            host: host.clone(),
            port: *port,
        },
        ImapSessionTransport::Tls { host, port } => NetEndpoint::Tls {
            host: host.clone(),
            port: *port,
            alpn: opts.alpn.clone(),
        },
        ImapSessionTransport::Unix(path) => NetEndpoint::Unix(path.clone()),
    };

    debug!("open connection");
    Ok(io.connect(endpoint, opts.profile).await?)
}

/// Starts the session on the connection `handle`: STARTTLS and the
/// capabilities re-read over TLS when `opts.starttls`, the greeting
/// otherwise, then authentication with `sasl`.
///
/// The greeting precedes STARTTLS, which discards it, and RFC 3501
/// §6.2.1 invalidates the capabilities read before the upgrade, so they
/// are fetched again over TLS. A STARTTLS session never reaches PREAUTH.
///
/// `sasl` of `None` stops before authenticating, which is what a
/// pre-authenticated socket proxy wants; a `Some` mechanism is skipped
/// anyway when the greeting turns out to be PREAUTH. The SASL-IR policy
/// follows the advertised capabilities unless `opts.sasl_ir` forces it.
pub async fn imap_session_start<V: ImapSessionIo>(
    io: Io<V>,
    handle: Handle,
    transport: &ImapSessionTransport,
    sasl: Option<impl Into<Sasl>>,
    opts: ImapSessionOpenOptions,
) -> Result<ImapSessionOpenData, ImapSessionOpenError> {
    let starttls = starttls_host(transport, &opts)?;
    let protected = starttls.is_some() || transport.is_protected();

    let mut data = match starttls {
        Some(host) => {
            debug!("send starttls");
            imap_start_tls(io, handle).await?;

            debug!("upgrade connection to tls");
            io.tls_upgrade(handle, host.clone(), opts.alpn.clone())
                .await?;

            debug!("fetch capabilities over tls");
            ImapSessionOpenData {
                capability: imap_capability_get(io, handle).await?,
                pre_authenticated: false,
            }
        }
        None => {
            debug!("read greeting");
            let greeting_opts = ImapGreetingGetOptions {
                ensure_capabilities: true,
            };
            let greeting = imap_greeting_get(io, handle, greeting_opts).await?;

            ImapSessionOpenData {
                capability: greeting.capability,
                pre_authenticated: greeting.pre_authenticated,
            }
        }
    };

    if data.pre_authenticated {
        return Ok(data);
    }

    if let Some(sasl) = sasl {
        let sasl = sasl.into();
        let mechanism = sasl.mechanism();

        if !protected && !opts.allow_cleartext_auth && discloses_credential(mechanism) {
            return Err(ImapSessionOpenError::CleartextAuth(mechanism));
        }

        data.capability = auth(io, handle, sasl, &data.capability, opts).await?;
    }

    Ok(data)
}

/// Whether `mechanism` hands a passive observer a credential it can
/// replay: a password or a bearer token.
fn discloses_credential(mechanism: SaslMechanism) -> bool {
    matches!(
        mechanism,
        SaslMechanism::Plain
            | SaslMechanism::Login
            | SaslMechanism::OAuthBearer
            | SaslMechanism::XOAuth2
    )
}

/// The host name to upgrade the connection with STARTTLS, when asked.
fn starttls_host<'a>(
    transport: &'a ImapSessionTransport,
    opts: &ImapSessionOpenOptions,
) -> Result<Option<&'a String>, ImapSessionOpenError> {
    match transport {
        ImapSessionTransport::Tcp { host, .. } if opts.starttls => Ok(Some(host)),
        ImapSessionTransport::Tls { .. } if opts.starttls => {
            Err(ImapSessionOpenError::StartTlsOverTls)
        }
        ImapSessionTransport::Unix(_) if opts.starttls => {
            Err(ImapSessionOpenError::StartTlsOverUnix)
        }
        _ => Ok(None),
    }
}

/// Runs the exchange of the mechanism the credentials name, returning
/// the capabilities observed.
///
/// LOGIN credentials send the LOGIN command, every other mechanism its
/// AUTHENTICATE exchange through [`imap_authenticate`], which refuses
/// the mechanisms this crate does not frame.
async fn auth<V: ImapSessionIo>(
    io: Io<V>,
    handle: Handle,
    sasl: Sasl,
    capability: &[Capability<'static>],
    opts: ImapSessionOpenOptions,
) -> Result<Vec<Capability<'static>>, ImapSessionOpenError> {
    let initial_request = opts
        .sasl_ir
        .unwrap_or_else(|| capability.contains(&Capability::SaslIr));
    let ensure_capabilities = true;
    let auto_id = opts.auto_id;

    let capability = match sasl {
        Sasl::Login(SaslLoginCreds { username, password }) => {
            debug!("authenticate with LOGIN");

            let opts = ImapLoginOptions {
                ensure_capabilities,
                auto_id,
            };

            imap_login(io, handle, &username, password.expose_secret(), opts).await?
        }
        sasl => {
            let opts = ImapAuthenticateOptions {
                initial_request,
                ensure_capabilities,
                auto_id,
                #[cfg(feature = "scram")]
                scram: opts.scram,
            };

            imap_authenticate(io, handle, sasl, opts).await?
        }
    };

    Ok(capability)
}

/// Default ALPN identifier for IMAP TLS ([RFC 7595]).
///
/// [RFC 7595]: https://www.rfc-editor.org/rfc/rfc7595
pub fn default_alpn() -> Vec<String> {
    vec![String::from("imap")]
}

/// Default IMAP port for `scheme`: 993 for `imaps`, 143 otherwise.
pub fn default_port(scheme: &str) -> u16 {
    if scheme.eq_ignore_ascii_case("imaps") {
        993
    } else {
        143
    }
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec, vec::Vec};

    use io_free::io::Io;
    use io_sasl::{
        rfc4505::anonymous::SaslAnonymousCreds, rfc4616::plain::SaslPlainCreds,
        rfc7628::oauthbearer::SaslOauthbearerCreds, xoauth2::SaslXoauth2Creds,
    };
    use secrecy::SecretString;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        session::*,
    };

    fn tcp() -> ImapSessionTransport {
        ImapSessionTransport::Tcp {
            host: "localhost".to_string(),
            port: 143,
        }
    }

    fn tcp_endpoint() -> NetEndpoint {
        NetEndpoint::Tcp {
            host: "localhost".to_string(),
            port: 143,
        }
    }

    fn open(
        transport: ImapSessionTransport,
        sasl: Option<Sasl>,
        opts: ImapSessionOpenOptions,
        steps: &[Step<'_>],
    ) -> Result<(Handle, ImapSessionOpenData), ImapSessionOpenError> {
        script(
            imap_session_open(Io::<Imap>::new(), &transport, sasl, opts),
            steps,
        )
    }

    #[test]
    fn tcp_transport_connects_then_reads_the_greeting() {
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"* OK [CAPABILITY IMAP4REV1] server ready\r\n"),
        ];
        let (handle, data) = open(tcp(), None, Default::default(), &steps).unwrap();

        assert_eq!(HANDLE, handle);
        assert!(!data.pre_authenticated);
        assert_eq!(data.capability, vec![Capability::Imap4Rev1]);
    }

    #[test]
    fn tls_transport_offers_the_alpn_protocols() {
        let transport = ImapSessionTransport::Tls {
            host: "localhost".to_string(),
            port: 993,
        };
        let opts = ImapSessionOpenOptions {
            alpn: default_alpn(),
            ..Default::default()
        };
        let endpoint = NetEndpoint::Tls {
            host: "localhost".to_string(),
            port: 993,
            alpn: default_alpn(),
        };
        let steps = [
            Connect(endpoint),
            Read(b"* OK [CAPABILITY IMAP4REV1] server ready\r\n"),
        ];

        open(transport, None, opts, &steps).unwrap();
    }

    #[test]
    fn preauth_greeting_skips_the_sasl_step() {
        let transport = ImapSessionTransport::Unix("/run/sirup.sock".to_string());
        let sasl = SaslPlainCreds {
            authzid: None,
            authcid: "alice".to_string(),
            passwd: "secret".to_string().into(),
        };
        let steps = [
            Connect(NetEndpoint::Unix("/run/sirup.sock".to_string())),
            Read(b"* PREAUTH [CAPABILITY IMAP4REV1] already authenticated\r\n"),
        ];
        let (_, data) = open(transport, Some(sasl.into()), Default::default(), &steps).unwrap();

        assert!(data.pre_authenticated);
    }

    /// The connection asks the profile of the options, so the host opens
    /// it with the network settings of this session's own configuration.
    #[test]
    fn the_connect_names_the_profile_of_the_options() {
        let transport = ImapSessionTransport::Unix("/run/sirup.sock".to_string());
        let opts = ImapSessionOpenOptions {
            profile: NetProfile(3),
            ..Default::default()
        };
        let steps = [
            ConnectWith(
                NetEndpoint::Unix("/run/sirup.sock".to_string()),
                NetProfile(3),
            ),
            Read(b"* PREAUTH [CAPABILITY IMAP4REV1] already authenticated\r\n"),
        ];

        open(transport, None, opts, &steps).unwrap();
    }

    #[test]
    fn starttls_over_tls_fails_before_opening_a_socket() {
        let transport = ImapSessionTransport::Tls {
            host: "localhost".to_string(),
            port: 993,
        };
        let opts = ImapSessionOpenOptions {
            starttls: true,
            ..Default::default()
        };
        let err = open(transport, None, opts, &[]).unwrap_err();

        assert!(matches!(err, ImapSessionOpenError::StartTlsOverTls));
    }

    #[test]
    fn starttls_over_unix_fails_before_opening_a_socket() {
        let transport = ImapSessionTransport::Unix("/run/sirup.sock".to_string());
        let opts = ImapSessionOpenOptions {
            starttls: true,
            ..Default::default()
        };
        let err = open(transport, None, opts, &[]).unwrap_err();

        assert!(matches!(err, ImapSessionOpenError::StartTlsOverUnix));
    }

    /// The STARTTLS coroutine discards the plaintext greeting line, and
    /// the capabilities are read again over TLS rather than trusted from
    /// before the upgrade.
    #[test]
    fn starttls_reaches_the_upgrade_then_refetches_capabilities() {
        let opts = ImapSessionOpenOptions {
            starttls: true,
            alpn: default_alpn(),
            ..Default::default()
        };
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"* OK server ready\r\n"),
            Write(b"A1 STARTTLS\r\n"),
            Read(b"A1 OK begin TLS negotiation\r\n"),
            TlsUpgrade("localhost", &["imap"]),
            Write(b"A2 CAPABILITY\r\n"),
            Read(b"* CAPABILITY IMAP4REV1 IDLE\r\nA2 OK done\r\n"),
        ];
        let (_, data) = open(tcp(), None, opts, &steps).unwrap();

        assert_eq!(2, data.capability.len());
    }

    /// The injected NOOP rides in the same TCP segment as the tagged OK,
    /// so the server would replay it inside the TLS session.
    #[test]
    fn starttls_trailing_bytes_refuse_the_upgrade() {
        let opts = ImapSessionOpenOptions {
            starttls: true,
            ..Default::default()
        };
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"* OK server ready\r\n"),
            Write(b"A1 STARTTLS\r\n"),
            Read(b"A1 OK begin TLS negotiation\r\na1 NOOP\r\n"),
        ];
        let err = open(tcp(), None, opts, &steps).unwrap_err();

        assert!(matches!(err, ImapSessionOpenError::StartTlsInjection));
    }

    /// The advertised SASL-IR inlines the credentials, and the
    /// capabilities missing from the completion are fetched.
    #[test]
    fn plain_follows_the_advertised_sasl_ir() {
        let sasl = SaslPlainCreds {
            authzid: None,
            authcid: "alice".to_string(),
            passwd: "secret".to_string().into(),
        };
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"* OK [CAPABILITY IMAP4REV1 SASL-IR AUTH=PLAIN] ready\r\n"),
            Write(b"A1 AUTHENTICATE PLAIN AGFsaWNlAHNlY3JldA==\r\n"),
            Read(b"A1 OK done\r\n"),
            Write(b"A2 CAPABILITY\r\n"),
            Read(b"* CAPABILITY IMAP4REV1 IDLE\r\nA2 OK done\r\n"),
        ];
        let opts = ImapSessionOpenOptions {
            allow_cleartext_auth: true,
            ..Default::default()
        };
        let (_, data) = open(tcp(), Some(sasl.into()), opts, &steps).unwrap();

        assert_eq!(2, data.capability.len());
    }

    /// A refusal while opening reports the kind, the code and the text
    /// of the completion.
    #[test]
    fn a_refused_authentication_reports_its_status() {
        let sasl = SaslPlainCreds {
            authzid: None,
            authcid: "alice".to_string(),
            passwd: "secret".to_string().into(),
        };
        let opts = ImapSessionOpenOptions {
            sasl_ir: Some(true),
            allow_cleartext_auth: true,
            ..Default::default()
        };
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"* OK [CAPABILITY IMAP4REV1] ready\r\n"),
            Write(b"A1 AUTHENTICATE PLAIN AGFsaWNlAHNlY3JldA==\r\n"),
            Read(b"A1 NO [ALERT] account disabled\r\n"),
        ];
        let err = open(tcp(), Some(sasl.into()), opts, &steps).unwrap_err();

        let ImapSessionOpenError::AuthPlain(ImapAuthPlainError::No(status)) = err else {
            panic!("expected ImapAuthPlainError::No, got {err:?}");
        };
        assert_eq!(status.text, "account disabled");
    }

    const GREETING_SASL_IR: &[u8] = b"* OK [CAPABILITY IMAP4REV1 SASL-IR] ready\r\n";

    const AUTH_PLAIN: &[u8] = b"A1 AUTHENTICATE PLAIN AGFsaWNlAHNlY3JldA==\r\n";

    fn plain() -> Sasl {
        SaslPlainCreds {
            authzid: None,
            authcid: "alice".to_string(),
            passwd: "secret".to_string().into(),
        }
        .into()
    }

    #[test]
    fn plain_over_cleartext_is_refused_and_allowed_on_demand() {
        let steps = [Connect(tcp_endpoint()), Read(GREETING_SASL_IR)];
        let err = open(tcp(), Some(plain()), Default::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapSessionOpenError::CleartextAuth(SaslMechanism::Plain)
        ));

        let opts = ImapSessionOpenOptions {
            allow_cleartext_auth: true,
            ..Default::default()
        };
        let steps = [
            Connect(tcp_endpoint()),
            Read(GREETING_SASL_IR),
            Write(AUTH_PLAIN),
            Read(b"A1 OK [CAPABILITY IMAP4REV1] done\r\n"),
        ];
        open(tcp(), Some(plain()), opts, &steps).unwrap();
    }

    #[test]
    fn every_mechanism_disclosing_a_credential_is_refused_over_cleartext() {
        let replayable: Vec<Sasl> = vec![
            plain(),
            SaslLoginCreds {
                username: "alice".to_string(),
                password: SecretString::from("secret"),
            }
            .into(),
            SaslOauthbearerCreds {
                username: "alice".to_string(),
                host: "localhost".to_string(),
                port: 143,
                token: SecretString::from("vF9dft4qmT"),
            }
            .into(),
            SaslXoauth2Creds {
                username: "alice".to_string(),
                token: SecretString::from("vF9dft4qmT"),
            }
            .into(),
        ];

        for sasl in replayable {
            let mechanism = sasl.mechanism();
            let steps = [Connect(tcp_endpoint()), Read(GREETING_SASL_IR)];
            let err = open(tcp(), Some(sasl), Default::default(), &steps).unwrap_err();

            assert!(
                matches!(err, ImapSessionOpenError::CleartextAuth(refused) if refused == mechanism),
                "expected CleartextAuth for {mechanism:?}, got {err:?}"
            );
        }

        let anonymous: Sasl = SaslAnonymousCreds { message: None }.into();
        let steps = [
            Connect(tcp_endpoint()),
            Read(GREETING_SASL_IR),
            Write(b"A1 AUTHENTICATE ANONYMOUS =\r\n"),
            Read(b"A1 OK [CAPABILITY IMAP4REV1] done\r\n"),
        ];

        open(tcp(), Some(anonymous), Default::default(), &steps)
            .expect("ANONYMOUS discloses nothing, so the session authenticates");
    }

    #[test]
    fn a_protected_transport_carries_plain_without_asking() {
        let transport = ImapSessionTransport::Unix("/run/imap.sock".to_string());
        let steps = [
            Connect(NetEndpoint::Unix("/run/imap.sock".to_string())),
            Read(GREETING_SASL_IR),
            Write(AUTH_PLAIN),
            Read(b"A1 OK [CAPABILITY IMAP4REV1 IDLE] done\r\n"),
        ];
        let (_, data) = open(transport, Some(plain()), Default::default(), &steps).unwrap();

        assert_eq!(2, data.capability.len());

        let opts = ImapSessionOpenOptions {
            starttls: true,
            ..Default::default()
        };
        let steps = [
            Connect(tcp_endpoint()),
            Read(b"* OK server ready\r\n"),
            Write(b"A1 STARTTLS\r\n"),
            Read(b"A1 OK begin TLS negotiation\r\n"),
            TlsUpgrade("localhost", &[]),
            Write(b"A2 CAPABILITY\r\n"),
            Read(b"* CAPABILITY IMAP4REV1 SASL-IR\r\nA2 OK done\r\n"),
            Write(b"A3 AUTHENTICATE PLAIN AGFsaWNlAHNlY3JldA==\r\n"),
            Read(b"A3 OK [CAPABILITY IMAP4REV1] done\r\n"),
        ];
        open(tcp(), Some(plain()), opts, &steps).unwrap();
    }

    #[test]
    fn a_failed_connect_returns_the_host_error() {
        let steps = [Fail(NetError::Interrupted)];
        let err = open(tcp(), None, Default::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapSessionOpenError::Net(NetError::Interrupted)
        ));
    }

    #[cfg(feature = "scram")]
    #[test]
    fn scram_iteration_ceiling_reaches_the_mechanism() {
        use base64_codec::codec::Base64Codec;
        use io_sasl::{
            rfc5801::SaslGs2ChannelBinding,
            rfc5802::{SaslScramCreds, SaslScramError},
        };

        let sasl = Sasl::ScramSha256(SaslScramCreds {
            username: "alice".to_string(),
            password: "secret".to_string().into(),
            nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        });

        let opts = ImapSessionOpenOptions {
            sasl_ir: Some(true),
            scram: SaslScramOptions {
                max_iterations: Some(8192),
                ..Default::default()
            },
            ..Default::default()
        };

        let server_first = b"r=fyko+d2lbbFgONRv9qkxdawLServerExtra,s=QSXCR+Q6sek8bf92,i=8193";
        let mut challenge = b"+ ".to_vec();
        Base64Codec::default().encode_vec(server_first, &mut challenge);
        challenge.extend_from_slice(b"\r\n");

        let steps = [
            Connect(tcp_endpoint()),
            Read(b"* OK [CAPABILITY IMAP4REV1 AUTH=SCRAM-SHA-256] server ready\r\n"),
            Write(b"A1 AUTHENTICATE SCRAM-SHA-256 biwsbj1hbGljZSxyPWZ5a28rZDJsYmJGZ09OUnY5cWt4ZGF3TA==\r\n"),
            Read(&challenge),
            Write(b"*\r\n"),
            Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
        ];
        let err = open(tcp(), Some(sasl), opts, &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapSessionOpenError::AuthScramSha256(ImapAuthScramSha256Error::Mechanism(
                SaslScramError::IterationCountTooHigh {
                    count: 8193,
                    max: 8192,
                },
            ))
        ));
    }

    #[cfg(feature = "url")]
    #[test]
    fn urls_map_onto_transports() {
        let url = Url::parse("imap://example.org").unwrap();
        let expected = ImapSessionTransport::Tcp {
            host: "example.org".to_string(),
            port: 143,
        };
        assert_eq!(ImapSessionTransport::from_url(&url).unwrap(), expected);

        let url = Url::parse("imaps://example.org:1993").unwrap();
        let expected = ImapSessionTransport::Tls {
            host: "example.org".to_string(),
            port: 1993,
        };
        assert_eq!(ImapSessionTransport::from_url(&url).unwrap(), expected);

        let url = Url::parse("unix:///run/sirup.sock").unwrap();
        let expected = ImapSessionTransport::Unix("/run/sirup.sock".to_string());
        assert_eq!(ImapSessionTransport::from_url(&url).unwrap(), expected);

        let url = Url::parse("http://example.org").unwrap();
        let err = ImapSessionTransport::from_url(&url).unwrap_err();
        assert!(matches!(
            err,
            ImapSessionOpenError::UrlUnsupportedScheme(_, _)
        ));
    }

    #[cfg(feature = "url")]
    #[test]
    fn url_errors_show_scheme_host_and_port_only() {
        let url = Url::parse("https://alice:hunter2@example.org:8443/inbox?token=abc").unwrap();
        let err = ImapSessionTransport::from_url(&url).unwrap_err();
        assert_eq!(
            "IMAP URL `https://example.org:8443` has unsupported scheme `https` \
             (expected `imap`, `imaps` or `unix`)",
            err.to_string()
        );

        let url = Url::parse("imap:hunter2").unwrap();
        let err = ImapSessionTransport::from_url(&url).unwrap_err();
        assert_eq!("IMAP URL `imap:` has no host", err.to_string());
    }
}
