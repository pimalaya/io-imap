//! # IMAP session
//!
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
//! requests as well as random octets, reads and writes: connect this
//! socket, upgrade that one to TLS. Any host answers them with whatever
//! sockets its runtime has, and inherits the ordering and the provider
//! quirks for free. It runs [`imap_session_connect`], then
//! [`imap_session_start`] on the handle the connection gave: a host kept
//! alive after a failed start runs the two itself and closes that handle.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::pin::pin;
//!
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapYield},
//!     session::{
//!         ImapSessionOpenOptions, ImapSessionTransport, imap_session_open,
//!     },
//! };
//! use io_net::NetYield;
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
//!             ImapYield::Random(_) => {
//!                 todo!("draw the bytes of a tag or a SCRAM nonce left empty")
//!             }
//!             ImapYield::Net(NetYield::Read(_)) => {
//!                 todo!("read into the answer's spare bytes")
//!             }
//!             ImapYield::Net(NetYield::Write(_)) => {
//!                 todo!("write the bytes")
//!             }
//!             ImapYield::Net(_) => todo!("no other request is asked"),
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
use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use imap_codec::imap_types::{
    core::{Atom, IString, NString, Vec1},
    extensions::enable::CapabilityEnable,
    response::Capability,
};
use io_free::{buffer::Handle, io::Io};
use io_net::{
    NetAsk, NetError,
    connect::{NetEndpoint, NetProfile},
};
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
    rfc5161::enable::imap_extension_enable,
    rfc7628::auth_oauthbearer::*,
    sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
    send::{ImapCommandError, ImapStatusError},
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
    /// The ENABLE of [`ImapSessionOpenOptions::qresync`] failed.
    Enable(ImapCommandError),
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

impl ImapSessionOpenError {
    /// The status of the NO or BAD that refused the CAPABILITY, the
    /// ENABLE, the LOGIN or the mechanism.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Capability(err) => err.status(),
            Self::Enable(err) => err.status(),
            Self::Login(err) => err.status(),
            Self::AuthAnonymous(err) => err.status(),
            Self::AuthLogin(err) => err.status(),
            Self::AuthPlain(err) => err.status(),
            Self::AuthOauthbearer(err) => err.status(),
            Self::AuthXoauth2(err) => err.status(),
            #[cfg(feature = "scram")]
            Self::AuthScramSha256(err) => err.status(),
            #[cfg(feature = "url")]
            Self::UrlMissingHost(_) | Self::UrlUnsupportedScheme(_, _) => None,
            Self::StartTlsOverTls
            | Self::StartTlsOverUnix
            | Self::StartTlsInjection
            | Self::UnsupportedMechanism(_)
            | Self::Net(_)
            | Self::StartTls(_)
            | Self::Greeting(_) => None,
        }
    }

    /// Whether the server closed the session with BYE, or the stream
    /// ended on the greeting or the STARTTLS.
    pub(crate) fn ends_session(&self) -> bool {
        match self {
            Self::StartTls(err) => err.ends_session(),
            Self::Greeting(err) => err.ends_session(),
            Self::Capability(err) => err.is_bye(),
            Self::Enable(err) => err.is_bye(),
            Self::Login(err) => err.is_bye(),
            Self::AuthAnonymous(err) => err.is_bye(),
            Self::AuthLogin(err) => err.is_bye(),
            Self::AuthPlain(err) => err.is_bye(),
            Self::AuthOauthbearer(err) => err.is_bye(),
            Self::AuthXoauth2(err) => err.is_bye(),
            #[cfg(feature = "scram")]
            Self::AuthScramSha256(err) => err.is_bye(),
            #[cfg(feature = "url")]
            Self::UrlMissingHost(_) | Self::UrlUnsupportedScheme(_, _) => false,
            Self::StartTlsOverTls
            | Self::StartTlsOverUnix
            | Self::StartTlsInjection
            | Self::UnsupportedMechanism(_)
            | Self::Net(_) => false,
        }
    }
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
            Self::Enable(err) => fmt::Display::fmt(err, f),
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
            Self::Enable(err) => err.source(),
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
/// and follows the server's advertised capabilities.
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
    /// Lowest SCRAM iteration count to accept, `None` for io-sasl's default.
    pub scram_min_iterations: Option<u32>,
    /// Highest SCRAM iteration count to accept, `None` for io-sasl's default.
    pub scram_max_iterations: Option<u32>,
    /// The application protocols offered through ALPN on the TLS
    /// session, implicit or after STARTTLS, none skipping ALPN (see
    /// [`default_alpn`] for the IMAP one).
    pub alpn: Vec<String>,
    /// The network settings the connection opens with, as the
    /// application numbers them; the host maps it to its TLS and proxy.
    pub profile: NetProfile,
    /// Whether to `ENABLE` CONDSTORE and QRESYNC (RFC 7162) once
    /// authenticated, on a server advertising it: only possible before a
    /// mailbox is selected, and needed for a SELECT to tell what changed.
    ///
    /// The server then sends `VANISHED` where it sent `EXPUNGE`.
    pub qresync: bool,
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
    /// Whether QRESYNC is on: asked for and named by `ENABLED`. A server
    /// may advertise it and enable nothing (iCloud).
    pub qresync: bool,
}

/// Opens an IMAP session: connects as `transport` says, then starts the
/// session on that connection (see [`imap_session_start`]).
///
/// It runs [`imap_session_connect`] then [`imap_session_start`]. A
/// failure after the connection leaves its handle with the host: a host
/// kept alive after the failure runs the two itself and closes it. SCRAM
/// credentials with an empty client nonce get one drawn from the host's
/// random bytes when they authenticate.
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
/// otherwise, then authentication with `sasl`, and QRESYNC enabled when
/// `opts.qresync`.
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
                qresync: false,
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
                qresync: false,
            }
        }
    };

    let qresync = opts.qresync;
    if let (false, Some(sasl)) = (data.pre_authenticated, sasl) {
        data.capability = auth(io, handle, sasl.into(), &data.capability, opts).await?;
    }

    if qresync && data.capability.contains(&Capability::QResync) {
        data.qresync = qresync_enable(io, handle).await?;
    }

    Ok(data)
}

/// `ENABLE`s CONDSTORE and QRESYNC: whether `ENABLED` names the latter.
async fn qresync_enable<V: ImapSessionIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<bool, ImapSessionOpenError> {
    let atom = Atom::try_from("QRESYNC").expect("`QRESYNC` is a valid IMAP atom");
    let capabilities = vec![CapabilityEnable::CondStore, CapabilityEnable::from(atom)];
    let capabilities = Vec1::try_from(capabilities).expect("the capabilities are two");

    debug!("enable QRESYNC");
    let enabled = imap_extension_enable(io, handle, capabilities).await;
    let enabled = enabled.map_err(ImapSessionOpenError::Enable)?;
    let enabled = enabled.unwrap_or_default();
    let named = |cap: &CapabilityEnable<'_>| cap.to_string().eq_ignore_ascii_case("QRESYNC");
    let qresync = enabled.iter().any(named);

    if !qresync {
        debug!("server advertises QRESYNC and did not enable it");
    }

    Ok(qresync)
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
                scram_min_iterations: opts.scram_min_iterations,
                scram_max_iterations: opts.scram_max_iterations,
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

#[cfg(all(test, feature = "url"))]
mod tests {
    use alloc::string::ToString;

    use url::Url;

    use crate::session::*;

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
