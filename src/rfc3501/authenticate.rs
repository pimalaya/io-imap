//! # AUTHENTICATE
//!
//! IMAP AUTHENTICATE coroutine for whichever mechanism the credentials
//! name: one coroutine over every mechanism this crate frames, each run
//! by its own coroutine.
//!
//! The LOGIN credentials run `AUTHENTICATE LOGIN`, the SASL mechanism, not
//! the LOGIN command, which [`imap_login`] sends.
//!
//! [`imap_login`]: crate::rfc3501::login::imap_login
//!
//! # Example
//!
//! ```rust,no_run
//! use std::{
//!     io::{Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//! };
//!
//! use io_free::{
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::authenticate::{ImapAuthenticateOptions, imap_authenticate},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//! use io_sasl::rfc4616::plain::SaslPlainCreds;
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let sasl = SaslPlainCreds {
//!     authzid: None,
//!     authcid: String::from("alice"),
//!     passwd: String::from("secret").into(),
//! };
//!
//! let opts = ImapAuthenticateOptions {
//!     initial_request: true,
//!     ..Default::default()
//! };
//!
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_authenticate(io, Handle(0), sasl.into(), opts));
//! let buffer = ReadBuffer::new(4096, 1024 * 1024);
//! let mut pump = Pump::<Imap, _, _>::new(coroutine, buffer);
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded {
//!             request,
//!             mut answer,
//!         } => match request {
//!             ImapYield::Random(len) => {
//!                 let mut bytes = vec![0; len];
//!                 getrandom::fill(&mut bytes).unwrap();
//!                 answer.reply(ImapOutput::Random(Ok(bytes)))
//!             }
//!             ImapYield::Net(NetYield::Write(write)) => {
//!                 stream.write_all(&write.bytes).unwrap();
//!                 answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
//!             }
//!             ImapYield::Net(NetYield::Read(read)) => {
//!                 let spare = answer.spare(read.handle).unwrap();
//!                 let n = stream.read(spare).unwrap();
//!                 answer.filled(read.handle, n);
//!             }
//!             _ => unreachable!(
//!                 "AUTHENTICATE asks random octets, reads, writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap());
//! ```

use core::{error::Error, fmt};

use alloc::vec::Vec;

use imap_codec::imap_types::{
    core::{IString, NString},
    response::Capability,
};
use io_free::{buffer::Handle, io::Io};
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramOptions;
use io_sasl::{
    login::SaslLoginCreds,
    mechanism::{Sasl, SaslMechanism},
    rfc4505::anonymous::SaslAnonymousCreds,
    rfc4616::plain::SaslPlainCreds,
    rfc7628::oauthbearer::SaslOauthbearerCreds,
    xoauth2::SaslXoauth2Creds,
};
use log::debug;
use secrecy::ExposeSecret;

#[cfg(feature = "scram")]
use crate::rfc7677::auth_scram_sha_256::*;
use crate::{
    coroutine::ImapIo,
    rfc7628::auth_oauthbearer::*,
    sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
    send::ImapStatusError,
};

/// Failure causes of the AUTHENTICATE exchange, the mechanism's own
/// error.
#[derive(Clone, Debug)]
pub enum ImapAuthenticateError {
    /// Credentials were given for a mechanism this crate does not
    /// frame.
    ///
    /// io-sasl computes more mechanisms than IMAP wires up here; the
    /// ones left out are named rather than silently skipped, so a
    /// caller learns which of its credentials this crate cannot use.
    UnsupportedMechanism(SaslMechanism),
    /// The SASL ANONYMOUS coroutine failed.
    Anonymous(ImapAuthAnonymousError),
    /// The SASL LOGIN coroutine failed.
    Login(ImapAuthLoginError),
    /// The SASL PLAIN coroutine failed.
    Plain(ImapAuthPlainError),
    /// The SASL OAUTHBEARER coroutine failed.
    Oauthbearer(ImapAuthOauthbearerError),
    /// The SASL XOAUTH2 coroutine failed.
    Xoauth2(ImapAuthXoauth2Error),
    /// The SASL SCRAM-SHA-256 coroutine failed.
    #[cfg(feature = "scram")]
    ScramSha256(ImapAuthScramSha256Error),
}

impl ImapAuthenticateError {
    /// The status of the NO or BAD that refused the mechanism.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::UnsupportedMechanism(_) => None,
            Self::Anonymous(err) => err.status(),
            Self::Login(err) => err.status(),
            Self::Plain(err) => err.status(),
            Self::Oauthbearer(err) => err.status(),
            Self::Xoauth2(err) => err.status(),
            #[cfg(feature = "scram")]
            Self::ScramSha256(err) => err.status(),
        }
    }

    /// Whether the server closed the session with BYE.
    pub(crate) fn is_bye(&self) -> bool {
        match self {
            Self::UnsupportedMechanism(_) => false,
            Self::Anonymous(err) => err.is_bye(),
            Self::Login(err) => err.is_bye(),
            Self::Plain(err) => err.is_bye(),
            Self::Oauthbearer(err) => err.is_bye(),
            Self::Xoauth2(err) => err.is_bye(),
            #[cfg(feature = "scram")]
            Self::ScramSha256(err) => err.is_bye(),
        }
    }
}

impl fmt::Display for ImapAuthenticateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedMechanism(mechanism) => write!(
                f,
                "{} SASL mechanism is not supported by this crate",
                mechanism.as_str()
            ),
            Self::Anonymous(err) => fmt::Display::fmt(err, f),
            Self::Login(err) => fmt::Display::fmt(err, f),
            Self::Plain(err) => fmt::Display::fmt(err, f),
            Self::Oauthbearer(err) => fmt::Display::fmt(err, f),
            Self::Xoauth2(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "scram")]
            Self::ScramSha256(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for ImapAuthenticateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Anonymous(err) => err.source(),
            Self::Login(err) => err.source(),
            Self::Plain(err) => err.source(),
            Self::Oauthbearer(err) => err.source(),
            Self::Xoauth2(err) => err.source(),
            #[cfg(feature = "scram")]
            Self::ScramSha256(err) => err.source(),
            _ => None,
        }
    }
}

impl From<ImapAuthAnonymousError> for ImapAuthenticateError {
    fn from(err: ImapAuthAnonymousError) -> Self {
        Self::Anonymous(err)
    }
}

impl From<ImapAuthLoginError> for ImapAuthenticateError {
    fn from(err: ImapAuthLoginError) -> Self {
        Self::Login(err)
    }
}

impl From<ImapAuthPlainError> for ImapAuthenticateError {
    fn from(err: ImapAuthPlainError) -> Self {
        Self::Plain(err)
    }
}

impl From<ImapAuthOauthbearerError> for ImapAuthenticateError {
    fn from(err: ImapAuthOauthbearerError) -> Self {
        Self::Oauthbearer(err)
    }
}

impl From<ImapAuthXoauth2Error> for ImapAuthenticateError {
    fn from(err: ImapAuthXoauth2Error) -> Self {
        Self::Xoauth2(err)
    }
}

#[cfg(feature = "scram")]
impl From<ImapAuthScramSha256Error> for ImapAuthenticateError {
    fn from(err: ImapAuthScramSha256Error) -> Self {
        Self::ScramSha256(err)
    }
}

/// Options for [`imap_authenticate`], handed to the coroutine of the
/// mechanism.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapAuthenticateOptions {
    /// `true` selects SASL-IR (RFC 4959, the initial response inline),
    /// `false` the upload after the empty challenge.
    pub initial_request: bool,
    /// Fetch CAPABILITY after authentication when the tagged response
    /// carries no capability data.
    pub ensure_capabilities: bool,
    /// Chain an RFC 2971 ID round-trip right after authentication, as
    /// required by some providers; an empty list sends ID NIL.
    pub auto_id: Option<Vec<(IString<'static>, NString<'static>)>>,
    /// Lowest SCRAM iteration count to accept, `None` for io-sasl's default.
    pub scram_min_iterations: Option<u32>,
    /// Highest SCRAM iteration count to accept, `None` for io-sasl's default.
    pub scram_max_iterations: Option<u32>,
}

/// Runs `AUTHENTICATE` with the mechanism `sasl` names, returning the
/// capabilities observed.
///
/// A mechanism this crate does not frame fails with
/// [`ImapAuthenticateError::UnsupportedMechanism`] before anything is
/// written. SCRAM credentials with an empty client nonce get one drawn
/// from the host's random bytes before anything is written; every other
/// mechanism asks none.
pub async fn imap_authenticate<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sasl: Sasl,
    opts: ImapAuthenticateOptions,
) -> Result<Vec<Capability<'static>>, ImapAuthenticateError> {
    #[cfg_attr(not(feature = "scram"), allow(unused_variables))]
    let ImapAuthenticateOptions {
        initial_request,
        ensure_capabilities,
        auto_id,
        scram_min_iterations,
        scram_max_iterations,
    } = opts;

    debug!("authenticate with {}", sasl.mechanism().as_str());

    let capability = match sasl {
        Sasl::Anonymous(SaslAnonymousCreds { message }) => {
            let opts = ImapAuthAnonymousOptions {
                initial_request,
                ensure_capabilities,
                auto_id,
            };

            imap_auth_anonymous(io, handle, message.as_deref(), opts).await?
        }
        Sasl::Login(SaslLoginCreds { username, password }) => {
            let opts = ImapAuthLoginOptions {
                initial_request,
                ensure_capabilities,
                auto_id,
            };

            imap_auth_login(io, handle, &username, password.expose_secret(), opts).await?
        }
        Sasl::Plain(SaslPlainCreds {
            authzid,
            authcid,
            passwd,
        }) => {
            let opts = ImapAuthPlainOptions {
                initial_request,
                ensure_capabilities,
                auto_id,
            };

            let authzid = authzid.as_deref();
            let passwd = passwd.expose_secret();
            imap_auth_plain(io, handle, authzid, &authcid, passwd, opts).await?
        }
        Sasl::Oauthbearer(SaslOauthbearerCreds {
            username,
            host,
            port,
            token,
        }) => {
            let opts = ImapAuthOauthbearerOptions {
                initial_request,
                ensure_capabilities,
                auto_id,
            };

            let token = token.expose_secret();
            imap_auth_oauthbearer(io, handle, &username, &host, port, token, opts).await?
        }
        Sasl::Xoauth2(SaslXoauth2Creds { username, token }) => {
            let opts = ImapAuthXoauth2Options {
                initial_request,
                ensure_capabilities,
                auto_id,
            };

            imap_auth_xoauth2(io, handle, &username, token.expose_secret(), opts).await?
        }
        #[cfg(feature = "scram")]
        Sasl::ScramSha256(creds) => {
            let opts = ImapAuthScramSha256Options {
                initial_request,
                ensure_capabilities,
                auto_id,
                scram: SaslScramOptions {
                    min_iterations: scram_min_iterations,
                    max_iterations: scram_max_iterations,
                },
            };

            imap_auth_scram_sha256(io, handle, creds, opts).await?
        }
        sasl => {
            let mechanism = sasl.mechanism();
            return Err(ImapAuthenticateError::UnsupportedMechanism(mechanism));
        }
    };

    Ok(capability)
}
