//! # LOGIN mechanism
//!
//! IMAP SASL LOGIN coroutine (legacy two-prompt mechanism, pre-IETF);
//! supports both the non-IR and SASL-IR (RFC 4959) flows.
//!
//! The mechanism itself lives in io-sasl: this coroutine holds the IMAP
//! half of the exchange, the `AUTHENTICATE LOGIN` command, the
//! continuation requests, the tagged response and the post-auth
//! follow-ups, and asks [`SaslLogin`] what to put in each response. So
//! the two prompts, their order and the refusal of a third one are the
//! mechanism's business, and nothing here knows LOGIN sends a username
//! before a password.
//!
//! Background: <https://datatracker.ietf.org/doc/html/draft-murchison-sasl-login>
//! SASL-IR: <https://www.rfc-editor.org/rfc/rfc4959>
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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     sasl::auth_login::{ImapAuthLoginOptions, imap_auth_login},
//!     tag::ImapTags,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = ImapTags::default();
//!
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_auth_login(
//!     io,
//!     Handle(0),
//!     "alice",
//!     "secret",
//!     ImapAuthLoginOptions::default()
//! ));
//! let buffer = ReadBuffer::new(4096, 1024 * 1024);
//! let mut pump = Pump::<Imap, _, _>::new(coroutine, buffer);
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded {
//!             request,
//!             mut answer,
//!         } => match request {
//!             ImapYield::Tag(()) => {
//!                 answer.reply(ImapOutput::Tag(tags.generate()))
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
//!                 "the command only asks tags, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap());
//! ```

use core::{error::Error, fmt};

use alloc::{string::ToString, vec::Vec};

use imap_codec::imap_types::{
    auth::AuthMechanism,
    core::{IString, NString},
    response::Capability,
};
use io_free::{io::Io, net::Handle};
use io_sasl::login::{SaslLogin, SaslLoginCreds, SaslLoginError};
use secrecy::SecretString;

use crate::{
    coroutine::ImapIo,
    rfc3501::capability::ImapCapabilityGetError,
    sasl::exchange::{ImapAuthFailure, ImapAuthPolicy, imap_authenticate},
    send::{ImapCommandError, ImapStatusError},
};

/// Failure causes during the SASL LOGIN flow.
#[derive(Clone, Debug)]
pub enum ImapAuthLoginError {
    /// The AUTHENTICATE command failed: a NO refuses the credentials,
    /// a BAD the command.
    Command(ImapCommandError),
    /// The server never sent the expected continuation request.
    ExpectedContinuationRequest,
    /// The server returned OK before the mechanism could complete.
    UnexpectedOk,
    /// The mechanism refused the exchange.
    ///
    /// A challenge arriving once LOGIN has nothing left to say lands
    /// here rather than in a framing error of this crate's, only the
    /// mechanism knowing how many prompts it answers.
    Mechanism(SaslLoginError),
    /// The follow-up CAPABILITY command failed.
    Capability(ImapCapabilityGetError),
    /// The follow-up ID command failed.
    ServerId(ImapCommandError),
}

impl ImapAuthLoginError {
    /// The status of the NO or BAD that refused the AUTHENTICATE.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Command(err) => err.status(),
            Self::ExpectedContinuationRequest
            | Self::UnexpectedOk
            | Self::Mechanism(_)
            | Self::Capability(_)
            | Self::ServerId(_) => None,
        }
    }

    /// Whether the server closed the session with BYE.
    pub(crate) fn is_bye(&self) -> bool {
        match self {
            Self::Command(err) => err.is_bye(),
            Self::ExpectedContinuationRequest
            | Self::UnexpectedOk
            | Self::Mechanism(_)
            | Self::Capability(_)
            | Self::ServerId(_) => false,
        }
    }
}

impl fmt::Display for ImapAuthLoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::ExpectedContinuationRequest => f.write_str("IMAP AUTHENTICATE LOGIN failed: server did not send the expected continuation request"),
            Self::UnexpectedOk => f.write_str("IMAP AUTHENTICATE LOGIN failed: server returned OK before the mechanism could complete"),
            Self::Mechanism(_) => f.write_str("IMAP AUTHENTICATE LOGIN failed"),
            Self::Capability(err) => fmt::Display::fmt(err, f),
            Self::ServerId(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for ImapAuthLoginError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::Mechanism(err) => Some(err),
            Self::Capability(err) => err.source(),
            Self::ServerId(err) => err.source(),
            _ => None,
        }
    }
}

impl From<SaslLoginError> for ImapAuthLoginError {
    fn from(err: SaslLoginError) -> Self {
        Self::Mechanism(err)
    }
}

impl From<ImapCommandError> for ImapAuthLoginError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

impl From<ImapCapabilityGetError> for ImapAuthLoginError {
    fn from(err: ImapCapabilityGetError) -> Self {
        Self::Capability(err)
    }
}

impl ImapAuthFailure<SaslLogin> for ImapAuthLoginError {
    const COMMAND: &'static str = "AUTHENTICATE LOGIN";

    fn server_id(err: ImapCommandError) -> Self {
        Self::ServerId(err)
    }

    fn expected_continuation() -> Self {
        Self::ExpectedContinuationRequest
    }

    fn completes_inline() -> bool {
        false
    }

    fn unexpected_ok() -> Self {
        Self::UnexpectedOk
    }
}

/// Options for [`imap_auth_login`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapAuthLoginOptions {
    /// `true` selects SASL-IR (RFC 4959, inline username);
    /// `false` selects the non-IR two-prompt flow.
    pub initial_request: bool,
    /// Fetch CAPABILITY after authentication when the tagged response
    /// carries no capability data. Defaults to `false`.
    pub ensure_capabilities: bool,
    /// Chain an RFC 2971 ID round-trip right after authentication, as
    /// required by some providers.
    ///
    /// Defaults to `None` (no ID); an empty list sends ID NIL.
    pub auto_id: Option<Vec<(IString<'static>, NString<'static>)>>,
}

/// Authenticates `user` with `password` through `AUTHENTICATE LOGIN`,
/// returning the capabilities observed.
///
/// The user name answers the first prompt, or travels inline with the
/// command (SASL-IR), and the password answers the next prompt.
pub async fn imap_auth_login<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    user: &str,
    password: &str,
    opts: ImapAuthLoginOptions,
) -> Result<Vec<Capability<'static>>, ImapAuthLoginError> {
    let mechanism = SaslLogin::new(SaslLoginCreds {
        username: user.to_string(),
        password: SecretString::from(password),
    });

    let policy = ImapAuthPolicy {
        initial_request: opts.initial_request,
        ensure_capabilities: opts.ensure_capabilities,
        auto_id: opts.auto_id,
    };

    imap_authenticate(io, handle, AuthMechanism::Login, mechanism, policy).await
}
