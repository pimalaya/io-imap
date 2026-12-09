//! # PLAIN
//!
//! IMAP SASL PLAIN coroutine; supports both the non-IR and SASL-IR
//! (RFC 4959) flows.
//!
//! The mechanism itself lives in io-sasl: this coroutine holds the IMAP
//! half of the exchange, the `AUTHENTICATE PLAIN` command, the
//! continuation request, the tagged response and the post-auth
//! follow-ups, and asks [`SaslPlain`] what to put in each response. So
//! the NUL-separated triple, and the refusal of a challenge once it has
//! been sent, are the mechanism's business, and nothing here knows what
//! PLAIN puts on the wire.
//!
//! PLAIN: <https://www.rfc-editor.org/rfc/rfc4616>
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
//!     sasl::auth_plain::{ImapAuthPlainOptions, imap_auth_plain},
//!     tag::ImapTags,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = ImapTags::default();
//!
//! let opts = ImapAuthPlainOptions::default();
//! let auth = imap_auth_plain(
//!     Io::<Imap>::new(),
//!     Handle(0),
//!     None,
//!     "alice",
//!     "secret",
//!     opts,
//! );
//! let coroutine = pin!(auth);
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
//!                 "AUTHENTICATE only asks tags, reads and writes"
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
use io_sasl::rfc4616::plain::{SaslPlain, SaslPlainCreds, SaslPlainError};
use secrecy::SecretString;

use crate::{
    coroutine::ImapIo,
    rfc3501::capability::ImapCapabilityGetError,
    sasl::exchange::{ImapAuthFailure, ImapAuthPolicy, imap_authenticate},
    send::{ImapCommandError, ImapStatusError},
};

/// Failure causes during the SASL PLAIN flow.
#[derive(Clone, Debug)]
pub enum ImapAuthPlainError {
    /// The AUTHENTICATE command failed: a NO refuses the credentials,
    /// a BAD the command.
    Command(ImapCommandError),
    /// The server never sent the expected continuation request.
    ExpectedContinuationRequest,
    /// The server returned OK before the mechanism could complete.
    UnexpectedOk,
    /// The mechanism refused the exchange.
    ///
    /// A challenge arriving once PLAIN has sent its credentials lands
    /// here rather than in a framing error of this crate's, only the
    /// mechanism knowing how many messages it exchanges.
    Mechanism(SaslPlainError),
    /// The follow-up CAPABILITY command failed.
    Capability(ImapCapabilityGetError),
    /// The follow-up ID command failed.
    ServerId(ImapCommandError),
}

impl ImapAuthPlainError {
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

impl fmt::Display for ImapAuthPlainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::ExpectedContinuationRequest => f.write_str("IMAP AUTHENTICATE PLAIN failed: server did not send the expected continuation request"),
            Self::UnexpectedOk => f.write_str("IMAP AUTHENTICATE PLAIN failed: server returned OK before the mechanism could complete"),
            Self::Mechanism(_) => f.write_str("IMAP AUTHENTICATE PLAIN failed"),
            Self::Capability(err) => fmt::Display::fmt(err, f),
            Self::ServerId(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for ImapAuthPlainError {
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

impl From<SaslPlainError> for ImapAuthPlainError {
    fn from(err: SaslPlainError) -> Self {
        Self::Mechanism(err)
    }
}

impl From<ImapCommandError> for ImapAuthPlainError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

impl From<ImapCapabilityGetError> for ImapAuthPlainError {
    fn from(err: ImapCapabilityGetError) -> Self {
        Self::Capability(err)
    }
}

impl ImapAuthFailure<SaslPlain> for ImapAuthPlainError {
    const COMMAND: &'static str = "AUTHENTICATE PLAIN";

    fn server_id(err: ImapCommandError) -> Self {
        Self::ServerId(err)
    }

    fn expected_continuation() -> Self {
        Self::ExpectedContinuationRequest
    }

    fn unexpected_ok() -> Self {
        Self::UnexpectedOk
    }
}

/// Options for [`imap_auth_plain`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapAuthPlainOptions {
    /// `true` selects SASL-IR (RFC 4959, inline credentials);
    /// `false` selects the non-IR upload-after-challenge flow.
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

/// Authenticates `authcid` with `password` through `AUTHENTICATE PLAIN`,
/// returning the capabilities observed.
///
/// `authzid` is the optional RFC 4616 authorization identity; `authcid`
/// is the authentication identity (typically the username). Depending on
/// `opts.initial_request`, the credentials go inline with the
/// AUTHENTICATE command (SASL-IR) or answer the server's empty
/// challenge.
pub async fn imap_auth_plain<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    authzid: Option<&str>,
    authcid: &str,
    password: &str,
    opts: ImapAuthPlainOptions,
) -> Result<Vec<Capability<'static>>, ImapAuthPlainError> {
    let mechanism = SaslPlain::new(SaslPlainCreds {
        authzid: authzid.map(ToString::to_string),
        authcid: authcid.to_string(),
        passwd: SecretString::from(password),
    });

    let policy = ImapAuthPolicy {
        initial_request: opts.initial_request,
        ensure_capabilities: opts.ensure_capabilities,
        auto_id: opts.auto_id,
    };

    imap_authenticate(io, handle, AuthMechanism::Plain, mechanism, policy).await
}
