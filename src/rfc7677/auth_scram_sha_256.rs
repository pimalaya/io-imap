//! # SCRAM-SHA-256
//!
//! IMAP SASL SCRAM-SHA-256 coroutine; supports both the non-IR and
//! SASL-IR (RFC 4959) flows.
//!
//! The mechanism itself lives in io-sasl: this coroutine holds the IMAP
//! half of the exchange, the `AUTHENTICATE SCRAM-SHA-256` command, the
//! continuation requests, the tagged response and the post-auth
//! follow-ups, and asks [`SaslScramSha256`] what to put in each
//! response. The salted password, the client proof and the
//! verification of the server signature are the mechanism's, and so is
//! the refusal of an exchange that ends before that verification ran.
//!
//! The client nonce travels with the credentials; left empty, the
//! coroutine draws one from the host's random bytes (io-free's
//! [`RandomBytes`]) before anything is written.
//!
//! SCRAM: <https://www.rfc-editor.org/rfc/rfc5802>
//! SCRAM-SHA-256: <https://www.rfc-editor.org/rfc/rfc7677>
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
//!     rfc7677::auth_scram_sha_256::{
//!         ImapAuthScramSha256Options, imap_auth_scram_sha256,
//!     },
//!     tag::ImapTags,
//! };
//! use io_sasl::{
//!     rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = ImapTags::default();
//!
//! let creds = SaslScramCreds {
//!     username: "alice".into(),
//!     password: "secret".to_string().into(),
//!     nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
//!     channel_binding: SaslGs2ChannelBinding::Unsupported,
//! };
//!
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_auth_scram_sha256(
//!     io,
//!     Handle(0),
//!     creds,
//!     ImapAuthScramSha256Options::default()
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
//!
//! [`RandomBytes`]: io_free::random::RandomBytes

use core::{error::Error, fmt};

use alloc::vec::Vec;

use base64_codec::codec::Base64Codec;
use imap_codec::imap_types::{
    auth::AuthMechanism,
    core::{IString, NString},
    response::Capability,
};
use io_free::{io::Io, net::Handle, random::RandomError};
use io_sasl::{
    coroutine::SaslCoroutine,
    mechanism::SaslMechanism,
    rfc5802::{SaslScramCreds, SaslScramError, SaslScramOptions},
    rfc7677::scram_sha_256::SaslScramSha256,
};

use crate::{
    coroutine::ImapAuthenticateIo,
    rfc3501::capability::ImapCapabilityGetError,
    sasl::exchange::{ImapAuthFailure, ImapAuthPolicy, imap_authenticate},
    send::{ImapCommandError, ImapStatusError},
};

/// The random bytes a client nonce left empty is drawn from: 144 bits,
/// 24 characters once in base64.
const NONCE_LEN: usize = 18;

/// Failure causes during the SASL SCRAM-SHA-256 flow.
#[derive(Clone, Debug)]
pub enum ImapAuthScramSha256Error {
    /// The AUTHENTICATE command failed: a NO refuses the credentials,
    /// a BAD the command.
    Command(ImapCommandError),
    /// The client nonce left empty could not be drawn: the host's random
    /// bytes failed, before anything was written.
    Random(RandomError),
    /// The server never sent the expected continuation request.
    ExpectedContinuationRequest,
    /// The server returned OK before the mechanism could complete.
    UnexpectedOk,
    /// The mechanism refused the exchange.
    ///
    /// Every RFC 5802 failure lands here: a malformed server message, a
    /// server nonce that does not extend the client one, an error the
    /// server reported in place of its proof, a signature that does not
    /// match, and an exchange ending before that signature was checked
    /// at all.
    Mechanism(SaslScramError),
    /// The follow-up CAPABILITY command failed.
    Capability(ImapCapabilityGetError),
    /// The follow-up ID command failed.
    ServerId(ImapCommandError),
}

impl ImapAuthScramSha256Error {
    /// The status of the NO or BAD that refused the AUTHENTICATE.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Command(err) => err.status(),
            Self::Random(_)
            | Self::ExpectedContinuationRequest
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
            Self::Random(_)
            | Self::ExpectedContinuationRequest
            | Self::UnexpectedOk
            | Self::Mechanism(_)
            | Self::Capability(_)
            | Self::ServerId(_) => false,
        }
    }
}

impl fmt::Display for ImapAuthScramSha256Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::Random(_) => f.write_str("IMAP AUTHENTICATE SCRAM-SHA-256 failed: client nonce not drawn"),
            Self::ExpectedContinuationRequest => f.write_str("IMAP AUTHENTICATE SCRAM-SHA-256 failed: server did not send the expected continuation request"),
            Self::UnexpectedOk => f.write_str("IMAP AUTHENTICATE SCRAM-SHA-256 failed: server returned OK before the mechanism could complete"),
            Self::Mechanism(_) => f.write_str("IMAP AUTHENTICATE SCRAM-SHA-256 failed"),
            Self::Capability(err) => fmt::Display::fmt(err, f),
            Self::ServerId(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for ImapAuthScramSha256Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::Random(err) => Some(err),
            Self::Mechanism(err) => Some(err),
            Self::Capability(err) => err.source(),
            Self::ServerId(err) => err.source(),
            _ => None,
        }
    }
}

impl From<RandomError> for ImapAuthScramSha256Error {
    fn from(err: RandomError) -> Self {
        Self::Random(err)
    }
}

impl From<SaslScramError> for ImapAuthScramSha256Error {
    fn from(err: SaslScramError) -> Self {
        Self::Mechanism(err)
    }
}

impl From<ImapCommandError> for ImapAuthScramSha256Error {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

impl From<ImapCapabilityGetError> for ImapAuthScramSha256Error {
    fn from(err: ImapCapabilityGetError) -> Self {
        Self::Capability(err)
    }
}

impl ImapAuthFailure<SaslScramSha256> for ImapAuthScramSha256Error {
    const COMMAND: &'static str = "AUTHENTICATE SCRAM-SHA-256";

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

/// Options for [`imap_auth_scram_sha256`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapAuthScramSha256Options {
    /// `true` selects SASL-IR (RFC 4959, inline client-first-message);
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
    /// The bounds on the iteration count the server may announce.
    ///
    /// Defaults to those of io-sasl, 4096 to five million.
    pub scram: SaslScramOptions,
}

/// Authenticates with `creds` through `AUTHENTICATE SCRAM-SHA-256`,
/// returning the capabilities observed.
///
/// The credentials carry the client nonce, which must be printable ASCII
/// without commas and which RFC 5802 wants unpredictable. One left empty
/// is drawn before anything is written: 18 random bytes asked of the
/// host, in base64, a failure being `Random`. One given is sent
/// untouched, which keeps the exchange testable; shorter than 18 bytes or
/// outside that alphabet, it fails with `InvalidNonce` before anything is
/// written.
///
/// They also carry the channel binding, which decides whether the
/// exchange announces `SCRAM-SHA-256` or `SCRAM-SHA-256-PLUS`. This crate
/// never asks a TLS session what it exported, so a caller wanting a bound
/// exchange extracts the material itself.
///
/// Depending on `opts.initial_request`, the client-first-message goes
/// inline with the AUTHENTICATE command (SASL-IR) or is uploaded after
/// the server challenge.
pub async fn imap_auth_scram_sha256<V: ImapAuthenticateIo>(
    io: Io<V>,
    handle: Handle,
    mut creds: SaslScramCreds,
    opts: ImapAuthScramSha256Options,
) -> Result<Vec<Capability<'static>>, ImapAuthScramSha256Error> {
    if creds.nonce.is_empty() {
        let random = io.random_bytes(NONCE_LEN).await?;
        Base64Codec::default().encode_vec(&random, &mut creds.nonce);
    }

    let mechanism = SaslScramSha256::new(creds, opts.scram);

    let name = match mechanism.mechanism() {
        SaslMechanism::ScramSha256Plus => AuthMechanism::ScramSha256Plus,
        _ => AuthMechanism::ScramSha256,
    };

    let policy = ImapAuthPolicy {
        initial_request: opts.initial_request,
        ensure_capabilities: opts.ensure_capabilities,
        auto_id: opts.auto_id,
    };

    imap_authenticate(io, handle, name, mechanism, policy).await
}
