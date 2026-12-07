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
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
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
//!             ImapYield::Net(NetYield::Write((_, bytes))) => {
//!                 stream.write_all(&bytes).unwrap();
//!                 answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
//!             }
//!             ImapYield::Net(NetYield::Read((handle, _))) => {
//!                 let n =
//!                     stream.read(answer.spare(handle).unwrap()).unwrap();
//!                 answer.filled(handle, n);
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

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        sasl::auth_plain::*,
        send::ImapCommandFailure,
    };

    fn plain(
        password: &str,
        opts: ImapAuthPlainOptions,
        steps: &[Step<'_>],
    ) -> Result<Vec<Capability<'static>>, ImapAuthPlainError> {
        let auth = imap_auth_plain(Io::<Imap>::new(), HANDLE, None, "alice", password, opts);
        script(auth, steps)
    }

    fn ir() -> ImapAuthPlainOptions {
        ImapAuthPlainOptions {
            initial_request: true,
            ..Default::default()
        }
    }

    /// The base64 of `\0alice\0secret`.
    const IR: &[u8] = b"A1 AUTHENTICATE PLAIN AGFsaWNlAHNlY3JldA==\r\n";

    #[test]
    fn ir_success_returns_ok() {
        let steps = [Write(IR), Read(b"A1 OK AUTHENTICATE completed\r\n")];
        plain("secret", ir(), &steps).unwrap();
    }

    /// The base64 of `\0alice\0secret`, the soft hyphen gone.
    #[test]
    fn ir_password_goes_out_prepared() {
        let steps = [Write(IR), Read(b"A1 OK AUTHENTICATE completed\r\n")];
        plain("sec\u{ad}ret", ir(), &steps).unwrap();
    }

    /// The AUTHENTICATE reply is not read as the tag of the CAPABILITY
    /// command chained after it.
    #[test]
    fn ir_success_without_capability_fetches_capability() {
        let opts = ImapAuthPlainOptions {
            ensure_capabilities: true,
            ..ir()
        };
        let steps = [
            Write(IR),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
            Write(b"A2 CAPABILITY\r\n"),
            Read(b"* CAPABILITY IMAP4REV1\r\nA2 OK done\r\n"),
        ];
        let capability = plain("secret", opts, &steps).unwrap();

        assert_eq!([Capability::Imap4Rev1], *capability);
    }

    #[test]
    fn ir_invalid_credentials_returns_no_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE PLAIN AGFsaWNlAHdyb25n\r\n"),
            Read(b"A1 NO authentication failed\r\n"),
        ];
        let err = plain("wrong", ir(), &steps).unwrap_err();

        let ImapAuthPlainError::Command(ImapCommandError {
            command: "AUTHENTICATE PLAIN",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "authentication failed");
    }

    #[test]
    fn ir_tagged_bad_returns_bad_error() {
        let steps = [Write(IR), Read(b"A1 BAD AUTHENTICATE not enabled\r\n")];
        let err = plain("secret", ir(), &steps).unwrap_err();

        let ImapAuthPlainError::Command(ImapCommandError {
            command: "AUTHENTICATE PLAIN",
            failure: ImapCommandFailure::Bad(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "AUTHENTICATE not enabled");
    }

    /// A challenge, which PLAIN has nothing left to answer once its
    /// credentials went inline. The refusal is the mechanism's, this
    /// crate having no way to know how many messages a mechanism
    /// exchanges.
    #[test]
    fn ir_extra_challenge_returns_mechanism_error() {
        let steps = [
            Write(IR),
            Read(b"+ \r\n"),
            Write(b"*\r\n"),
            Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
        ];
        let err = plain("secret", ir(), &steps).unwrap_err();

        let ImapAuthPlainError::Mechanism(SaslPlainError::UnexpectedChallenge) = err else {
            panic!("expected ImapAuthPlainError::Mechanism, got {err:?}");
        };
    }

    /// The cancellation left unanswered still fails with the error of
    /// the mechanism.
    #[test]
    fn ir_extra_challenge_unanswered_returns_mechanism_error() {
        let steps = [Write(IR), Read(b"+ \r\n"), Write(b"*\r\n"), Read(b"")];
        let err = plain("secret", ir(), &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapAuthPlainError::Mechanism(SaslPlainError::UnexpectedChallenge)
        ));
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let steps = [
            Write(b"A1 AUTHENTICATE PLAIN\r\n"),
            Read(b"+ \r\n"),
            Write(b"AGFsaWNlAHNlY3JldA==\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        plain("secret", Default::default(), &steps).unwrap();
    }

    #[test]
    fn non_ir_invalid_credentials_returns_no_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE PLAIN\r\n"),
            Read(b"+ \r\n"),
            Write(b"AGFsaWNlAHdyb25n\r\n"),
            Read(b"A1 NO authentication failed\r\n"),
        ];
        let err = plain("wrong", Default::default(), &steps).unwrap_err();

        let ImapAuthPlainError::Command(ImapCommandError {
            command: "AUTHENTICATE PLAIN",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "authentication failed");
    }

    /// Nothing was inlined, so a server finishing here never asked for
    /// what it claims to have authenticated.
    #[test]
    fn non_ir_tagged_ok_before_credentials_returns_unexpected_ok_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE PLAIN\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        let err = plain("secret", Default::default(), &steps).unwrap_err();

        assert!(matches!(err, ImapAuthPlainError::UnexpectedOk));
    }
}
