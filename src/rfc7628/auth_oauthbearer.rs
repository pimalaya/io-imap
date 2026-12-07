//! IMAP SASL OAUTHBEARER coroutine; supports both the non-IR and
//! SASL-IR (RFC 4959) flows.
//!
//! The mechanism itself lives in io-sasl: this coroutine holds the IMAP
//! half of the exchange, the `AUTHENTICATE OAUTHBEARER` command, the
//! continuation requests, the tagged response and the post-auth
//! follow-ups, and asks [`SaslOauthbearer`] what to put in each
//! response. The error dance is the mechanism's too: a challenge
//! carrying the rejection JSON is answered with the single `%x01` of
//! RFC 7628 section 3.2.3, and the JSON comes back out when the
//! exchange is declared over.
//!
//! OAUTHBEARER: <https://www.rfc-editor.org/rfc/rfc7628>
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
//!     rfc7628::auth_oauthbearer::{
//!         ImapAuthOauthbearerOptions, imap_auth_oauthbearer,
//!     },
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_auth_oauthbearer(
//!     io,
//!     Handle(0),
//!     "alice@example.org",
//!     "imap.example.org",
//!     993,
//!     "token",
//!     ImapAuthOauthbearerOptions::default()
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

use alloc::{
    boxed::Box,
    string::{String, ToString},
    vec::Vec,
};

use imap_codec::imap_types::{
    auth::AuthMechanism,
    core::{IString, NString},
    response::Capability,
};
use io_free::{io::Io, net::Handle};
use io_sasl::{
    coroutine::{SaslArg, SaslCoroutine, SaslCoroutineState},
    rfc7628::oauthbearer::{SaslOauthbearer, SaslOauthbearerCreds, SaslOauthbearerError},
};
use secrecy::SecretString;

use crate::{
    coroutine::ImapIo,
    rfc3501::capability::ImapCapabilityGetError,
    sasl::exchange::{ImapAuthFailure, ImapAuthPolicy, imap_authenticate},
    send::{ImapCommandError, ImapCommandFailure, ImapStatusError},
};

/// Failure causes during the SASL OAUTHBEARER flow.
#[derive(Clone, Debug)]
pub enum ImapAuthOauthbearerError {
    /// The AUTHENTICATE command failed: a NO refuses the credentials,
    /// a BAD the command.
    Command(ImapCommandError),
    /// The server rejected authentication with a tagged NO after
    /// returning an error payload in a challenge.
    NoWithError {
        /// The tagged NO response text.
        info: String,
        /// The error payload extracted from the challenge.
        err: String,
    },
    /// The server never sent the expected continuation request.
    ExpectedContinuationRequest,
    /// The server returned OK before the mechanism could complete.
    UnexpectedOk,
    /// The mechanism refused the exchange.
    ///
    /// A rejected token whose exchange the server ended with something
    /// other than a tagged NO lands here, carrying the JSON it sent,
    /// as does a challenge arriving out of order.
    Mechanism(SaslOauthbearerError),
    /// The follow-up CAPABILITY command failed.
    Capability(ImapCapabilityGetError),
    /// The follow-up ID command failed.
    ServerId(ImapCommandError),
}

impl fmt::Display for ImapAuthOauthbearerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::NoWithError { info, err } => write!(f, "IMAP AUTHENTICATE OAUTHBEARER failed: NO {info} ({err})"),
            Self::ExpectedContinuationRequest => f.write_str("IMAP AUTHENTICATE OAUTHBEARER failed: server did not send the expected continuation request"),
            Self::UnexpectedOk => f.write_str("IMAP AUTHENTICATE OAUTHBEARER failed: server returned OK before the mechanism could complete"),
            Self::Mechanism(_) => f.write_str("IMAP AUTHENTICATE OAUTHBEARER failed"),
            Self::Capability(err) => fmt::Display::fmt(err, f),
            Self::ServerId(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for ImapAuthOauthbearerError {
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

impl From<SaslOauthbearerError> for ImapAuthOauthbearerError {
    fn from(err: SaslOauthbearerError) -> Self {
        Self::Mechanism(err)
    }
}

impl From<ImapCommandError> for ImapAuthOauthbearerError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

impl From<ImapCapabilityGetError> for ImapAuthOauthbearerError {
    fn from(err: ImapCapabilityGetError) -> Self {
        Self::Capability(err)
    }
}

impl ImapAuthOauthbearerError {
    /// The status of the NO or BAD that refused the AUTHENTICATE.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Command(err) => err.status(),
            Self::NoWithError { .. }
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
            Self::NoWithError { .. }
            | Self::ExpectedContinuationRequest
            | Self::UnexpectedOk
            | Self::Mechanism(_)
            | Self::Capability(_)
            | Self::ServerId(_) => false,
        }
    }
}

impl ImapAuthFailure<SaslOauthbearer> for ImapAuthOauthbearerError {
    const COMMAND: &'static str = "AUTHENTICATE OAUTHBEARER";

    fn server_id(err: ImapCommandError) -> Self {
        Self::ServerId(err)
    }

    /// Turns a NO into the reason the mechanism holds, when it holds
    /// one: the JSON explaining a rejected token was sent in a
    /// challenge, and the mechanism gives it up once told the exchange
    /// is over.
    fn refused(mechanism: &mut SaslOauthbearer, status: ImapStatusError) -> Self {
        match mechanism.resume(SaslArg::Done) {
            SaslCoroutineState::Complete(Err(SaslOauthbearerError::Rejected(err))) => {
                let info = status.text;
                Self::NoWithError { info, err }
            }
            _ => Self::Command(ImapCommandError {
                command: Self::COMMAND,
                failure: ImapCommandFailure::No(Box::new(status)),
            }),
        }
    }

    fn expected_continuation() -> Self {
        Self::ExpectedContinuationRequest
    }

    fn unexpected_ok() -> Self {
        Self::UnexpectedOk
    }
}

/// Options for [`imap_auth_oauthbearer`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapAuthOauthbearerOptions {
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

/// Authenticates `user` with the OAuth 2.0 `token` through
/// `AUTHENTICATE OAUTHBEARER` (RFC 7628), returning the capabilities
/// observed. The channel must be TLS-protected.
///
/// `host` and `port` travel verbatim in the GS2 header and should match
/// the server the stream is connected to. A rejected token comes back as
/// a challenge holding a JSON error, which the mechanism acknowledges and
/// reports with the NO that follows.
pub async fn imap_auth_oauthbearer<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    user: &str,
    host: &str,
    port: u16,
    token: &str,
    opts: ImapAuthOauthbearerOptions,
) -> Result<Vec<Capability<'static>>, ImapAuthOauthbearerError> {
    let mechanism = SaslOauthbearer::new(SaslOauthbearerCreds {
        username: user.to_string(),
        host: host.to_string(),
        port,
        token: SecretString::from(token),
    });

    let policy = ImapAuthPolicy {
        initial_request: opts.initial_request,
        ensure_capabilities: opts.ensure_capabilities,
        auto_id: opts.auto_id,
    };

    imap_authenticate(io, handle, AuthMechanism::OAuthBearer, mechanism, policy).await
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc7628::auth_oauthbearer::*,
    };

    fn oauthbearer(
        token: &str,
        initial_request: bool,
        steps: &[Step<'_>],
    ) -> Result<Vec<Capability<'static>>, ImapAuthOauthbearerError> {
        let opts = ImapAuthOauthbearerOptions {
            initial_request,
            ..Default::default()
        };
        let user = "user@example.org";
        let auth = imap_auth_oauthbearer(Io::<Imap>::new(), HANDLE, user, HOST, 993, token, opts);
        script(auth, steps)
    }

    /// The server the GS2 header names.
    const HOST: &str = "imap.example.org";

    /// The initial response of `user@example.org` with `oauth-token`.
    const CREDS: &str = "bixhPXVzZXJAZXhhbXBsZS5vcmcsAWhvc3Q9aW1hcC5leGFtcGxlLm9yZwFwb3J0PTk5MwFhdXRoPUJlYXJlciBvYXV0aC10b2tlbgEB";

    /// The initial response of `user@example.org` with `expired-token`.
    const EXPIRED: &str = "bixhPXVzZXJAZXhhbXBsZS5vcmcsAWhvc3Q9aW1hcC5leGFtcGxlLm9yZwFwb3J0PTk5MwFhdXRoPUJlYXJlciBleHBpcmVkLXRva2VuAQE=";

    /// The rejection a server sends in a challenge, base64 and decoded.
    const REJECTION: (&str, &str) = (
        "eyJzdGF0dXMiOiI0MDEiLCJzY2hlbWVzIjoiQmVhcmVyIiwic2NvcGUiOiJodHRwczovL21haWwuZ29vZ2xlLmNvbS8ifQ==",
        "{\"status\":\"401\",\"schemes\":\"Bearer\",\"scope\":\"https://mail.google.com/\"}",
    );

    #[test]
    fn ir_success_returns_ok() {
        let command = format!("A1 AUTHENTICATE OAUTHBEARER {CREDS}\r\n");
        let steps = [
            Write(command.as_bytes()),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        oauthbearer("oauth-token", true, &steps).unwrap();
    }

    #[test]
    fn ir_invalid_token_returns_no_with_error() {
        let command = format!("A1 AUTHENTICATE OAUTHBEARER {EXPIRED}\r\n");
        let challenge = format!("+ {}\r\n", REJECTION.0);
        let steps = [
            Write(command.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"AQ==\r\n"),
            Read(b"A1 NO SASL authentication failed\r\n"),
        ];
        let err = oauthbearer("expired-token", true, &steps).unwrap_err();

        let ImapAuthOauthbearerError::NoWithError { info, err } = err else {
            panic!("expected ImapAuthOauthbearerError::NoWithError, got {err:?}");
        };
        assert_eq!(info, "SASL authentication failed");
        assert_eq!(err, REJECTION.1);
    }

    #[test]
    fn ir_tagged_bad_returns_bad_error() {
        let command = format!("A1 AUTHENTICATE OAUTHBEARER {CREDS}\r\n");
        let steps = [
            Write(command.as_bytes()),
            Read(b"A1 BAD AUTHENTICATE not enabled\r\n"),
        ];
        let err = oauthbearer("oauth-token", true, &steps).unwrap_err();

        let ImapAuthOauthbearerError::Command(ImapCommandError {
            command: "AUTHENTICATE OAUTHBEARER",
            failure: ImapCommandFailure::Bad(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "AUTHENTICATE not enabled");
    }

    /// A server answering the acknowledgement with OK contradicts the
    /// rejection it just sent. The mechanism read that JSON and keeps it,
    /// so the failure is reported with the reason rather than as a
    /// success.
    #[test]
    fn ir_rejected_token_acknowledged_then_ok_returns_mechanism_error() {
        let command = format!("A1 AUTHENTICATE OAUTHBEARER {EXPIRED}\r\n");
        let challenge = format!("+ {}\r\n", REJECTION.0);
        let steps = [
            Write(command.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"AQ==\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        let err = oauthbearer("expired-token", true, &steps).unwrap_err();

        let ImapAuthOauthbearerError::Mechanism(SaslOauthbearerError::Rejected(json)) = err else {
            panic!("expected ImapAuthOauthbearerError::Mechanism, got {err:?}");
        };
        assert_eq!(json, REJECTION.1);
    }

    #[test]
    fn ir_extra_challenge_returns_mechanism_error() {
        let command = format!("A1 AUTHENTICATE OAUTHBEARER {EXPIRED}\r\n");
        let challenge = format!("+ {}\r\n", REJECTION.0);
        let steps = [
            Write(command.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"AQ==\r\n"),
            Read(challenge.as_bytes()),
            Write(b"*\r\n"),
            Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
        ];
        let err = oauthbearer("expired-token", true, &steps).unwrap_err();

        let ImapAuthOauthbearerError::Mechanism(SaslOauthbearerError::UnexpectedChallenge) = err
        else {
            panic!("expected ImapAuthOauthbearerError::Mechanism, got {err:?}");
        };
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let creds = format!("{CREDS}\r\n");
        let steps = [
            Write(b"A1 AUTHENTICATE OAUTHBEARER\r\n"),
            Read(b"+ \r\n"),
            Write(creds.as_bytes()),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        oauthbearer("oauth-token", false, &steps).unwrap();
    }

    #[test]
    fn non_ir_invalid_token_returns_no_with_error() {
        let creds = format!("{EXPIRED}\r\n");
        let challenge = format!("+ {}\r\n", REJECTION.0);
        let steps = [
            Write(b"A1 AUTHENTICATE OAUTHBEARER\r\n"),
            Read(b"+ \r\n"),
            Write(creds.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"AQ==\r\n"),
            Read(b"A1 NO SASL authentication failed\r\n"),
        ];
        let err = oauthbearer("expired-token", false, &steps).unwrap_err();

        let ImapAuthOauthbearerError::NoWithError { info, err } = err else {
            panic!("expected ImapAuthOauthbearerError::NoWithError, got {err:?}");
        };
        assert_eq!(info, "SASL authentication failed");
        assert_eq!(err, REJECTION.1);
    }
}
