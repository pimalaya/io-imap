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
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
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
    string::{String, ToString},
    vec::Vec,
};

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
    rfc2971::id::ImapServerIdError,
    rfc3501::capability::ImapCapabilityGetError,
    sasl::exchange::{ImapAuthFailure, ImapAuthPolicy, imap_authenticate},
    send::{ImapSendError, ImapStatusError, imap_command_error},
};

/// Failure causes during the SASL LOGIN flow.
#[derive(Clone, Debug)]
pub enum ImapAuthLoginError {
    /// The server rejected authentication with a tagged NO.
    No(ImapStatusError),
    /// The server rejected the AUTHENTICATE command with a tagged BAD.
    Bad(ImapStatusError),
    /// The server closed the connection with an untagged BYE.
    Bye(String),
    /// The server never returned the final tagged response.
    MissingTagged,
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
    /// The underlying send coroutine failed.
    Send(ImapSendError),
    /// The follow-up CAPABILITY command failed.
    Capability(ImapCapabilityGetError),
    /// The follow-up ID command failed.
    ServerId(ImapServerIdError),
}

impl fmt::Display for ImapAuthLoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP AUTHENTICATE LOGIN failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP AUTHENTICATE LOGIN failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP AUTHENTICATE LOGIN failed: BYE {text}"),
            Self::MissingTagged => f.write_str("IMAP AUTHENTICATE LOGIN failed: server did not return a tagged response"),
            Self::ExpectedContinuationRequest => f.write_str("IMAP AUTHENTICATE LOGIN failed: server did not send the expected continuation request"),
            Self::UnexpectedOk => f.write_str("IMAP AUTHENTICATE LOGIN failed: server returned OK before the mechanism could complete"),
            Self::Mechanism(_) => f.write_str("IMAP AUTHENTICATE LOGIN failed"),
            Self::Send(_) => f.write_str("IMAP AUTHENTICATE LOGIN failed"),
            Self::Capability(err) => fmt::Display::fmt(err, f),
            Self::ServerId(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for ImapAuthLoginError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Mechanism(err) => Some(err),
            Self::Send(err) => Some(err),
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

impl From<ImapSendError> for ImapAuthLoginError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

impl From<ImapCapabilityGetError> for ImapAuthLoginError {
    fn from(err: ImapCapabilityGetError) -> Self {
        Self::Capability(err)
    }
}

impl From<ImapServerIdError> for ImapAuthLoginError {
    fn from(err: ImapServerIdError) -> Self {
        Self::ServerId(err)
    }
}

imap_command_error!(ImapAuthLoginError);

impl ImapAuthFailure<SaslLogin> for ImapAuthLoginError {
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

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        sasl::auth_login::*,
    };

    fn login(
        password: &str,
        initial_request: bool,
        steps: &[Step<'_>],
    ) -> Result<Vec<Capability<'static>>, ImapAuthLoginError> {
        let opts = ImapAuthLoginOptions {
            initial_request,
            ..Default::default()
        };
        script(
            imap_auth_login(Io::<Imap>::new(), HANDLE, "alice", password, opts),
            steps,
        )
    }

    /// `Username:` in base64.
    const USERNAME: &[u8] = b"+ VXNlcm5hbWU6\r\n";

    /// `Password:` in base64.
    const PASSWORD: &[u8] = b"+ UGFzc3dvcmQ6\r\n";

    #[test]
    fn ir_success_returns_ok() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN YWxpY2U=\r\n"),
            Read(PASSWORD),
            Write(b"c2VjcmV0\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        login("secret", true, &steps).unwrap();
    }

    #[test]
    fn ir_invalid_password_returns_no_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN YWxpY2U=\r\n"),
            Read(PASSWORD),
            Write(b"d3Jvbmc=\r\n"),
            Read(b"A1 NO authentication failed\r\n"),
        ];
        let err = login("wrong", true, &steps).unwrap_err();

        let ImapAuthLoginError::No(text) = err else {
            panic!("expected ImapAuthLoginError::No, got {err:?}");
        };
        assert_eq!(text.text, "authentication failed");
    }

    #[test]
    fn ir_tagged_bad_returns_bad_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN YWxpY2U=\r\n"),
            Read(b"A1 BAD AUTHENTICATE not enabled\r\n"),
        ];
        let err = login("secret", true, &steps).unwrap_err();

        let ImapAuthLoginError::Bad(text) = err else {
            panic!("expected ImapAuthLoginError::Bad, got {err:?}");
        };
        assert_eq!(text.text, "AUTHENTICATE not enabled");
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN\r\n"),
            Read(USERNAME),
            Write(b"YWxpY2U=\r\n"),
            Read(PASSWORD),
            Write(b"c2VjcmV0\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        login("secret", false, &steps).unwrap();
    }

    #[test]
    fn non_ir_invalid_password_returns_no_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN\r\n"),
            Read(USERNAME),
            Write(b"YWxpY2U=\r\n"),
            Read(PASSWORD),
            Write(b"d3Jvbmc=\r\n"),
            Read(b"A1 NO authentication failed\r\n"),
        ];
        let err = login("wrong", false, &steps).unwrap_err();

        let ImapAuthLoginError::No(text) = err else {
            panic!("expected ImapAuthLoginError::No, got {err:?}");
        };
        assert_eq!(text.text, "authentication failed");
    }

    /// The user name went inline, the password not yet: a server
    /// accepting now never asked for the password it claims to have
    /// checked.
    #[test]
    fn ir_ok_before_password_returns_unexpected_ok_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN YWxpY2U=\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        let err = login("secret", true, &steps).unwrap_err();

        assert!(matches!(err, ImapAuthLoginError::UnexpectedOk));
    }

    /// A third prompt, which LOGIN has nothing left to answer. The
    /// refusal is the mechanism's, this crate having no way to know how
    /// many prompts a mechanism answers.
    #[test]
    fn ir_extra_prompt_returns_mechanism_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN YWxpY2U=\r\n"),
            Read(PASSWORD),
            Write(b"c2VjcmV0\r\n"),
            Read(PASSWORD),
            Write(b"*\r\n"),
            Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
        ];
        let err = login("secret", true, &steps).unwrap_err();

        let ImapAuthLoginError::Mechanism(SaslLoginError::UnexpectedChallenge) = err else {
            panic!("expected ImapAuthLoginError::Mechanism, got {err:?}");
        };
    }
}
