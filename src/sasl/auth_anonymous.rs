//! IMAP SASL ANONYMOUS coroutine; supports both the non-IR and SASL-IR
//! (RFC 4959) flows.
//!
//! The mechanism itself lives in io-sasl: this coroutine holds the IMAP
//! half of the exchange, the `AUTHENTICATE ANONYMOUS` command, the
//! continuation request, the tagged response and the post-auth
//! follow-ups, and asks [`SaslAnonymous`] what to put in each response.
//! So the trace token, and the refusal of a challenge once it has been
//! sent, are the mechanism's business.
//!
//! ANONYMOUS: <https://www.rfc-editor.org/rfc/rfc4505>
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
//!     sasl::auth_anonymous::{
//!         ImapAuthAnonymousOptions, imap_auth_anonymous,
//!     },
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_auth_anonymous(
//!     io,
//!     Handle(0),
//!     Some("trace"),
//!     ImapAuthAnonymousOptions::default()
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

use alloc::{string::ToString, vec::Vec};

use imap_codec::imap_types::{
    auth::AuthMechanism,
    core::{IString, NString},
    response::Capability,
};
use io_free::{io::Io, net::Handle};
use io_sasl::rfc4505::anonymous::{SaslAnonymous, SaslAnonymousCreds, SaslAnonymousError};

use crate::{
    coroutine::ImapIo,
    rfc3501::capability::ImapCapabilityGetError,
    sasl::exchange::{ImapAuthFailure, ImapAuthPolicy, imap_authenticate},
    send::{ImapCommandError, ImapStatusError},
};

/// Failure causes during the SASL ANONYMOUS flow.
#[derive(Clone, Debug)]
pub enum ImapAuthAnonymousError {
    /// The AUTHENTICATE command failed: a NO refuses the credentials,
    /// a BAD the command.
    Command(ImapCommandError),
    /// The server never sent the expected continuation request.
    ExpectedContinuationRequest,
    /// The server returned OK before the mechanism could complete.
    UnexpectedOk,
    /// The mechanism refused the exchange.
    ///
    /// A challenge arriving once ANONYMOUS has sent its trace token
    /// lands here rather than in a framing error of this crate's, only
    /// the mechanism knowing how many messages it exchanges.
    Mechanism(SaslAnonymousError),
    /// The follow-up CAPABILITY command failed.
    Capability(ImapCapabilityGetError),
    /// The follow-up ID command failed.
    ServerId(ImapCommandError),
}

impl fmt::Display for ImapAuthAnonymousError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::ExpectedContinuationRequest => f.write_str("IMAP AUTHENTICATE ANONYMOUS failed: server did not send the expected continuation request"),
            Self::UnexpectedOk => f.write_str("IMAP AUTHENTICATE ANONYMOUS failed: server returned OK before the mechanism could complete"),
            Self::Mechanism(_) => f.write_str("IMAP AUTHENTICATE ANONYMOUS failed"),
            Self::Capability(err) => fmt::Display::fmt(err, f),
            Self::ServerId(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for ImapAuthAnonymousError {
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

impl From<SaslAnonymousError> for ImapAuthAnonymousError {
    fn from(err: SaslAnonymousError) -> Self {
        Self::Mechanism(err)
    }
}

impl From<ImapCommandError> for ImapAuthAnonymousError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

impl From<ImapCapabilityGetError> for ImapAuthAnonymousError {
    fn from(err: ImapCapabilityGetError) -> Self {
        Self::Capability(err)
    }
}

impl ImapAuthAnonymousError {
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

impl ImapAuthFailure<SaslAnonymous> for ImapAuthAnonymousError {
    const COMMAND: &'static str = "AUTHENTICATE ANONYMOUS";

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

/// Options for [`imap_auth_anonymous`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapAuthAnonymousOptions {
    /// `true` selects SASL-IR (RFC 4959, inline trace message);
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

/// Authenticates through `AUTHENTICATE ANONYMOUS` with the optional trace
/// `message`, returning the capabilities observed.
///
/// The trace message travels in cleartext for server-side logging; do
/// not put credentials in it.
pub async fn imap_auth_anonymous<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    message: Option<&str>,
    opts: ImapAuthAnonymousOptions,
) -> Result<Vec<Capability<'static>>, ImapAuthAnonymousError> {
    let mechanism = SaslAnonymous::new(SaslAnonymousCreds {
        message: message.map(ToString::to_string),
    });

    let policy = ImapAuthPolicy {
        initial_request: opts.initial_request,
        ensure_capabilities: opts.ensure_capabilities,
        auto_id: opts.auto_id,
    };

    let name = AuthMechanism::try_from("ANONYMOUS").expect("valid mechanism name");
    imap_authenticate(io, handle, name, mechanism, policy).await
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        sasl::auth_anonymous::*,
        send::ImapCommandFailure,
    };

    fn anonymous(
        message: Option<&str>,
        initial_request: bool,
        steps: &[Step<'_>],
    ) -> Result<Vec<Capability<'static>>, ImapAuthAnonymousError> {
        let opts = ImapAuthAnonymousOptions {
            initial_request,
            ..Default::default()
        };
        script(
            imap_auth_anonymous(Io::<Imap>::new(), HANDLE, message, opts),
            steps,
        )
    }

    /// The base64 of `trace@example.org`.
    const TRACE: &[u8] = b"dHJhY2VAZXhhbXBsZS5vcmc=";

    #[test]
    fn ir_success_returns_ok() {
        let steps = [
            Write(&[b"A1 AUTHENTICATE ANONYMOUS ", TRACE, b"\r\n"].concat()),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        anonymous(Some("trace@example.org"), true, &steps).unwrap();
    }

    #[test]
    fn ir_rejected_returns_no_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE ANONYMOUS =\r\n"),
            Read(b"A1 NO anonymous access disabled\r\n"),
        ];
        let err = anonymous(None, true, &steps).unwrap_err();

        let ImapAuthAnonymousError::Command(ImapCommandError {
            command: "AUTHENTICATE ANONYMOUS",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "anonymous access disabled");
    }

    #[test]
    fn ir_tagged_bad_returns_bad_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE ANONYMOUS =\r\n"),
            Read(b"A1 BAD AUTHENTICATE not enabled\r\n"),
        ];
        let err = anonymous(None, true, &steps).unwrap_err();

        let ImapAuthAnonymousError::Command(ImapCommandError {
            command: "AUTHENTICATE ANONYMOUS",
            failure: ImapCommandFailure::Bad(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "AUTHENTICATE not enabled");
    }

    /// A challenge, which ANONYMOUS has nothing left to answer once its
    /// trace token went inline. The refusal is the mechanism's, this
    /// crate having no way to know how many messages a mechanism
    /// exchanges.
    #[test]
    fn ir_extra_challenge_returns_mechanism_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE ANONYMOUS =\r\n"),
            Read(b"+ \r\n"),
            Write(b"*\r\n"),
            Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
        ];
        let err = anonymous(None, true, &steps).unwrap_err();

        let ImapAuthAnonymousError::Mechanism(SaslAnonymousError::UnexpectedChallenge) = err else {
            panic!("expected ImapAuthAnonymousError::Mechanism, got {err:?}");
        };
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let steps = [
            Write(b"A1 AUTHENTICATE ANONYMOUS\r\n"),
            Read(b"+ \r\n"),
            Write(b"\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        anonymous(None, false, &steps).unwrap();
    }

    #[test]
    fn non_ir_rejected_returns_no_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE ANONYMOUS\r\n"),
            Read(b"+ \r\n"),
            Write(&[TRACE, b"\r\n"].concat()),
            Read(b"A1 NO anonymous access disabled\r\n"),
        ];
        let err = anonymous(Some("trace@example.org"), false, &steps).unwrap_err();

        let ImapAuthAnonymousError::Command(ImapCommandError {
            command: "AUTHENTICATE ANONYMOUS",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "anonymous access disabled");
    }
}
