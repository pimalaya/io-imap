//! IMAP LOGIN coroutine; credentials travel in the clear, so the channel
//! must be TLS-protected.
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
//!     rfc3501::login::{ImapLoginOptions, imap_login},
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_login(
//!     io,
//!     Handle(0),
//!     "alice",
//!     "secret",
//!     ImapLoginOptions::default()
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
    command::CommandBody,
    core::{IString, NString},
    error::ValidationError,
    response::Capability,
    secret::Secret,
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::capability::{ImapCapabilityGetError, capability_from},
    sasl::exchange::imap_auth_done,
    send::{ImapCommandError, ImapSendBudget, ImapStatusError, imap_send_ok_with},
};

/// Failure causes during the IMAP LOGIN flow.
#[derive(Clone, Debug)]
pub enum ImapLoginError {
    /// The LOGIN command failed: a NO refuses the credentials.
    Command(ImapCommandError),
    /// The user or password failed imap-types validation: a NUL, which
    /// no IMAP string carries. Nothing was written.
    InvalidCredentials(ValidationError),
    /// The post-login CAPABILITY round-trip failed.
    Capability(ImapCapabilityGetError),
    /// The post-login ID round-trip failed.
    ServerId(ImapCommandError),
}

impl fmt::Display for ImapLoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::InvalidCredentials(_) => f.write_str("Invalid IMAP LOGIN credentials"),
            Self::Capability(err) => fmt::Display::fmt(err, f),
            Self::ServerId(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for ImapLoginError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::InvalidCredentials(err) => Some(err),
            Self::Capability(err) => err.source(),
            Self::ServerId(err) => err.source(),
        }
    }
}

impl From<ImapCommandError> for ImapLoginError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

impl From<ImapCapabilityGetError> for ImapLoginError {
    fn from(err: ImapCapabilityGetError) -> Self {
        Self::Capability(err)
    }
}

impl ImapLoginError {
    /// The status of the NO or BAD that refused the LOGIN.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Command(err) => err.status(),
            Self::InvalidCredentials(_) | Self::Capability(_) | Self::ServerId(_) => None,
        }
    }

    /// Whether the server closed the session with BYE.
    pub(crate) fn is_bye(&self) -> bool {
        match self {
            Self::Command(err) => err.is_bye(),
            Self::InvalidCredentials(_) | Self::Capability(_) | Self::ServerId(_) => false,
        }
    }
}

/// Optional post-authentication round-trips.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapLoginOptions {
    /// Fetch capabilities explicitly when the LOGIN response carries
    /// none. Defaults to skipping the extra round-trip.
    pub ensure_capabilities: bool,
    /// Send an ID command right after login with these parameters (an
    /// empty list sends `ID NIL`). Defaults to no ID round-trip.
    pub auto_id: Option<Vec<(IString<'static>, NString<'static>)>>,
}

/// Authenticates `user` with `password` through `LOGIN`, within the
/// budget of the commands sent before authentication, returning the
/// capabilities observed.
///
/// Fails before writing on a NUL, which no IMAP string carries; CR, LF
/// and 8-bit bytes go out as a literal. The command is logged by name
/// only: its arguments carry the credentials.
pub async fn imap_login<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    user: &str,
    password: &str,
    opts: ImapLoginOptions,
) -> Result<Vec<Capability<'static>>, ImapLoginError> {
    let username = user
        .try_into()
        .map_err(ImapLoginError::InvalidCredentials)?;
    let password = password
        .to_string()
        .try_into()
        .map_err(ImapLoginError::InvalidCredentials)?;

    let body = CommandBody::Login {
        username,
        password: Secret::new(password),
    };

    trace!("send IMAP command {}", body.name());

    let out = imap_send_ok_with(io, handle, body, ImapSendBudget::PRE_AUTH).await?;
    let observed = capability_from(out.code(), &out);

    let ensure = opts.ensure_capabilities;
    let server_id = ImapLoginError::ServerId;

    imap_auth_done(io, handle, observed, ensure, opts.auto_id, server_id).await
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::login::*,
        send::ImapCommandFailure,
    };

    fn login(
        password: &str,
        steps: &[Step<'_>],
    ) -> Result<Vec<Capability<'static>>, ImapLoginError> {
        let opts = ImapLoginOptions::default();
        script(
            imap_login(Io::<Imap>::new(), HANDLE, "alice", password, opts),
            steps,
        )
    }

    #[test]
    fn success_returns_ok() {
        let steps = [
            Write(b"A1 LOGIN alice secret\r\n"),
            Read(b"A1 OK LOGIN completed\r\n"),
        ];
        login("secret", &steps).unwrap();
    }

    #[test]
    fn invalid_credentials_returns_no_error() {
        let steps = [
            Write(b"A1 LOGIN alice wrong\r\n"),
            Read(b"A1 NO authentication failed\r\n"),
        ];
        let err = login("wrong", &steps).unwrap_err();

        let ImapLoginError::Command(ImapCommandError {
            command: "LOGIN",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "authentication failed");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let steps = [
            Write(b"A1 LOGIN alice secret\r\n"),
            Read(b"A1 BAD LOGIN disabled\r\n"),
        ];
        let err = login("secret", &steps).unwrap_err();

        let ImapLoginError::Command(ImapCommandError {
            command: "LOGIN",
            failure: ImapCommandFailure::Bad(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "LOGIN disabled");
    }

    #[test]
    fn success_with_capability_code_observes_capability() {
        let steps = [
            Write(b"A1 LOGIN alice secret\r\n"),
            Read(b"A1 OK [CAPABILITY IMAP4rev1 IDLE] LOGIN completed\r\n"),
        ];
        let caps = login("secret", &steps).unwrap();

        assert!(caps.iter().any(|c| matches!(c, Capability::Imap4Rev1)));
        assert!(caps.iter().any(|c| matches!(c, Capability::Idle)));
    }

    #[test]
    fn nul_in_password_fails_before_writing() {
        let err = login("bad\0password", &[]).unwrap_err();
        assert!(matches!(err, ImapLoginError::InvalidCredentials(_)));
    }

    #[test]
    fn line_break_in_password_goes_out_as_a_literal() {
        let steps = [
            Write(b"A1 LOGIN alice {10}\r\n"),
            Read(b"+ go\r\n"),
            Write(b"two\r\nlines"),
            Write(b"\r\n"),
            Read(b"A1 OK LOGIN completed\r\n"),
        ];
        login("two\r\nlines", &steps).unwrap();
    }
}
