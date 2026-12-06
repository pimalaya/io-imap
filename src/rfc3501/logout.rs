//! IMAP LOGOUT coroutine terminating the session.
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
//!     rfc3501::logout::imap_logout,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let coroutine = pin!(imap_logout(Io::<Imap>::new(), Handle(0)));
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
//!             _ => {
//!                 unreachable!("LOGOUT only asks tags, reads and writes")
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt};

use imap_codec::imap_types::{command::CommandBody, response::StatusKind};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapSendError, ImapStatusError, imap_send},
};

/// Failure causes during the IMAP LOGOUT flow.
#[derive(Clone, Debug)]
pub enum ImapLogoutError {
    /// The server rejected the command with a NO response.
    No(ImapStatusError),
    /// The server rejected the command with a BAD response.
    Bad(ImapStatusError),
    /// The server completed LOGOUT without the mandatory untagged BYE.
    MissingBye,
    /// The underlying send/receive exchange failed (EOF, decode, framing).
    Send(ImapSendError),
}

impl fmt::Display for ImapLogoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP LOGOUT failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP LOGOUT failed: BAD {status}"),
            Self::MissingBye => {
                f.write_str("IMAP LOGOUT failed: server did not send the expected BYE")
            }
            Self::Send(_) => f.write_str("IMAP LOGOUT failed"),
        }
    }
}

impl Error for ImapLogoutError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapLogoutError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

impl ImapLogoutError {
    /// The status of the NO or BAD that refused the command.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::No(status) | Self::Bad(status) => Some(status),
            Self::MissingBye | Self::Send(_) => None,
        }
    }
}

/// Terminates the session with `LOGOUT`.
///
/// The BYE of the server precedes the completion (RFC 3501 §6.1.3): the
/// exchange reads on past it to that completion, and a server closing the
/// stream right after its BYE has logged out as well.
pub async fn imap_logout<V: ImapIo>(io: Io<V>, handle: Handle) -> Result<(), ImapLogoutError> {
    let body = CommandBody::Logout;
    trace!("send IMAP command {body:?}");

    let out = imap_send(io, handle, body).await?;

    if out.bye.is_none() {
        return Err(ImapLogoutError::MissingBye);
    }

    let Some(tagged) = out.tagged else {
        return Ok(());
    };

    match tagged.body.kind {
        StatusKind::Ok => Ok(()),
        StatusKind::No => Err(ImapLogoutError::No(tagged.body.into())),
        StatusKind::Bad => Err(ImapLogoutError::Bad(tagged.body.into())),
    }
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::logout::*,
    };

    fn logout(steps: &[Step<'_>]) -> Result<(), ImapLogoutError> {
        script(imap_logout(Io::<Imap>::new(), HANDLE), steps)
    }

    #[test]
    fn success_returns_ok() {
        let reply = b"* BYE bye\r\nA1 OK LOGOUT completed\r\n";
        logout(&[Write(b"A1 LOGOUT\r\n"), Read(reply)]).unwrap();
    }

    #[test]
    fn bye_and_completion_in_two_reads_return_ok() {
        let steps = [
            Write(b"A1 LOGOUT\r\n"),
            Read(b"* BYE bye\r\n"),
            Read(b"A1 OK LOGOUT completed\r\n"),
        ];
        logout(&steps).unwrap();
    }

    #[test]
    fn bye_then_eof_returns_ok() {
        logout(&[Write(b"A1 LOGOUT\r\n"), Read(b"* BYE bye\r\n"), Read(b"")]).unwrap();
    }

    #[test]
    fn missing_bye_returns_missing_bye_error() {
        let reply = b"A1 OK LOGOUT completed\r\n";
        let err = logout(&[Write(b"A1 LOGOUT\r\n"), Read(reply)]).unwrap_err();

        assert!(matches!(err, ImapLogoutError::MissingBye));
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"* BYE bye\r\nA1 BAD LOGOUT not allowed\r\n";
        let err = logout(&[Write(b"A1 LOGOUT\r\n"), Read(reply)]).unwrap_err();

        let ImapLogoutError::Bad(text) = err else {
            panic!("expected ImapLogoutError::Bad, got {err:?}");
        };
        assert_eq!(text.text, "LOGOUT not allowed");
    }

    /// Without a BYE, the end of the stream fails the exchange.
    #[test]
    fn eof_before_bye_returns_eof_error() {
        let err = logout(&[Write(b"A1 LOGOUT\r\n"), Read(b"")]).unwrap_err();

        assert!(matches!(err, ImapLogoutError::Send(ImapSendError::Eof)));
    }
}
