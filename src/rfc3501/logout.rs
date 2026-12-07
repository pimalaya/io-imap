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

use alloc::boxed::Box;

use imap_codec::imap_types::{command::CommandBody, response::StatusKind};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapCommandError, ImapCommandFailure, ImapStatusError, imap_send},
};

/// Failure causes during the IMAP LOGOUT flow.
#[derive(Clone, Debug)]
pub enum ImapLogoutError {
    /// The command failed.
    Command(ImapCommandError),
    /// The server completed LOGOUT without the mandatory untagged BYE.
    MissingBye,
}

impl fmt::Display for ImapLogoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::MissingBye => {
                f.write_str("IMAP LOGOUT failed: server did not send the expected BYE")
            }
        }
    }
}

impl Error for ImapLogoutError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::MissingBye => None,
        }
    }
}

impl From<ImapCommandError> for ImapLogoutError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

impl ImapLogoutError {
    /// The status of the NO or BAD that refused the command.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Command(err) => err.status(),
            Self::MissingBye => None,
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

    let failed = |failure| ImapCommandError {
        command: "LOGOUT",
        failure,
    };

    let sent = imap_send(io, handle, body).await;
    let out = sent.map_err(|err| failed(ImapCommandFailure::Send(err)))?;

    if out.bye.is_none() {
        return Err(ImapLogoutError::MissingBye);
    }

    let Some(tagged) = out.tagged else {
        return Ok(());
    };

    let failure = match tagged.body.kind {
        StatusKind::Ok => return Ok(()),
        StatusKind::No => ImapCommandFailure::No(Box::new(tagged.body.into())),
        StatusKind::Bad => ImapCommandFailure::Bad(Box::new(tagged.body.into())),
    };

    Err(failed(failure).into())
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
        send::ImapSendError,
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

        let ImapLogoutError::Command(ImapCommandError {
            command: "LOGOUT",
            failure: ImapCommandFailure::Bad(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "LOGOUT not allowed");
    }

    /// Without a BYE, the end of the stream fails the exchange.
    #[test]
    fn eof_before_bye_returns_eof_error() {
        let err = logout(&[Write(b"A1 LOGOUT\r\n"), Read(b"")]).unwrap_err();

        assert!(matches!(
            err,
            ImapLogoutError::Command(ImapCommandError {
                command: "LOGOUT",
                failure: ImapCommandFailure::Send(ImapSendError::Eof)
            })
        ));
    }
}
