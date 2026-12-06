//! IMAP CLOSE coroutine: expunge \Deleted and unselect.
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
//!     rfc3501::close::imap_mailbox_close,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let coroutine = pin!(imap_mailbox_close(Io::<Imap>::new(), Handle(0)));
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
//!             _ => unreachable!("CLOSE only asks tags, reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt};

use alloc::string::String;

use imap_codec::imap_types::command::CommandBody;
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::create::imap_send_ok,
    send::{ImapSendError, ImapStatusError, imap_command_error},
};

/// Failure causes during the IMAP CLOSE flow.
#[derive(Clone, Debug)]
pub enum ImapMailboxCloseError {
    /// The server rejected the command with a NO response.
    No(ImapStatusError),
    /// The server rejected the command with a BAD response.
    Bad(ImapStatusError),
    /// The server closed the session with an untagged BYE.
    Bye(String),
    /// The exchange ended without a tagged response from the server.
    MissingTagged,
    /// The underlying send/receive exchange failed (EOF, decode, framing).
    Send(ImapSendError),
}

impl fmt::Display for ImapMailboxCloseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP CLOSE failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP CLOSE failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP CLOSE failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP CLOSE failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP CLOSE failed"),
        }
    }
}

impl Error for ImapMailboxCloseError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMailboxCloseError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMailboxCloseError);

/// Expunges the `\Deleted` messages of the selected mailbox and
/// unselects it with `CLOSE`.
pub async fn imap_mailbox_close<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<(), ImapMailboxCloseError> {
    let body = CommandBody::Close;
    trace!("send IMAP command {body:?}");

    imap_send_ok(io, handle, body).await
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::close::*,
    };

    fn close(steps: &[Step<'_>]) -> Result<(), ImapMailboxCloseError> {
        script(imap_mailbox_close(Io::<Imap>::new(), HANDLE), steps)
    }

    #[test]
    fn success_returns_ok() {
        close(&[Write(b"A1 CLOSE\r\n"), Read(b"A1 OK CLOSE completed\r\n")]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO no mailbox selected\r\n";
        let err = close(&[Write(b"A1 CLOSE\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxCloseError::No(text) = err else {
            panic!("expected ImapMailboxCloseError::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD CLOSE syntax error\r\n";
        let err = close(&[Write(b"A1 CLOSE\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxCloseError::Bad(text) = err else {
            panic!("expected ImapMailboxCloseError::Bad, got {err:?}");
        };
        assert_eq!(text.text, "CLOSE syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = close(&[Write(b"A1 CLOSE\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxCloseError::Bye(text) = err else {
            panic!("expected ImapMailboxCloseError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
