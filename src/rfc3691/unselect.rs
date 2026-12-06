//! IMAP UNSELECT coroutine: like CLOSE but without expunging \Deleted.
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
//!     rfc3691::unselect::imap_mailbox_unselect,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let coroutine =
//!     pin!(imap_mailbox_unselect(Io::<Imap>::new(), Handle(0)));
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
//!                 "UNSELECT only asks tags, reads and writes"
//!             ),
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

/// Failure causes during the IMAP UNSELECT flow.
#[derive(Clone, Debug)]
pub enum ImapMailboxUnselectError {
    /// The server rejected the UNSELECT command with a NO response.
    No(ImapStatusError),
    /// The server rejected the UNSELECT command with a BAD response.
    Bad(ImapStatusError),
    /// The server closed the connection with a BYE response.
    Bye(String),
    /// The server never answered with a tagged response.
    MissingTagged,
    /// The underlying exchange failed.
    Send(ImapSendError),
}

impl fmt::Display for ImapMailboxUnselectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP UNSELECT failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP UNSELECT failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP UNSELECT failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP UNSELECT failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP UNSELECT failed"),
        }
    }
}

impl Error for ImapMailboxUnselectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMailboxUnselectError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMailboxUnselectError);

/// Unselects the selected mailbox with `UNSELECT`, without expunging its
/// `\Deleted` messages.
pub async fn imap_mailbox_unselect<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<(), ImapMailboxUnselectError> {
    let body = CommandBody::Unselect;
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
        rfc3691::unselect::*,
    };

    fn unselect(steps: &[Step<'_>]) -> Result<(), ImapMailboxUnselectError> {
        script(imap_mailbox_unselect(Io::<Imap>::new(), HANDLE), steps)
    }

    #[test]
    fn success_returns_ok() {
        let reply = b"A1 OK UNSELECT completed\r\n";
        unselect(&[Write(b"A1 UNSELECT\r\n"), Read(reply)]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO no mailbox selected\r\n";
        let err = unselect(&[Write(b"A1 UNSELECT\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxUnselectError::No(text) = err else {
            panic!("expected ImapMailboxUnselectError::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD UNSELECT not supported\r\n";
        let err = unselect(&[Write(b"A1 UNSELECT\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxUnselectError::Bad(text) = err else {
            panic!("expected ImapMailboxUnselectError::Bad, got {err:?}");
        };
        assert_eq!(text.text, "UNSELECT not supported");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = unselect(&[Write(b"A1 UNSELECT\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxUnselectError::Bye(text) = err else {
            panic!("expected ImapMailboxUnselectError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
