//! IMAP RENAME coroutine renaming a mailbox.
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
//!     rfc3501::rename::imap_mailbox_rename,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let from = "Old".try_into().unwrap();
//! let to = "New".try_into().unwrap();
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_mailbox_rename(io, Handle(0), from, to));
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
//!                 unreachable!("RENAME only asks tags, reads and writes")
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt};

use alloc::string::String;

use imap_codec::imap_types::{command::CommandBody, mailbox::Mailbox};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::{create::imap_send_ok, mailbox::encode_inplace},
    send::{ImapSendError, ImapStatusError, imap_command_error},
};

/// Failure causes during the IMAP RENAME flow.
#[derive(Clone, Debug)]
pub enum ImapMailboxRenameError {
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

impl fmt::Display for ImapMailboxRenameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP RENAME failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP RENAME failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP RENAME failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP RENAME failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP RENAME failed"),
        }
    }
}

impl Error for ImapMailboxRenameError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMailboxRenameError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMailboxRenameError);

/// Renames mailbox `from` to `to` with `RENAME`.
pub async fn imap_mailbox_rename<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut from: Mailbox<'_>,
    mut to: Mailbox<'_>,
) -> Result<(), ImapMailboxRenameError> {
    encode_inplace(&mut from);
    encode_inplace(&mut to);

    let body = CommandBody::Rename { from, to };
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
        rfc3501::rename::*,
    };

    fn rename(steps: &[Step<'_>]) -> Result<(), ImapMailboxRenameError> {
        let from = "Old".try_into().expect("valid mailbox");
        let to = "New".try_into().expect("valid mailbox");
        script(
            imap_mailbox_rename(Io::<Imap>::new(), HANDLE, from, to),
            steps,
        )
    }

    #[test]
    fn success_returns_ok() {
        let reply = b"A1 OK RENAME completed\r\n";
        rename(&[Write(b"A1 RENAME Old New\r\n"), Read(reply)]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO target mailbox already exists\r\n";
        let err = rename(&[Write(b"A1 RENAME Old New\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxRenameError::No(text) = err else {
            panic!("expected ImapMailboxRenameError::No, got {err:?}");
        };
        assert_eq!(text.text, "target mailbox already exists");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = rename(&[Write(b"A1 RENAME Old New\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxRenameError::Bye(text) = err else {
            panic!("expected ImapMailboxRenameError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
