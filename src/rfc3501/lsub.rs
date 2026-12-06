//! IMAP LSUB coroutine returning subscribed mailbox rows.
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
//!     rfc3501::lsub::imap_mailbox_lsub,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let reference = "".try_into().unwrap();
//! let pattern = "*".try_into().unwrap();
//! let io = Io::<Imap>::new();
//! let coroutine =
//!     pin!(imap_mailbox_lsub(io, Handle(0), reference, pattern));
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
//!             _ => unreachable!("LSUB only asks tags, reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use core::{error::Error, fmt};

use alloc::string::String;

use imap_codec::imap_types::{
    command::CommandBody,
    mailbox::{ListMailbox, Mailbox},
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::{
        list::{ImapMailboxListing, imap_send_listing},
        mailbox::{encode_inplace, encode_list_inplace},
    },
    send::{ImapCommandOutput, ImapSendError, ImapStatusError, imap_command_error},
};

/// Failure causes during the IMAP LSUB flow.
#[derive(Clone, Debug)]
pub enum ImapMailboxLsubError {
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

impl fmt::Display for ImapMailboxLsubError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP LSUB failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP LSUB failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP LSUB failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP LSUB failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP LSUB failed"),
        }
    }
}

impl Error for ImapMailboxLsubError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMailboxLsubError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMailboxLsubError);

/// Lists the subscribed mailboxes matching `mailbox_wildcard` under
/// `reference` with `LSUB`.
pub async fn imap_mailbox_lsub<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut reference: Mailbox<'_>,
    mut mailbox_wildcard: ListMailbox<'_>,
) -> Result<ImapCommandOutput<ImapMailboxListing>, ImapMailboxLsubError> {
    encode_inplace(&mut reference);
    encode_list_inplace(&mut mailbox_wildcard);

    let body = CommandBody::Lsub {
        reference,
        mailbox_wildcard,
    };

    trace!("send IMAP command {body:?}");

    imap_send_listing(io, handle, body).await
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::lsub::*,
    };

    fn lsub(
        steps: &[Step<'_>],
    ) -> Result<ImapCommandOutput<ImapMailboxListing>, ImapMailboxLsubError> {
        let reference = "".try_into().expect("valid reference");
        let pattern = "*".try_into().expect("valid pattern");
        script(
            imap_mailbox_lsub(Io::<Imap>::new(), HANDLE, reference, pattern),
            steps,
        )
    }

    #[test]
    fn success_returns_rows() {
        let reply = b"* LSUB () \"/\" INBOX\r\nA1 OK LSUB completed\r\n";
        let rows = lsub(&[Write(b"A1 LSUB \"\" \"*\"\r\n"), Read(reply)]).unwrap();

        assert_eq!(1, rows.data.len());
    }

    /// LIST and LSUB share their row reading: each keeps the rows of its
    /// own kind only.
    #[test]
    fn list_rows_are_not_lsub_rows() {
        let reply = b"* LIST () \"/\" Archive\r\n\
            * LSUB () \"/\" INBOX\r\n\
            A1 OK LSUB completed\r\n";
        let rows = lsub(&[Write(b"A1 LSUB \"\" \"*\"\r\n"), Read(reply)]).unwrap();

        assert_eq!(1, rows.data.len());
        assert_eq!(Mailbox::Inbox, rows.data[0].0);
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO not allowed\r\n";
        let err = lsub(&[Write(b"A1 LSUB \"\" \"*\"\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxLsubError::No(text) = err else {
            panic!("expected ImapMailboxLsubError::No, got {err:?}");
        };
        assert_eq!(text.text, "not allowed");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = lsub(&[Write(b"A1 LSUB \"\" \"*\"\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxLsubError::Bye(text) = err else {
            panic!("expected ImapMailboxLsubError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
