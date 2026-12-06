//! IMAP UID EXPUNGE coroutine returning the expunged sequence numbers.
//!
//! `UID EXPUNGE` (RFC 4315, UIDPLUS) permanently removes only the
//! `\Deleted` messages whose UID is in the given set, leaving any other
//! `\Deleted` message in the mailbox untouched, unlike the plain
//! [`imap_mailbox_expunge`], which removes every `\Deleted` message. Only
//! usable when the server advertises `UIDPLUS`.
//!
//! [`imap_mailbox_expunge`]: crate::rfc3501::expunge::imap_mailbox_expunge
//!
//! # Example
//!
//! Every coroutine runs the same way: a pump over the [`Imap`]
//! vocabulary, its host answering tags, reads and writes.
//!
//! [`Imap`]: crate::coroutine::Imap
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
//!     rfc4315::expunge_uid::imap_message_expunge_uid,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let sequence_set = "1:3".try_into().unwrap();
//! let io = Io::<Imap>::new();
//! let coroutine =
//!     pin!(imap_message_expunge_uid(io, Handle(0), sequence_set));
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
//!                 "UID EXPUNGE only asks tags, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use core::{error::Error, fmt, num::NonZeroU32};

use alloc::{string::String, vec::Vec};

use imap_codec::imap_types::{command::CommandBody, sequence::SequenceSet};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::expunge::expunged,
    send::{ImapCommandOutput, ImapSendError, ImapStatusError, imap_command_error, imap_send},
};

/// Failure causes during the IMAP UID EXPUNGE flow.
#[derive(Clone, Debug)]
pub enum ImapMessageExpungeUidError {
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

impl fmt::Display for ImapMessageExpungeUidError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP UID EXPUNGE failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP UID EXPUNGE failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP UID EXPUNGE failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP UID EXPUNGE failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP UID EXPUNGE failed"),
        }
    }
}

impl Error for ImapMessageExpungeUidError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMessageExpungeUidError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMessageExpungeUidError);

/// Removes the `\Deleted` messages whose UID is in `sequence_set` from
/// the selected mailbox.
pub async fn imap_message_expunge_uid<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sequence_set: SequenceSet,
) -> Result<ImapCommandOutput<Vec<NonZeroU32>>, ImapMessageExpungeUidError> {
    let body = CommandBody::ExpungeUid { sequence_set };

    trace!("send IMAP command {body:?}");

    let mut out = imap_send(io, handle, body).await?;
    out.completed::<ImapMessageExpungeUidError>()?;
    let expunged = expunged(&mut out);

    Ok(out.output(expunged))
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc4315::expunge_uid::*,
    };

    fn expunge(steps: &[Step<'_>]) -> Result<Vec<NonZeroU32>, ImapMessageExpungeUidError> {
        let sequence_set = "1:3".try_into().expect("valid sequence set");
        let expunge = imap_message_expunge_uid(Io::<Imap>::new(), HANDLE, sequence_set);
        Ok(script(expunge, steps)?.data)
    }

    #[test]
    fn sends_uid_expunge_and_collects_expunged_seqs() {
        let reply = b"* 3 EXPUNGE\r\n* 3 EXPUNGE\r\nA1 OK UID EXPUNGE completed\r\n";
        let seqs = expunge(&[Write(b"A1 UID EXPUNGE 1:3\r\n"), Read(reply)]).unwrap();

        assert_eq!(2, seqs.len());
        assert_eq!(3, seqs[0].get());
        assert_eq!(3, seqs[1].get());
    }

    #[test]
    fn empty_returns_empty_vec() {
        let reply = b"A1 OK UID EXPUNGE completed\r\n";
        let seqs = expunge(&[Write(b"A1 UID EXPUNGE 1:3\r\n"), Read(reply)]).unwrap();
        assert!(seqs.is_empty());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox is read-only\r\n";
        let err = expunge(&[Write(b"A1 UID EXPUNGE 1:3\r\n"), Read(reply)]).unwrap_err();

        let ImapMessageExpungeUidError::No(text) = err else {
            panic!("expected ImapMessageExpungeUidError::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox is read-only");
    }
}
