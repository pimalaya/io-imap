//! # UID EXPUNGE
//!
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
//! vocabulary, its host answering random octets, reads and writes.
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc4315::expunge_uid::imap_message_expunge_uid,
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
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
//!             ImapYield::Random(len) => {
//!                 let mut bytes = vec![0; len];
//!                 getrandom::fill(&mut bytes).unwrap();
//!                 answer.reply(ImapOutput::Random(Ok(bytes)))
//!             }
//!             ImapYield::Net(NetYield::Write(write)) => {
//!                 stream.write_all(&write.bytes).unwrap();
//!                 answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
//!             }
//!             ImapYield::Net(NetYield::Read(read)) => {
//!                 let spare = answer.spare(read.handle).unwrap();
//!                 let n = stream.read(spare).unwrap();
//!                 answer.filled(read.handle, n);
//!             }
//!             _ => unreachable!(
//!                 "UID EXPUNGE only asks random octets, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use core::num::NonZeroU32;

use alloc::vec::Vec;

use imap_codec::imap_types::{command::CommandBody, sequence::SequenceSet};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::expunge::expunged,
    send::{ImapCommandError, ImapCommandOutput, imap_send_ok},
};

/// Removes the `\Deleted` messages whose UID is in `sequence_set` from
/// the selected mailbox.
pub async fn imap_message_expunge_uid<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sequence_set: SequenceSet,
) -> Result<ImapCommandOutput<Vec<NonZeroU32>>, ImapCommandError> {
    let body = CommandBody::ExpungeUid { sequence_set };

    trace!("send IMAP command {body:?}");

    let mut out = imap_send_ok(io, handle, body).await?;
    let expunged = expunged(&mut out);

    Ok(out.output(expunged))
}
