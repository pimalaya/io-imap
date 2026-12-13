//! # RENAME
//!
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::rename::imap_mailbox_rename,
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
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
//!             _ => {
//!                 unreachable!(
//!                     "RENAME only asks random octets, reads and writes"
//!                 )
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use imap_codec::imap_types::{command::CommandBody, mailbox::Mailbox};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::mailbox::encode_inplace,
    send::{ImapCommandError, imap_send_ok},
};

/// Renames mailbox `from` to `to` with `RENAME`.
pub async fn imap_mailbox_rename<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut from: Mailbox<'_>,
    mut to: Mailbox<'_>,
) -> Result<(), ImapCommandError> {
    encode_inplace(&mut from);
    encode_inplace(&mut to);

    let body = CommandBody::Rename { from, to };
    trace!("send IMAP command {body:?}");

    imap_send_ok(io, handle, body).await?;
    Ok(())
}
