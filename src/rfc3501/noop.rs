//! # NOOP
//!
//! IMAP NOOP coroutine, useful as keep-alive or update poll.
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
//!     rfc3501::noop::imap_noop,
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let coroutine = pin!(imap_noop(Io::<Imap>::new(), Handle(0)));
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
//!                 "NOOP only asks random octets, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data.exists);
//! ```

use core::mem;

use imap_codec::imap_types::command::CommandBody;
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::updates::ImapMailboxUpdates,
    send::{ImapCommandError, ImapCommandOutput, imap_send_ok},
};

/// Polls the server for pending updates of the selected mailbox (or just
/// keeps the session alive) with `NOOP`.
pub async fn imap_noop<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<ImapCommandOutput<ImapMailboxUpdates>, ImapCommandError> {
    let body = CommandBody::Noop;
    trace!("send IMAP command {body:?}");

    imap_send_updates(io, handle, body).await
}

/// Sends `body` and returns the mailbox updates its response held, on its
/// tagged OK.
///
/// Shared by NOOP and CHECK.
pub(crate) async fn imap_send_updates<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    body: CommandBody<'_>,
) -> Result<ImapCommandOutput<ImapMailboxUpdates>, ImapCommandError> {
    let mut out = imap_send_ok(io, handle, body).await?;

    let updates = ImapMailboxUpdates::from_data(mem::take(&mut out.data));
    Ok(out.output(updates))
}
