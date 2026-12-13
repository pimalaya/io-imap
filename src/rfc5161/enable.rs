//! # ENABLE
//!
//! IMAP ENABLE coroutine returning the server's ENABLED list.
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
//!     rfc5161::enable::imap_extension_enable,
//!     types::{
//!         core::Vec1,
//!         extensions::enable::CapabilityEnable,
//!     },
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let caps = Vec1::try_from(vec![CapabilityEnable::CondStore]).unwrap();
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_extension_enable(io, Handle(0), caps));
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
//!                     "ENABLE only asks random octets, reads and writes"
//!                 )
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap());
//! ```

use alloc::vec::Vec;

use imap_codec::imap_types::{
    command::CommandBody, core::Vec1, extensions::enable::CapabilityEnable, response::Data,
};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapCommandError, imap_send_ok},
};

/// Enables `capabilities` with `ENABLE`, returning the server's ENABLED
/// list, `None` when it sent none.
pub async fn imap_extension_enable<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    capabilities: Vec1<CapabilityEnable<'_>>,
) -> Result<Option<Vec<CapabilityEnable<'static>>>, ImapCommandError> {
    let body = CommandBody::Enable { capabilities };
    trace!("send IMAP command {body:?}");

    let out = imap_send_ok(io, handle, body).await?;

    let enabled = out.data.into_iter().rev().find_map(|data| match data {
        Data::Enabled { capabilities } => Some(capabilities),
        _ => None,
    });

    Ok(enabled)
}
