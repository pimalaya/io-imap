//! # ID
//!
//! IMAP ID coroutine returning the server's identification parameters.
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
//!     rfc2971::id::{ImapServerIdOptions, imap_server_id},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let opts = ImapServerIdOptions::default();
//! let coroutine =
//!     pin!(imap_server_id(Io::<Imap>::new(), Handle(0), opts));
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
//!                 "ID only asks random octets, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap());
//! ```

use alloc::vec::Vec;

use imap_codec::imap_types::{
    command::CommandBody,
    core::{IString, NString},
    response::Data,
};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapCommandError, ImapSendBudget, imap_send_ok_with},
};

/// The identification parameters of an ID exchange, `None` for `NIL`.
pub type ImapServerIdParameters = Option<Vec<(IString<'static>, NString<'static>)>>;

/// Options for [`imap_server_id`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapServerIdOptions {
    /// `None` sends `ID NIL`; `Some(_)` sends `ID (key val ...)`.
    pub parameters: ImapServerIdParameters,
}

/// Sends `ID` with the client parameters of `opts`, within the budget of
/// the commands sent before authentication, and returns the server's
/// identification.
pub async fn imap_server_id<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    opts: ImapServerIdOptions,
) -> Result<ImapServerIdParameters, ImapCommandError> {
    let body = CommandBody::Id {
        parameters: opts.parameters,
    };

    trace!("send IMAP command {body:?}");

    let out = imap_send_ok_with(io, handle, body, ImapSendBudget::PRE_AUTH).await?;

    let server_id = out.data.into_iter().rev().find_map(|data| match data {
        Data::Id { parameters } => Some(parameters),
        _ => None,
    });

    Ok(server_id.flatten())
}
