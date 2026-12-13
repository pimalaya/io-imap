//! # STATUS
//!
//! IMAP STATUS coroutine returning the requested status items.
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
//!     rfc3501::status::imap_mailbox_status,
//!     types::status::StatusDataItemName,
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let mailbox = "INBOX".try_into().unwrap();
//! let items =
//!     vec![StatusDataItemName::Messages, StatusDataItemName::Recent];
//! let io = Io::<Imap>::new();
//! let coroutine =
//!     pin!(imap_mailbox_status(io, Handle(0), mailbox, items));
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
//!                     "STATUS only asks random octets, reads and writes"
//!                 )
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use alloc::{borrow::Cow, vec::Vec};

use imap_codec::imap_types::{
    command::CommandBody,
    mailbox::Mailbox,
    response::Data,
    status::{StatusDataItem, StatusDataItemName},
};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::mailbox::encode_inplace,
    send::{ImapCommandError, ImapCommandOutput, imap_send_ok},
};

/// Requests the `item_names` counters of `mailbox` with `STATUS`.
pub async fn imap_mailbox_status<'a, V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut mailbox: Mailbox<'a>,
    item_names: impl Into<Cow<'a, [StatusDataItemName]>>,
) -> Result<ImapCommandOutput<Vec<StatusDataItem>>, ImapCommandError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Status {
        mailbox,
        item_names: item_names.into(),
    };

    trace!("send IMAP command {body:?}");

    let mut out = imap_send_ok(io, handle, body).await?;

    let mut items = Vec::new();

    for data in out.data.drain(..) {
        if let Data::Status { items: status, .. } = data {
            items.extend(status.into_owned());
        }
    }

    Ok(out.output(items))
}
