//! # LSUB
//!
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::lsub::imap_mailbox_lsub,
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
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
//!                 "LSUB only asks random octets, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use imap_codec::imap_types::{
    command::CommandBody,
    mailbox::{ListMailbox, Mailbox},
};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::{
        list::{ImapMailboxListing, imap_send_listing},
        mailbox::{encode_inplace, encode_list_inplace},
    },
    send::{ImapCommandError, ImapCommandOutput},
};

/// Lists the subscribed mailboxes matching `mailbox_wildcard` under
/// `reference` with `LSUB`.
pub async fn imap_mailbox_lsub<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut reference: Mailbox<'_>,
    mut mailbox_wildcard: ListMailbox<'_>,
) -> Result<ImapCommandOutput<ImapMailboxListing>, ImapCommandError> {
    encode_inplace(&mut reference);
    encode_list_inplace(&mut mailbox_wildcard);

    let body = CommandBody::Lsub {
        reference,
        mailbox_wildcard,
    };

    trace!("send IMAP command {body:?}");

    imap_send_listing(io, handle, body).await
}
