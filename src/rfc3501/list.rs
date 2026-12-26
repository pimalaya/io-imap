//! # LIST
//!
//! IMAP LIST coroutine returning matched mailbox rows.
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
//!     rfc3501::list::imap_mailbox_list,
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let reference = "".try_into().unwrap();
//! let pattern = "*".try_into().unwrap();
//! let io = Io::<Imap>::new();
//! let coroutine =
//!     pin!(imap_mailbox_list(io, Handle(0), reference, pattern));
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
//!                 "LIST only asks random octets, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use core::mem;

use alloc::vec::Vec;

use imap_codec::imap_types::{
    command::CommandBody,
    core::QuotedChar,
    flag::FlagNameAttribute,
    mailbox::{ListMailbox, Mailbox},
    response::Data,
};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::mailbox::{decode_inplace, encode_inplace, encode_list_inplace},
    send::{ImapCommandError, ImapCommandOutput, imap_send_ok},
};

/// `(mailbox, hierarchy delimiter, attributes)` rows from LIST or LSUB.
pub type ImapMailboxListing = Vec<(
    Mailbox<'static>,
    Option<QuotedChar>,
    Vec<FlagNameAttribute<'static>>,
)>;

/// Lists the mailboxes matching `mailbox_wildcard` under `reference` with
/// `LIST`.
pub async fn imap_mailbox_list<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut reference: Mailbox<'_>,
    mut mailbox_wildcard: ListMailbox<'_>,
) -> Result<ImapCommandOutput<ImapMailboxListing>, ImapCommandError> {
    encode_inplace(&mut reference);
    encode_list_inplace(&mut mailbox_wildcard);

    let body = CommandBody::List {
        reference,
        mailbox_wildcard,
    };

    trace!("send IMAP command {body:?}");

    imap_send_listing(io, handle, body).await
}

/// Sends the LIST or LSUB `body` and returns the rows of its own kind its
/// response held, their names decoded from modified UTF-7, on its tagged
/// OK.
///
/// Shared by LIST and LSUB.
pub(crate) async fn imap_send_listing<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    body: CommandBody<'_>,
) -> Result<ImapCommandOutput<ImapMailboxListing>, ImapCommandError> {
    let lsub = matches!(body, CommandBody::Lsub { .. });

    let mut out = imap_send_ok(io, handle, body).await?;

    let mut rows = Vec::new();

    for data in mem::take(&mut out.data) {
        let (mut mailbox, delimiter, items) = match data {
            Data::List {
                items,
                delimiter,
                mailbox,
            } if !lsub => (mailbox, delimiter, items),
            Data::Lsub {
                items,
                delimiter,
                mailbox,
            } if lsub => (mailbox, delimiter, items),
            _ => continue,
        };

        decode_inplace(&mut mailbox);
        rows.push((mailbox, delimiter, items));
    }

    Ok(out.output(rows))
}
