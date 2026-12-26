//! # EXAMINE
//!
//! IMAP EXAMINE coroutine: read-only counterpart of SELECT.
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
//!     rfc3501::examine::{
//!         ImapMailboxExamineOptions, imap_mailbox_examine,
//!     },
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let mailbox = "INBOX".try_into().unwrap();
//! let opts = ImapMailboxExamineOptions::default();
//! let coroutine = pin!(imap_mailbox_examine(
//!     Io::<Imap>::new(),
//!     Handle(0),
//!     mailbox,
//!     opts
//! ));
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
//!                     "EXAMINE only asks random octets, reads and writes"
//!                 )
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data.exists);
//! ```

use alloc::vec::Vec;

use imap_codec::imap_types::{
    command::{CommandBody, SelectParameter},
    mailbox::Mailbox,
};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::{
        mailbox::encode_inplace,
        select::{ImapMailboxSelectData, ImapMailboxSelectFetch},
    },
    send::{ImapCommandError, ImapCommandOutput, imap_send_ok},
};

/// Decoded EXAMINE response (alias of [`ImapMailboxSelectData`]).
pub type ExamineData = ImapMailboxSelectData;
/// Implicit FETCH item from a QRESYNC EXAMINE (alias of
/// [`ImapMailboxSelectFetch`]).
pub type ExamineFetch = ImapMailboxSelectFetch;

/// Options for [`imap_mailbox_examine`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMailboxExamineOptions {
    /// SELECT/EXAMINE parameters (RFC 4466), e.g. CONDSTORE/QRESYNC.
    pub parameters: Vec<SelectParameter>,
}

/// Opens `mailbox` read-only with `EXAMINE`; `opts.parameters` opts into
/// CONDSTORE/QRESYNC extras.
pub async fn imap_mailbox_examine<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut mailbox: Mailbox<'_>,
    opts: ImapMailboxExamineOptions,
) -> Result<ImapCommandOutput<ExamineData>, ImapCommandError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Examine {
        mailbox,
        parameters: opts.parameters,
    };

    trace!("send IMAP command {body:?}");

    let mut out = imap_send_ok(io, handle, body).await?;
    let completion = out.code().cloned();
    let mailbox = ExamineData::from_exchange(&mut out, completion.as_ref());

    Ok(out.output(mailbox))
}
