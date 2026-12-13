//! # APPENDUID
//!
//! IMAP APPEND coroutine returning only the APPENDUID pair (NonZeroU32).
//! Lighter than [`imap_message_append`]; drops EXISTS, and takes the
//! message as a literal built by the caller, a `literal8` included.
//!
//! [`imap_message_append`]: crate::rfc3501::append::imap_message_append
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
//!     rfc4315::appenduid::{ImapAppendUidOptions, imap_append_uid},
//!     types::{
//!         core::Literal,
//!         extensions::binary::LiteralOrLiteral8,
//!     },
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let mailbox = "INBOX".try_into().unwrap();
//! let message =
//!     LiteralOrLiteral8::Literal(Literal::unvalidated_non_sync(
//!         b"From: a@b\r\nSubject: hi\r\n\r\nhello",
//!     ));
//! let opts = ImapAppendUidOptions::default();
//! let io = Io::<Imap>::new();
//! let coroutine =
//!     pin!(imap_append_uid(io, Handle(0), mailbox, message, opts));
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
//!                     "APPEND only asks random octets, reads and writes"
//!                 )
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap());
//! ```

use core::num::NonZeroU32;

use alloc::vec::Vec;

use imap_codec::imap_types::{
    command::CommandBody, datetime::DateTime, extensions::binary::LiteralOrLiteral8, flag::Flag,
    mailbox::Mailbox, response::Code,
};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::mailbox::encode_inplace,
    send::{ImapCommandError, imap_send_ok},
};

/// Options for [`imap_append_uid`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapAppendUidOptions {
    /// Flags set on the appended message; defaults to none.
    pub flags: Vec<Flag<'static>>,
    /// Internal date of the appended message; defaults to the moment
    /// the server receives it.
    pub date: Option<DateTime>,
}

/// APPENDs `message` to `mailbox` and returns the APPENDUID
/// `(uidvalidity, uid)` pair when present.
///
/// The command is logged by name only: its arguments hold the whole
/// message.
pub async fn imap_append_uid<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut mailbox: Mailbox<'_>,
    message: LiteralOrLiteral8<'_>,
    opts: ImapAppendUidOptions,
) -> Result<Option<(NonZeroU32, NonZeroU32)>, ImapCommandError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Append {
        mailbox,
        flags: opts.flags,
        date: opts.date,
        message,
    };

    trace!("send IMAP command {}", body.name());

    let out = imap_send_ok(io, handle, body).await?;

    match out.code() {
        Some(Code::AppendUid { uid_validity, uid }) => Ok(Some((*uid_validity, *uid))),
        _ => Ok(None),
    }
}
