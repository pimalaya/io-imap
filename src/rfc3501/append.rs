//! # APPEND
//!
//! IMAP APPEND coroutine returning the EXISTS count and APPENDUID pair.
//!
//! Buffered: the whole message is held in memory. For large messages,
//! stream it with [`super::append_stream`] instead.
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
//!     rfc3501::append::{ImapMessageAppendOptions, imap_message_append},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let message = b"From: a@b\r\nSubject: hi\r\n\r\nhello";
//! let mailbox = "INBOX".try_into().unwrap();
//! let opts = ImapMessageAppendOptions::default();
//! let append = imap_message_append(
//!     Io::<Imap>::new(),
//!     Handle(0),
//!     mailbox,
//!     message,
//!     opts,
//! );
//! let coroutine = pin!(append);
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
//! let (exists, appenduid) = output.unwrap();
//! println!("exists={exists:?} appenduid={appenduid:?}");
//! ```

use alloc::vec::Vec;

use imap_codec::imap_types::{
    command::CommandBody,
    core::Literal,
    datetime::DateTime,
    extensions::binary::LiteralOrLiteral8,
    flag::Flag,
    mailbox::Mailbox,
    response::{Code, Data},
};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::mailbox::encode_inplace,
    send::{ImapCommandError, imap_send_ok},
};

/// `(EXISTS count, APPENDUID (uid_validity, uid))`.
pub type ImapMessageAppendOutput = (Option<u32>, Option<(u32, u32)>);

/// Options shared by the buffered and streaming APPEND coroutines.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMessageAppendOptions {
    /// Flags set on the appended message. Defaults to none.
    pub flags: Vec<Flag<'static>>,
    /// Internal date set on the appended message. Defaults to the
    /// server reception time.
    pub date: Option<DateTime>,
    /// Send a non-synchronising literal (`{N+}`) instead of waiting for the
    /// server continuation.
    ///
    /// Requires LITERAL+ / LITERAL-, and forfeits early rejection, so it is
    /// best kept for small messages. Defaults to a synchronising `{N}`
    /// literal.
    pub non_sync: bool,
}

/// Appends the whole `message` to `mailbox` with `APPEND`.
///
/// The message is lent to the command, so the encoder's copy is the
/// only one added to the heap; the command is logged by name only.
pub async fn imap_message_append<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut mailbox: Mailbox<'_>,
    message: &[u8],
    opts: ImapMessageAppendOptions,
) -> Result<ImapMessageAppendOutput, ImapCommandError> {
    encode_inplace(&mut mailbox);

    let literal = if opts.non_sync {
        Literal::unvalidated_non_sync(message)
    } else {
        Literal::unvalidated(message)
    };

    let body = CommandBody::Append {
        mailbox,
        flags: opts.flags,
        date: opts.date,
        message: LiteralOrLiteral8::Literal(literal),
    };

    trace!("send IMAP command {}", body.name());

    let out = imap_send_ok(io, handle, body).await?;

    let appenduid = match out.code() {
        Some(Code::AppendUid { uid_validity, uid }) => Some((uid_validity.get(), uid.get())),
        _ => None,
    };

    let exists = out.data.iter().rev().find_map(|data| match data {
        Data::Exists(count) => Some(*count),
        _ => None,
    });

    Ok((exists, appenduid))
}
