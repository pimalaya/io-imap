//! # MOVE
//!
//! IMAP MOVE coroutine surfacing the optional COPYUID code.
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
//!     rfc6851::r#move::{ImapMessageMoveOptions, imap_message_move},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let sequence_set = "1:3".try_into().unwrap();
//! let mailbox = "Archive".try_into().unwrap();
//! let opts = ImapMessageMoveOptions::default();
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_message_move(
//!     io,
//!     Handle(0),
//!     sequence_set,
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
//!             _ => unreachable!(
//!                 "MOVE only asks random octets, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap());
//! ```

use imap_codec::imap_types::{command::CommandBody, mailbox::Mailbox, sequence::SequenceSet};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::{
        copy::{ImapCopyUid, copyuid_from_code},
        mailbox::encode_inplace,
    },
    send::{ImapCommandError, imap_send_ok},
};

/// Options for [`imap_message_move`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMessageMoveOptions {
    /// When `true`, send `UID MOVE` and treat `sequence_set` as UIDs.
    pub uid: bool,
}

/// MOVEs the messages in `sequence_set` to `mailbox` and returns the
/// COPYUID code when present.
///
/// COPY carries COPYUID in the tagged OK (RFC 4315), but MOVE (RFC 6851
/// §4.4) emits it in an untagged OK before the EXPUNGE, so either
/// placement is read, the tagged one first.
pub async fn imap_message_move<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sequence_set: SequenceSet,
    mut mailbox: Mailbox<'_>,
    opts: ImapMessageMoveOptions,
) -> Result<Option<ImapCopyUid>, ImapCommandError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Move {
        sequence_set,
        mailbox,
        uid: opts.uid,
    };

    trace!("send IMAP command {body:?}");

    let out = imap_send_ok(io, handle, body).await?;

    let copyuid = copyuid_from_code(out.code().cloned()).or_else(|| {
        out.untagged
            .into_iter()
            .find_map(|status| copyuid_from_code(status.code))
    });

    Ok(copyuid)
}
