//! IMAP EXPUNGE coroutine returning the expunged sequence numbers.
//!
//! # Example
//!
//! Every coroutine runs the same way: a pump over the [`Imap`]
//! vocabulary, its host answering tags, reads and writes.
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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::expunge::imap_mailbox_expunge,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let coroutine =
//!     pin!(imap_mailbox_expunge(Io::<Imap>::new(), Handle(0)));
//! let buffer = ReadBuffer::new(4096, 1024 * 1024);
//! let mut pump = Pump::<Imap, _, _>::new(coroutine, buffer);
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded {
//!             request,
//!             mut answer,
//!         } => match request {
//!             ImapYield::Tag(()) => {
//!                 answer.reply(ImapOutput::Tag(tags.generate()))
//!             }
//!             ImapYield::Net(NetYield::Write((_, bytes))) => {
//!                 stream.write_all(&bytes).unwrap();
//!                 answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
//!             }
//!             ImapYield::Net(NetYield::Read((handle, _))) => {
//!                 let n =
//!                     stream.read(answer.spare(handle).unwrap()).unwrap();
//!                 answer.filled(handle, n);
//!             }
//!             _ => {
//!                 unreachable!("EXPUNGE only asks tags, reads and writes")
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use core::num::NonZeroU32;

use alloc::vec::Vec;

use imap_codec::imap_types::{command::CommandBody, response::Data};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapCommandError, ImapCommandOutput, ImapSendOutput, imap_send_ok},
};

/// Removes the `\Deleted` messages from the selected mailbox.
pub async fn imap_mailbox_expunge<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<ImapCommandOutput<Vec<NonZeroU32>>, ImapCommandError> {
    let body = CommandBody::Expunge;

    trace!("send IMAP command {body:?}");

    let mut out = imap_send_ok(io, handle, body).await?;
    let expunged = expunged(&mut out);

    Ok(out.output(expunged))
}

/// Takes the expunged sequence numbers off an exchange, in the order
/// sent; shared with UID EXPUNGE.
pub(crate) fn expunged(out: &mut ImapSendOutput) -> Vec<NonZeroU32> {
    let seqs = out.data.drain(..).filter_map(|data| match data {
        Data::Expunge(seq) => Some(seq),
        _ => None,
    });

    seqs.collect()
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::expunge::*,
        send::ImapCommandFailure,
    };

    fn expunge(steps: &[Step<'_>]) -> Result<Vec<NonZeroU32>, ImapCommandError> {
        Ok(script(imap_mailbox_expunge(Io::<Imap>::new(), HANDLE), steps)?.data)
    }

    #[test]
    fn success_collects_expunged_seqs() {
        let reply = b"* 3 EXPUNGE\r\n* 3 EXPUNGE\r\n* 7 EXPUNGE\r\nA1 OK EXPUNGE completed\r\n";
        let seqs = expunge(&[Write(b"A1 EXPUNGE\r\n"), Read(reply)]).unwrap();

        assert_eq!(3, seqs.len());
        assert_eq!(3, seqs[0].get());
        assert_eq!(3, seqs[1].get());
        assert_eq!(7, seqs[2].get());
    }

    #[test]
    fn empty_returns_empty_vec() {
        let reply = b"A1 OK EXPUNGE completed\r\n";
        let seqs = expunge(&[Write(b"A1 EXPUNGE\r\n"), Read(reply)]).unwrap();
        assert!(seqs.is_empty());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox is read-only\r\n";
        let err = expunge(&[Write(b"A1 EXPUNGE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox is read-only");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = expunge(&[Write(b"A1 EXPUNGE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
