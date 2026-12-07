//! IMAP UNSUBSCRIBE coroutine removing a mailbox from the subscription list.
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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::unsubscribe::imap_mailbox_unsubscribe,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let mailbox = "Archive".try_into().unwrap();
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_mailbox_unsubscribe(io, Handle(0), mailbox));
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
//!             _ => unreachable!(
//!                 "UNSUBSCRIBE only asks tags, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use imap_codec::imap_types::{command::CommandBody, mailbox::Mailbox};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::mailbox::encode_inplace,
    send::{ImapCommandError, imap_send_ok},
};

/// Removes `mailbox` from the subscription list with `UNSUBSCRIBE`.
pub async fn imap_mailbox_unsubscribe<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut mailbox: Mailbox<'_>,
) -> Result<(), ImapCommandError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Unsubscribe { mailbox };
    trace!("send IMAP command {body:?}");

    imap_send_ok(io, handle, body).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::unsubscribe::*,
        send::ImapCommandFailure,
    };

    fn unsubscribe(steps: &[Step<'_>]) -> Result<(), ImapCommandError> {
        let mailbox = "Archive".try_into().expect("valid mailbox");
        script(
            imap_mailbox_unsubscribe(Io::<Imap>::new(), HANDLE, mailbox),
            steps,
        )
    }

    #[test]
    fn success_returns_ok() {
        let reply = b"A1 OK UNSUBSCRIBE completed\r\n";
        unsubscribe(&[Write(b"A1 UNSUBSCRIBE Archive\r\n"), Read(reply)]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO not subscribed\r\n";
        let steps = [Write(b"A1 UNSUBSCRIBE Archive\r\n"), Read(reply)];
        let err = unsubscribe(&steps).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "not subscribed");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let steps = [Write(b"A1 UNSUBSCRIBE Archive\r\n"), Read(reply)];
        let err = unsubscribe(&steps).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
