//! IMAP CHECK coroutine requesting a mailbox checkpoint.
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
//!     rfc3501::check::imap_mailbox_check,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let coroutine = pin!(imap_mailbox_check(Io::<Imap>::new(), Handle(0)));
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
//!             _ => unreachable!("CHECK only asks tags, reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data.exists);
//! ```

use imap_codec::imap_types::command::CommandBody;
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::{noop::imap_send_updates, updates::ImapMailboxUpdates},
    send::{ImapCommandError, ImapCommandOutput},
};

/// Requests a checkpoint of the selected mailbox with `CHECK`, returning
/// the mailbox updates its response held.
pub async fn imap_mailbox_check<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<ImapCommandOutput<ImapMailboxUpdates>, ImapCommandError> {
    let body = CommandBody::Check;
    trace!("send IMAP command {body:?}");

    imap_send_updates(io, handle, body).await
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::check::*,
        send::ImapCommandFailure,
    };

    fn check(
        steps: &[Step<'_>],
    ) -> Result<ImapCommandOutput<ImapMailboxUpdates>, ImapCommandError> {
        script(imap_mailbox_check(Io::<Imap>::new(), HANDLE), steps)
    }

    #[test]
    fn success_returns_ok() {
        check(&[Write(b"A1 CHECK\r\n"), Read(b"A1 OK CHECK completed\r\n")]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO no mailbox selected\r\n";
        let err = check(&[Write(b"A1 CHECK\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD CHECK syntax error\r\n";
        let err = check(&[Write(b"A1 CHECK\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bad(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "CHECK syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let err = check(&[Write(b"A1 CHECK\r\n"), Read(b"* BYE going down\r\n")]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
