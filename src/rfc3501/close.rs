//! IMAP CLOSE coroutine: expunge \Deleted and unselect.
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
//!     rfc3501::close::imap_mailbox_close,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let coroutine = pin!(imap_mailbox_close(Io::<Imap>::new(), Handle(0)));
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
//!             _ => unreachable!("CLOSE only asks tags, reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use imap_codec::imap_types::command::CommandBody;
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapCommandError, imap_send_ok},
};

/// Expunges the `\Deleted` messages of the selected mailbox and
/// unselects it with `CLOSE`.
pub async fn imap_mailbox_close<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<(), ImapCommandError> {
    let body = CommandBody::Close;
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
        rfc3501::close::*,
        send::ImapCommandFailure,
    };

    fn close(steps: &[Step<'_>]) -> Result<(), ImapCommandError> {
        script(imap_mailbox_close(Io::<Imap>::new(), HANDLE), steps)
    }

    #[test]
    fn success_returns_ok() {
        close(&[Write(b"A1 CLOSE\r\n"), Read(b"A1 OK CLOSE completed\r\n")]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO no mailbox selected\r\n";
        let err = close(&[Write(b"A1 CLOSE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD CLOSE syntax error\r\n";
        let err = close(&[Write(b"A1 CLOSE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bad(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "CLOSE syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = close(&[Write(b"A1 CLOSE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
