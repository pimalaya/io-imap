//! IMAP NOOP coroutine, useful as keep-alive or update poll.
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
//!     rfc3501::noop::imap_noop,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let coroutine = pin!(imap_noop(Io::<Imap>::new(), Handle(0)));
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
//!             _ => unreachable!("NOOP only asks tags, reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data.exists);
//! ```

use core::mem;

use imap_codec::imap_types::command::CommandBody;
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::updates::ImapMailboxUpdates,
    send::{ImapCommandError, ImapCommandOutput, imap_send_ok},
};

/// Polls the server for pending updates of the selected mailbox (or just
/// keeps the session alive) with `NOOP`.
pub async fn imap_noop<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<ImapCommandOutput<ImapMailboxUpdates>, ImapCommandError> {
    let body = CommandBody::Noop;
    trace!("send IMAP command {body:?}");

    imap_send_updates(io, handle, body).await
}

/// Sends `body` and returns the mailbox updates its response held, on its
/// tagged OK.
///
/// Shared by NOOP and CHECK.
pub(crate) async fn imap_send_updates<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    body: CommandBody<'_>,
) -> Result<ImapCommandOutput<ImapMailboxUpdates>, ImapCommandError> {
    let mut out = imap_send_ok(io, handle, body).await?;

    let updates = ImapMailboxUpdates::from_data(mem::take(&mut out.data));
    Ok(out.output(updates))
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, run, script},
        },
        rfc3501::noop::*,
        send::ImapCommandFailure,
    };

    fn noop(steps: &[Step<'_>]) -> Result<ImapCommandOutput<ImapMailboxUpdates>, ImapCommandError> {
        script(imap_noop(Io::<Imap>::new(), HANDLE), steps)
    }

    #[test]
    fn success_returns_ok() {
        noop(&[Write(b"A1 NOOP\r\n"), Read(b"A1 OK NOOP completed\r\n")]).unwrap();
    }

    #[test]
    fn success_returns_mailbox_updates() {
        let reply = b"* 3 EXPUNGE\r\n\
            * 3 EXPUNGE\r\n\
            * 5 EXISTS\r\n\
            * 1 RECENT\r\n\
            * 2 FETCH (FLAGS (\\Seen))\r\n\
            * 4 FETCH (FLAGS (OIB-Seen-[Gmail]/All Mail))\r\n\
            * OK [ALERT] maintenance at midnight\r\n\
            A1 OK NOOP completed\r\n";
        let out = noop(&[Write(b"A1 NOOP\r\n"), Read(reply)]).unwrap();

        assert!(out.skipped.is_empty());
        assert_eq!(4, out.partial[0].seq.get());
        assert_eq!(["maintenance at midnight"], *out.alerts);

        let updates = out.data;
        let expunged: Vec<u32> = updates.expunged.iter().map(|seq| seq.get()).collect();
        assert_eq!(vec![3, 3], expunged);
        assert_eq!(Some(5), updates.exists);
        assert_eq!(Some(1), updates.recent);
        assert_eq!(1, updates.fetched.len());
    }

    /// The updates arriving after the completion belong to the next
    /// command: they stay unread.
    #[test]
    fn bytes_past_completion_stay_unread() {
        let reply = b"* 5 EXISTS\r\nA1 OK NOOP completed\r\n* 6 EXISTS\r\n";
        let steps = [Write(b"A1 NOOP\r\n"), Read(reply)];
        let run = run(imap_noop(Io::<Imap>::new(), HANDLE), &steps);

        assert_eq!(Some(5), run.output.unwrap().data.exists);
        assert_eq!(b"* 6 EXISTS\r\n", run.unread.as_slice());
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD NOOP syntax error\r\n";
        let err = noop(&[Write(b"A1 NOOP\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bad(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "NOOP syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let err = noop(&[Write(b"A1 NOOP\r\n"), Read(b"* BYE going down\r\n")]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
