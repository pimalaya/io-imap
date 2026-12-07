//! IMAP ENABLE coroutine returning the server's ENABLED list.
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
//!     rfc5161::enable::imap_extension_enable,
//!     types::{
//!         core::{TagGenerator, Vec1},
//!         extensions::enable::CapabilityEnable,
//!     },
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let caps = Vec1::try_from(vec![CapabilityEnable::CondStore]).unwrap();
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_extension_enable(io, Handle(0), caps));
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
//!                 unreachable!("ENABLE only asks tags, reads and writes")
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap());
//! ```

use alloc::vec::Vec;

use imap_codec::imap_types::{
    command::CommandBody, core::Vec1, extensions::enable::CapabilityEnable, response::Data,
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapCommandError, imap_send_ok},
};

/// Enables `capabilities` with `ENABLE`, returning the server's ENABLED
/// list, `None` when it sent none.
pub async fn imap_extension_enable<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    capabilities: Vec1<CapabilityEnable<'_>>,
) -> Result<Option<Vec<CapabilityEnable<'static>>>, ImapCommandError> {
    let body = CommandBody::Enable { capabilities };
    trace!("send IMAP command {body:?}");

    let out = imap_send_ok(io, handle, body).await?;

    let enabled = out.data.into_iter().rev().find_map(|data| match data {
        Data::Enabled { capabilities } => Some(capabilities),
        _ => None,
    });

    Ok(enabled)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc5161::enable::*,
        send::ImapCommandFailure,
    };

    fn enable(
        steps: &[Step<'_>],
    ) -> Result<Option<Vec<CapabilityEnable<'static>>>, ImapCommandError> {
        let caps = Vec1::try_from(vec![CapabilityEnable::CondStore]).expect("one cap");
        script(
            imap_extension_enable(Io::<Imap>::new(), HANDLE, caps),
            steps,
        )
    }

    #[test]
    fn success_returns_enabled_list() {
        let reply = b"* ENABLED CONDSTORE\r\nA1 OK ENABLE completed\r\n";
        let enabled = enable(&[Write(b"A1 ENABLE CONDSTORE\r\n"), Read(reply)])
            .unwrap()
            .expect("server returned ENABLED");

        assert_eq!(1, enabled.len());
    }

    #[test]
    fn success_without_enabled_returns_none() {
        let reply = b"A1 OK ENABLE completed\r\n";
        let enabled = enable(&[Write(b"A1 ENABLE CONDSTORE\r\n"), Read(reply)]).unwrap();

        assert!(enabled.is_none());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO CONDSTORE not supported\r\n";
        let err = enable(&[Write(b"A1 ENABLE CONDSTORE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "CONDSTORE not supported");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = enable(&[Write(b"A1 ENABLE CONDSTORE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
