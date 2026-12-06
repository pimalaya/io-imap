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

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use imap_codec::imap_types::{
    command::CommandBody, core::Vec1, extensions::enable::CapabilityEnable, response::Data,
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapSendError, ImapStatusError, imap_command_error, imap_send},
};

/// Failure causes during the IMAP ENABLE flow.
#[derive(Clone, Debug)]
pub enum ImapExtensionEnableError {
    /// The server rejected the ENABLE command with a NO response.
    No(ImapStatusError),
    /// The server rejected the ENABLE command with a BAD response.
    Bad(ImapStatusError),
    /// The server closed the connection with a BYE response.
    Bye(String),
    /// The server never answered with a tagged response.
    MissingTagged,
    /// The underlying exchange failed.
    Send(ImapSendError),
}

impl fmt::Display for ImapExtensionEnableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP ENABLE failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP ENABLE failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP ENABLE failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP ENABLE failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP ENABLE failed"),
        }
    }
}

impl Error for ImapExtensionEnableError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapExtensionEnableError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapExtensionEnableError);

/// Enables `capabilities` with `ENABLE`, returning the server's ENABLED
/// list, `None` when it sent none.
pub async fn imap_extension_enable<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    capabilities: Vec1<CapabilityEnable<'_>>,
) -> Result<Option<Vec<CapabilityEnable<'static>>>, ImapExtensionEnableError> {
    let body = CommandBody::Enable { capabilities };
    trace!("send IMAP command {body:?}");

    let out = imap_send(io, handle, body).await?;
    out.completed::<ImapExtensionEnableError>()?;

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
    };

    fn enable(
        steps: &[Step<'_>],
    ) -> Result<Option<Vec<CapabilityEnable<'static>>>, ImapExtensionEnableError> {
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

        let ImapExtensionEnableError::No(text) = err else {
            panic!("expected ImapExtensionEnableError::No, got {err:?}");
        };
        assert_eq!(text.text, "CONDSTORE not supported");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = enable(&[Write(b"A1 ENABLE CONDSTORE\r\n"), Read(reply)]).unwrap_err();

        let ImapExtensionEnableError::Bye(text) = err else {
            panic!("expected ImapExtensionEnableError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
