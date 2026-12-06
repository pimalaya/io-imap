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

use core::{error::Error, fmt};

use alloc::string::String;

use imap_codec::imap_types::command::CommandBody;
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::{noop::imap_send_updates, updates::ImapMailboxUpdates},
    send::{ImapCommandOutput, ImapSendError, ImapStatusError, imap_command_error},
};

/// Failure causes during the IMAP CHECK flow.
#[derive(Clone, Debug)]
pub enum ImapMailboxCheckError {
    /// The server rejected the command with a NO response.
    No(ImapStatusError),
    /// The server rejected the command with a BAD response.
    Bad(ImapStatusError),
    /// The server closed the session with an untagged BYE.
    Bye(String),
    /// The exchange ended without a tagged response from the server.
    MissingTagged,
    /// The underlying send/receive exchange failed (EOF, decode, framing).
    Send(ImapSendError),
}

impl fmt::Display for ImapMailboxCheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP CHECK failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP CHECK failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP CHECK failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP CHECK failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP CHECK failed"),
        }
    }
}

impl Error for ImapMailboxCheckError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMailboxCheckError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMailboxCheckError);

/// Requests a checkpoint of the selected mailbox with `CHECK`, returning
/// the mailbox updates its response held.
pub async fn imap_mailbox_check<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<ImapCommandOutput<ImapMailboxUpdates>, ImapMailboxCheckError> {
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
    };

    fn check(
        steps: &[Step<'_>],
    ) -> Result<ImapCommandOutput<ImapMailboxUpdates>, ImapMailboxCheckError> {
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

        let ImapMailboxCheckError::No(text) = err else {
            panic!("expected ImapMailboxCheckError::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD CHECK syntax error\r\n";
        let err = check(&[Write(b"A1 CHECK\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxCheckError::Bad(text) = err else {
            panic!("expected ImapMailboxCheckError::Bad, got {err:?}");
        };
        assert_eq!(text.text, "CHECK syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let err = check(&[Write(b"A1 CHECK\r\n"), Read(b"* BYE going down\r\n")]).unwrap_err();

        let ImapMailboxCheckError::Bye(text) = err else {
            panic!("expected ImapMailboxCheckError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
