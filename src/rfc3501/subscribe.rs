//! IMAP SUBSCRIBE coroutine adding a mailbox to the subscription list.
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
//!     rfc3501::subscribe::imap_mailbox_subscribe,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let mailbox = "Archive".try_into().unwrap();
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_mailbox_subscribe(io, Handle(0), mailbox));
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
//!                 "SUBSCRIBE only asks tags, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt};

use alloc::string::String;

use imap_codec::imap_types::{command::CommandBody, mailbox::Mailbox};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::{create::imap_send_ok, mailbox::encode_inplace},
    send::{ImapSendError, ImapStatusError, imap_command_error},
};

/// Failure causes during the IMAP SUBSCRIBE flow.
#[derive(Clone, Debug)]
pub enum ImapMailboxSubscribeError {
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

impl fmt::Display for ImapMailboxSubscribeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP SUBSCRIBE failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP SUBSCRIBE failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP SUBSCRIBE failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP SUBSCRIBE failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP SUBSCRIBE failed"),
        }
    }
}

impl Error for ImapMailboxSubscribeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMailboxSubscribeError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMailboxSubscribeError);

/// Adds `mailbox` to the subscription list with `SUBSCRIBE`.
pub async fn imap_mailbox_subscribe<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut mailbox: Mailbox<'_>,
) -> Result<(), ImapMailboxSubscribeError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Subscribe { mailbox };
    trace!("send IMAP command {body:?}");

    imap_send_ok(io, handle, body).await
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::subscribe::*,
    };

    fn subscribe(steps: &[Step<'_>]) -> Result<(), ImapMailboxSubscribeError> {
        let mailbox = "Archive".try_into().expect("valid mailbox");
        script(
            imap_mailbox_subscribe(Io::<Imap>::new(), HANDLE, mailbox),
            steps,
        )
    }

    #[test]
    fn success_returns_ok() {
        let reply = b"A1 OK SUBSCRIBE completed\r\n";
        subscribe(&[Write(b"A1 SUBSCRIBE Archive\r\n"), Read(reply)]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox does not exist\r\n";
        let err = subscribe(&[Write(b"A1 SUBSCRIBE Archive\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxSubscribeError::No(text) = err else {
            panic!("expected ImapMailboxSubscribeError::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox does not exist");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = subscribe(&[Write(b"A1 SUBSCRIBE Archive\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxSubscribeError::Bye(text) = err else {
            panic!("expected ImapMailboxSubscribeError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
