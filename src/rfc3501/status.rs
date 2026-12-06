//! IMAP STATUS coroutine returning the requested status items.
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
//!     rfc3501::status::imap_mailbox_status,
//!     types::{core::TagGenerator, status::StatusDataItemName},
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let mailbox = "INBOX".try_into().unwrap();
//! let items =
//!     vec![StatusDataItemName::Messages, StatusDataItemName::Recent];
//! let io = Io::<Imap>::new();
//! let coroutine =
//!     pin!(imap_mailbox_status(io, Handle(0), mailbox, items));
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
//!                 unreachable!("STATUS only asks tags, reads and writes")
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use core::{error::Error, fmt};

use alloc::{borrow::Cow, string::String, vec::Vec};

use imap_codec::imap_types::{
    command::CommandBody,
    mailbox::Mailbox,
    response::Data,
    status::{StatusDataItem, StatusDataItemName},
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::mailbox::encode_inplace,
    send::{ImapCommandOutput, ImapSendError, ImapStatusError, imap_command_error, imap_send},
};

/// Failure causes during the IMAP STATUS flow.
#[derive(Clone, Debug)]
pub enum ImapMailboxStatusError {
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

impl fmt::Display for ImapMailboxStatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP STATUS failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP STATUS failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP STATUS failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP STATUS failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP STATUS failed"),
        }
    }
}

impl Error for ImapMailboxStatusError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMailboxStatusError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMailboxStatusError);

/// Requests the `item_names` counters of `mailbox` with `STATUS`.
pub async fn imap_mailbox_status<'a, V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut mailbox: Mailbox<'a>,
    item_names: impl Into<Cow<'a, [StatusDataItemName]>>,
) -> Result<ImapCommandOutput<Vec<StatusDataItem>>, ImapMailboxStatusError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Status {
        mailbox,
        item_names: item_names.into(),
    };

    trace!("send IMAP command {body:?}");

    let mut out = imap_send(io, handle, body).await?;
    out.completed::<ImapMailboxStatusError>()?;

    let mut items = Vec::new();

    for data in out.data.drain(..) {
        if let Data::Status { items: status, .. } = data {
            items.extend(status.into_owned());
        }
    }

    Ok(out.output(items))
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
        rfc3501::status::*,
    };

    fn status(
        steps: &[Step<'_>],
    ) -> Result<ImapCommandOutput<Vec<StatusDataItem>>, ImapMailboxStatusError> {
        let mailbox = "INBOX".try_into().expect("valid mailbox");
        let items = vec![StatusDataItemName::Messages, StatusDataItemName::Recent];
        script(
            imap_mailbox_status(Io::<Imap>::new(), HANDLE, mailbox, items),
            steps,
        )
    }

    #[test]
    fn success_returns_items() {
        let reply = b"* STATUS INBOX (MESSAGES 42 RECENT 3)\r\nA1 OK STATUS completed\r\n";
        let steps = [Write(b"A1 STATUS INBOX (MESSAGES RECENT)\r\n"), Read(reply)];
        let out = status(&steps).unwrap();

        assert_eq!(2, out.data.len());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox does not exist\r\n";
        let steps = [Write(b"A1 STATUS INBOX (MESSAGES RECENT)\r\n"), Read(reply)];
        let err = status(&steps).unwrap_err();

        let ImapMailboxStatusError::No(text) = err else {
            panic!("expected ImapMailboxStatusError::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox does not exist");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let steps = [Write(b"A1 STATUS INBOX (MESSAGES RECENT)\r\n"), Read(reply)];
        let err = status(&steps).unwrap_err();

        let ImapMailboxStatusError::Bye(text) = err else {
            panic!("expected ImapMailboxStatusError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
