//! IMAP CREATE coroutine creating a new mailbox.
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
//!     rfc3501::create::imap_mailbox_create,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let mailbox = "Archive".try_into().unwrap();
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_mailbox_create(io, Handle(0), mailbox));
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
//!                 unreachable!("CREATE only asks tags, reads and writes")
//!             }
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
    rfc3501::mailbox::encode_inplace,
    send::{ImapCommandError, ImapSendError, ImapStatusError, imap_command_error, imap_send},
};

/// Failure causes during the IMAP CREATE flow.
#[derive(Clone, Debug)]
pub enum ImapMailboxCreateError {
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

impl fmt::Display for ImapMailboxCreateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP CREATE failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP CREATE failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP CREATE failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP CREATE failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP CREATE failed"),
        }
    }
}

impl Error for ImapMailboxCreateError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMailboxCreateError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMailboxCreateError);

/// Creates `mailbox` with `CREATE`.
pub async fn imap_mailbox_create<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut mailbox: Mailbox<'_>,
) -> Result<(), ImapMailboxCreateError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Create { mailbox };
    trace!("send IMAP command {body:?}");

    imap_send_ok(io, handle, body).await
}

/// Sends `body` and returns nothing on its tagged OK, or the error of its
/// BYE, of its NO or BAD, or of its missing completion.
///
/// Shared by the commands returning nothing: CREATE, DELETE, RENAME,
/// SUBSCRIBE, UNSUBSCRIBE, CLOSE and UNSELECT.
pub(crate) async fn imap_send_ok<V: ImapIo, E: ImapCommandError>(
    io: Io<V>,
    handle: Handle,
    body: CommandBody<'_>,
) -> Result<(), E> {
    imap_send(io, handle, body).await?.completed::<E>()?;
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
        rfc3501::create::*,
    };

    fn create(steps: &[Step<'_>]) -> Result<(), ImapMailboxCreateError> {
        let mailbox = "Archive".try_into().expect("valid mailbox");
        script(
            imap_mailbox_create(Io::<Imap>::new(), HANDLE, mailbox),
            steps,
        )
    }

    #[test]
    fn success_returns_ok() {
        let reply = b"A1 OK CREATE completed\r\n";
        create(&[Write(b"A1 CREATE Archive\r\n"), Read(reply)]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox already exists\r\n";
        let err = create(&[Write(b"A1 CREATE Archive\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxCreateError::No(text) = err else {
            panic!("expected ImapMailboxCreateError::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox already exists");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD CREATE syntax error\r\n";
        let err = create(&[Write(b"A1 CREATE Archive\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxCreateError::Bad(text) = err else {
            panic!("expected ImapMailboxCreateError::Bad, got {err:?}");
        };
        assert_eq!(text.text, "CREATE syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = create(&[Write(b"A1 CREATE Archive\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxCreateError::Bye(text) = err else {
            panic!("expected ImapMailboxCreateError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
