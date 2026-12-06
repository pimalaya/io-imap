//! IMAP LIST coroutine returning matched mailbox rows.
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
//!     rfc3501::list::imap_mailbox_list,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let reference = "".try_into().unwrap();
//! let pattern = "*".try_into().unwrap();
//! let io = Io::<Imap>::new();
//! let coroutine =
//!     pin!(imap_mailbox_list(io, Handle(0), reference, pattern));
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
//!             _ => unreachable!("LIST only asks tags, reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use core::{error::Error, fmt, mem};

use alloc::{string::String, vec::Vec};

use imap_codec::imap_types::{
    command::CommandBody,
    core::QuotedChar,
    flag::FlagNameAttribute,
    mailbox::{ListMailbox, Mailbox},
    response::Data,
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::mailbox::{decode_inplace, encode_inplace, encode_list_inplace},
    send::{
        ImapCommandError, ImapCommandOutput, ImapSendError, ImapStatusError, imap_command_error,
        imap_send,
    },
};

/// `(mailbox, hierarchy delimiter, attributes)` rows from LIST or LSUB.
pub type ImapMailboxListing = Vec<(
    Mailbox<'static>,
    Option<QuotedChar>,
    Vec<FlagNameAttribute<'static>>,
)>;

/// Failure causes during the IMAP LIST flow.
#[derive(Clone, Debug)]
pub enum ImapMailboxListError {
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

impl fmt::Display for ImapMailboxListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP LIST failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP LIST failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP LIST failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP LIST failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP LIST failed"),
        }
    }
}

impl Error for ImapMailboxListError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMailboxListError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMailboxListError);

/// Lists the mailboxes matching `mailbox_wildcard` under `reference` with
/// `LIST`.
pub async fn imap_mailbox_list<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut reference: Mailbox<'_>,
    mut mailbox_wildcard: ListMailbox<'_>,
) -> Result<ImapCommandOutput<ImapMailboxListing>, ImapMailboxListError> {
    encode_inplace(&mut reference);
    encode_list_inplace(&mut mailbox_wildcard);

    let body = CommandBody::List {
        reference,
        mailbox_wildcard,
    };

    trace!("send IMAP command {body:?}");

    imap_send_listing(io, handle, body).await
}

/// Sends the LIST or LSUB `body` and returns the rows of its own kind its
/// response held, their names decoded from modified UTF-7, on its tagged
/// OK.
///
/// Shared by LIST and LSUB.
pub(crate) async fn imap_send_listing<V: ImapIo, E: ImapCommandError>(
    io: Io<V>,
    handle: Handle,
    body: CommandBody<'_>,
) -> Result<ImapCommandOutput<ImapMailboxListing>, E> {
    let lsub = matches!(body, CommandBody::Lsub { .. });

    let mut out = imap_send(io, handle, body).await?;
    out.completed::<E>()?;

    let mut rows = Vec::new();

    for data in mem::take(&mut out.data) {
        let (mut mailbox, delimiter, items) = match data {
            Data::List {
                items,
                delimiter,
                mailbox,
            } if !lsub => (mailbox, delimiter, items),
            Data::Lsub {
                items,
                delimiter,
                mailbox,
            } if lsub => (mailbox, delimiter, items),
            _ => continue,
        };

        decode_inplace(&mut mailbox);
        rows.push((mailbox, delimiter, items));
    }

    Ok(out.output(rows))
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::list::*,
    };

    fn list(
        steps: &[Step<'_>],
    ) -> Result<ImapCommandOutput<ImapMailboxListing>, ImapMailboxListError> {
        let reference = "".try_into().expect("valid reference");
        let pattern = "*".try_into().expect("valid pattern");
        script(
            imap_mailbox_list(Io::<Imap>::new(), HANDLE, reference, pattern),
            steps,
        )
    }

    #[test]
    fn success_returns_rows() {
        let reply = b"* LIST (\\HasNoChildren) \"/\" INBOX\r\n\
            * LIST (\\HasNoChildren) \"/\" Archive\r\n\
            A1 OK LIST completed\r\n";
        let rows = list(&[Write(b"A1 LIST \"\" \"*\"\r\n"), Read(reply)]).unwrap();

        assert_eq!(2, rows.data.len());
        assert!(rows.skipped.is_empty());
    }

    #[test]
    fn skipped_row_is_returned_beside_the_rows() {
        let skipped = b"* LIST (\\HasNoChildren) \"//\" Archive\r\n";
        let reply = [
            b"* LIST (\\HasNoChildren) \"/\" INBOX\r\n".as_slice(),
            skipped,
            b"A1 OK LIST completed\r\n",
        ]
        .concat();
        let rows = list(&[Write(b"A1 LIST \"\" \"*\"\r\n"), Read(&reply)]).unwrap();

        assert_eq!(1, rows.data.len());
        assert_eq!(1, rows.skipped.len());
        assert_eq!(skipped, &**rows.skipped[0].declassify());
    }

    #[test]
    fn modified_utf7_names_are_decoded() {
        let reply = b"* LIST () \"/\" \"Notes/&BBEEQAQ+BEgENQQ9BEs-\"\r\n\
            A1 OK LIST completed\r\n";
        let rows = list(&[Write(b"A1 LIST \"\" \"*\"\r\n"), Read(reply)]).unwrap();

        let expected = Mailbox::try_from("Notes/Брошены".to_string()).unwrap();
        assert_eq!(expected, rows.data[0].0);
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO not allowed\r\n";
        let err = list(&[Write(b"A1 LIST \"\" \"*\"\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxListError::No(text) = err else {
            panic!("expected ImapMailboxListError::No, got {err:?}");
        };
        assert_eq!(text.text, "not allowed");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = list(&[Write(b"A1 LIST \"\" \"*\"\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxListError::Bye(text) = err else {
            panic!("expected ImapMailboxListError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
