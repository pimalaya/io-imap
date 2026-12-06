//! IMAP EXAMINE coroutine: read-only counterpart of SELECT.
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
//!     rfc3501::examine::{
//!         ImapMailboxExamineOptions, imap_mailbox_examine,
//!     },
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let mailbox = "INBOX".try_into().unwrap();
//! let opts = ImapMailboxExamineOptions::default();
//! let coroutine = pin!(imap_mailbox_examine(
//!     Io::<Imap>::new(),
//!     Handle(0),
//!     mailbox,
//!     opts
//! ));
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
//!                 unreachable!("EXAMINE only asks tags, reads and writes")
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data.exists);
//! ```

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use imap_codec::imap_types::{
    command::{CommandBody, SelectParameter},
    mailbox::Mailbox,
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::{
        mailbox::encode_inplace,
        select::{ImapMailboxSelectData, ImapMailboxSelectFetch},
    },
    send::{ImapCommandOutput, ImapSendError, ImapStatusError, imap_command_error, imap_send},
};

/// Decoded EXAMINE response (alias of [`ImapMailboxSelectData`]).
pub type ExamineData = ImapMailboxSelectData;
/// Implicit FETCH item from a QRESYNC EXAMINE (alias of
/// [`ImapMailboxSelectFetch`]).
pub type ExamineFetch = ImapMailboxSelectFetch;

/// Failure causes during the IMAP EXAMINE flow.
#[derive(Clone, Debug)]
pub enum ImapMailboxExamineError {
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

impl fmt::Display for ImapMailboxExamineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP EXAMINE failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP EXAMINE failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP EXAMINE failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP EXAMINE failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP EXAMINE failed"),
        }
    }
}

impl Error for ImapMailboxExamineError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMailboxExamineError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMailboxExamineError);

/// Options for [`imap_mailbox_examine`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMailboxExamineOptions {
    /// SELECT/EXAMINE parameters (RFC 4466), e.g. CONDSTORE/QRESYNC.
    pub parameters: Vec<SelectParameter>,
}

/// Opens `mailbox` read-only with `EXAMINE`; `opts.parameters` opts into
/// CONDSTORE/QRESYNC extras.
pub async fn imap_mailbox_examine<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut mailbox: Mailbox<'_>,
    opts: ImapMailboxExamineOptions,
) -> Result<ImapCommandOutput<ExamineData>, ImapMailboxExamineError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Examine {
        mailbox,
        parameters: opts.parameters,
    };

    trace!("send IMAP command {body:?}");

    let mut out = imap_send(io, handle, body).await?;
    let completion = out.completed::<ImapMailboxExamineError>()?.code.clone();
    let mailbox = ExamineData::from_exchange(&mut out, completion.as_ref());

    Ok(out.output(mailbox))
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::examine::*,
    };

    fn examine(
        steps: &[Step<'_>],
    ) -> Result<ImapCommandOutput<ExamineData>, ImapMailboxExamineError> {
        let opts = ImapMailboxExamineOptions::default();
        let examine = imap_mailbox_examine(Io::<Imap>::new(), HANDLE, Mailbox::Inbox, opts);
        script(examine, steps)
    }

    #[test]
    fn success_collects_response() {
        let reply = b"* FLAGS (\\Seen)\r\n\
            * 42 EXISTS\r\n\
            * 7 RECENT\r\n\
            * OK [UIDVALIDITY 1700] uid validity\r\n\
            A1 OK [READ-ONLY] EXAMINE completed\r\n";
        let data = examine(&[Write(b"A1 EXAMINE INBOX\r\n"), Read(reply)])
            .unwrap()
            .data;

        assert_eq!(Some(42), data.exists);
        assert_eq!(Some(7), data.recent);
        assert_eq!(1700, data.uid_validity.expect("uid validity").get());
        assert!(data.flags.is_some());
        assert_eq!(Some(true), data.read_only);
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox does not exist\r\n";
        let err = examine(&[Write(b"A1 EXAMINE INBOX\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxExamineError::No(text) = err else {
            panic!("expected ImapMailboxExamineError::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox does not exist");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD EXAMINE syntax error\r\n";
        let err = examine(&[Write(b"A1 EXAMINE INBOX\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxExamineError::Bad(text) = err else {
            panic!("expected ImapMailboxExamineError::Bad, got {err:?}");
        };
        assert_eq!(text.text, "EXAMINE syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = examine(&[Write(b"A1 EXAMINE INBOX\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxExamineError::Bye(text) = err else {
            panic!("expected ImapMailboxExamineError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
