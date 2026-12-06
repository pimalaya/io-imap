//! IMAP APPEND coroutine returning the EXISTS count and APPENDUID pair.
//!
//! Buffered: the whole message is held in memory. For large messages,
//! stream it with [`super::append_stream`] instead.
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
//!     rfc3501::append::{ImapMessageAppendOptions, imap_message_append},
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let message = b"From: a@b\r\nSubject: hi\r\n\r\nhello".to_vec();
//! let mailbox = "INBOX".try_into().unwrap();
//! let opts = ImapMessageAppendOptions::default();
//! let append = imap_message_append(
//!     Io::<Imap>::new(),
//!     Handle(0),
//!     mailbox,
//!     message,
//!     opts,
//! );
//! let coroutine = pin!(append);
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
//!                 unreachable!("APPEND only asks tags, reads and writes")
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! let (exists, appenduid) = output.unwrap();
//! println!("exists={exists:?} appenduid={appenduid:?}");
//! ```

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use imap_codec::imap_types::{
    command::CommandBody,
    core::Literal,
    datetime::DateTime,
    extensions::binary::LiteralOrLiteral8,
    flag::Flag,
    mailbox::Mailbox,
    response::{Code, Data},
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::mailbox::encode_inplace,
    send::{ImapSendError, ImapStatusError, imap_command_error, imap_send},
};

/// `(EXISTS count, APPENDUID (uid_validity, uid))`.
pub type ImapMessageAppendOutput = (Option<u32>, Option<(u32, u32)>);

/// Failure causes during the IMAP APPEND flow.
#[derive(Clone, Debug)]
pub enum ImapMessageAppendError {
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

impl fmt::Display for ImapMessageAppendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP APPEND failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP APPEND failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP APPEND failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP APPEND failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP APPEND failed"),
        }
    }
}

impl Error for ImapMessageAppendError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMessageAppendError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMessageAppendError);

/// Options shared by the buffered and streaming APPEND coroutines.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMessageAppendOptions {
    /// Flags set on the appended message. Defaults to none.
    pub flags: Vec<Flag<'static>>,
    /// Internal date set on the appended message. Defaults to the
    /// server reception time.
    pub date: Option<DateTime>,
    /// Send a non-synchronising literal (`{N+}`) instead of waiting for the
    /// server continuation.
    ///
    /// Requires LITERAL+ / LITERAL-, and forfeits early rejection, so it is
    /// best kept for small messages. Defaults to a synchronising `{N}`
    /// literal.
    pub non_sync: bool,
}

/// Appends the whole `message` to `mailbox` with `APPEND`.
///
/// The message is moved into the command, so the encoder's copy is the
/// only one added to the heap; the command is logged by name only.
pub async fn imap_message_append<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut mailbox: Mailbox<'_>,
    message: Vec<u8>,
    opts: ImapMessageAppendOptions,
) -> Result<ImapMessageAppendOutput, ImapMessageAppendError> {
    encode_inplace(&mut mailbox);

    let literal = if opts.non_sync {
        Literal::unvalidated_non_sync(message)
    } else {
        Literal::unvalidated(message)
    };

    let body = CommandBody::Append {
        mailbox,
        flags: opts.flags,
        date: opts.date,
        message: LiteralOrLiteral8::Literal(literal),
    };

    trace!("send IMAP command {}", body.name());

    let out = imap_send(io, handle, body).await?;
    let completion = out.completed::<ImapMessageAppendError>()?;

    let appenduid = match completion.code {
        Some(Code::AppendUid { uid_validity, uid }) => Some((uid_validity.get(), uid.get())),
        _ => None,
    };

    let exists = out.data.iter().rev().find_map(|data| match data {
        Data::Exists(count) => Some(*count),
        _ => None,
    });

    Ok((exists, appenduid))
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use imap_codec::imap_types::response::StatusKind;
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::append::*,
    };

    fn append(
        opts: ImapMessageAppendOptions,
        steps: &[Step<'_>],
    ) -> Result<ImapMessageAppendOutput, ImapMessageAppendError> {
        let io = Io::<Imap>::new();
        let append = imap_message_append(io, HANDLE, Mailbox::Inbox, b"hi".to_vec(), opts);
        script(append, steps)
    }

    /// Synchronising literal: the body waits for `+`, a write of its
    /// own.
    #[test]
    fn sync_success_with_appenduid_returns_pair() {
        let steps = [
            Write(b"A1 APPEND INBOX {2}\r\n"),
            Read(b"+ go\r\n"),
            Write(b"hi"),
            Write(b"\r\n"),
            Read(b"* 1 EXISTS\r\nA1 OK [APPENDUID 1700000000 7] APPEND completed\r\n"),
        ];
        let (exists, appenduid) = append(Default::default(), &steps).unwrap();

        assert_eq!(Some(1), exists);
        assert_eq!(Some((1700000000, 7)), appenduid);
    }

    #[test]
    fn non_sync_sends_body_without_waiting() {
        let opts = ImapMessageAppendOptions {
            non_sync: true,
            ..Default::default()
        };
        let steps = [
            Write(b"A1 APPEND INBOX {2+}\r\n"),
            Write(b"hi"),
            Write(b"\r\n"),
            Read(b"A1 OK APPEND completed\r\n"),
        ];
        let (exists, appenduid) = append(opts, &steps).unwrap();

        assert!(exists.is_none());
        assert!(appenduid.is_none());
    }

    /// The server rejects at the continuation point.
    #[test]
    fn tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 APPEND INBOX {2}\r\n"),
            Read(b"A1 NO [TRYCREATE] mailbox does not exist\r\n"),
        ];
        let err = append(Default::default(), &steps).unwrap_err();

        assert_eq!(
            "IMAP APPEND failed: NO mailbox does not exist",
            err.to_string()
        );

        let ImapMessageAppendError::No(status) = err else {
            panic!("expected ImapMessageAppendError::No, got {err:?}");
        };
        assert_eq!(StatusKind::No, status.kind);
        assert_eq!(Some(Code::TryCreate), status.code);
        assert_eq!(status.text, "mailbox does not exist");
    }

    #[test]
    fn bye_returns_bye_error() {
        let steps = [
            Write(b"A1 APPEND INBOX {2}\r\n"),
            Read(b"* BYE shutting down\r\n"),
        ];
        let err = append(Default::default(), &steps).unwrap_err();

        let ImapMessageAppendError::Bye(text) = err else {
            panic!("expected ImapMessageAppendError::Bye, got {err:?}");
        };
        assert_eq!(text, "shutting down");
    }
}
