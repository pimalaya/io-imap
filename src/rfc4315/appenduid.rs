//! IMAP APPEND coroutine returning only the APPENDUID pair (NonZeroU32).
//! Lighter than [`imap_message_append`]; drops EXISTS, and takes the
//! message as a literal built by the caller, a `literal8` included.
//!
//! [`imap_message_append`]: crate::rfc3501::append::imap_message_append
//!
//! # Example
//!
//! Every coroutine runs the same way: a pump over the [`Imap`]
//! vocabulary, its host answering tags, reads and writes.
//!
//! [`Imap`]: crate::coroutine::Imap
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
//!     rfc4315::appenduid::{ImapAppendUidOptions, imap_append_uid},
//!     types::{
//!         core::{Literal, TagGenerator},
//!         extensions::binary::LiteralOrLiteral8,
//!     },
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let mailbox = "INBOX".try_into().unwrap();
//! let message =
//!     LiteralOrLiteral8::Literal(Literal::unvalidated_non_sync(
//!         b"From: a@b\r\nSubject: hi\r\n\r\nhello",
//!     ));
//! let opts = ImapAppendUidOptions::default();
//! let io = Io::<Imap>::new();
//! let coroutine =
//!     pin!(imap_append_uid(io, Handle(0), mailbox, message, opts));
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
//! println!("{:?}", output.unwrap());
//! ```

use core::num::NonZeroU32;

use alloc::vec::Vec;

use imap_codec::imap_types::{
    command::CommandBody, datetime::DateTime, extensions::binary::LiteralOrLiteral8, flag::Flag,
    mailbox::Mailbox, response::Code,
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::{append::ImapMessageAppendError, mailbox::encode_inplace},
    send::imap_send,
};

/// Failure causes during the APPENDUID-only APPEND flow: those of the
/// buffered APPEND, the command being the same.
pub type ImapAppendUidError = ImapMessageAppendError;

/// Options for [`imap_append_uid`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapAppendUidOptions {
    /// Flags set on the appended message; defaults to none.
    pub flags: Vec<Flag<'static>>,
    /// Internal date of the appended message; defaults to the moment
    /// the server receives it.
    pub date: Option<DateTime>,
}

/// APPENDs `message` to `mailbox` and returns the APPENDUID
/// `(uidvalidity, uid)` pair when present.
///
/// The command is logged by name only: its arguments hold the whole
/// message.
pub async fn imap_append_uid<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut mailbox: Mailbox<'_>,
    message: LiteralOrLiteral8<'_>,
    opts: ImapAppendUidOptions,
) -> Result<Option<(NonZeroU32, NonZeroU32)>, ImapAppendUidError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Append {
        mailbox,
        flags: opts.flags,
        date: opts.date,
        message,
    };

    trace!("send IMAP command {}", body.name());

    let out = imap_send(io, handle, body).await?;

    match out.completed::<ImapAppendUidError>()?.code {
        Some(Code::AppendUid { uid_validity, uid }) => Ok(Some((uid_validity, uid))),
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use imap_codec::imap_types::core::Literal;
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc4315::appenduid::*,
    };

    fn append(steps: &[Step<'_>]) -> Result<Option<(NonZeroU32, NonZeroU32)>, ImapAppendUidError> {
        let mailbox = "INBOX".try_into().expect("valid mailbox");
        let message = LiteralOrLiteral8::Literal(Literal::unvalidated_non_sync(b"x"));
        let opts = ImapAppendUidOptions::default();
        let append = imap_append_uid(Io::<Imap>::new(), HANDLE, mailbox, message, opts);
        script(append, steps)
    }

    fn steps(reply: &[u8]) -> [Step<'_>; 4] {
        [
            Write(b"A1 APPEND INBOX {1+}\r\n"),
            Write(b"x"),
            Write(b"\r\n"),
            Read(reply),
        ]
    }

    #[test]
    fn success_with_appenduid_returns_pair() {
        let reply = b"A1 OK [APPENDUID 1700000000 7] APPEND completed\r\n";
        let pair = append(&steps(reply)).unwrap().expect("APPENDUID returned");

        assert_eq!(1700000000, pair.0.get());
        assert_eq!(7, pair.1.get());
    }

    #[test]
    fn success_without_appenduid_returns_none() {
        let reply = b"A1 OK APPEND completed\r\n";
        assert!(append(&steps(reply)).unwrap().is_none());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox is read-only\r\n";
        let err = append(&steps(reply)).unwrap_err();

        let ImapAppendUidError::No(text) = err else {
            panic!("expected ImapAppendUidError::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox is read-only");
    }

    #[test]
    fn bye_returns_bye_error() {
        let err = append(&steps(b"* BYE going down\r\n")).unwrap_err();

        let ImapAppendUidError::Bye(text) = err else {
            panic!("expected ImapAppendUidError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
