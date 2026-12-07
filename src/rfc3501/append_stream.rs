//! IMAP APPEND coroutine streaming the message body and returning the
//! EXISTS count and APPENDUID pair.
//!
//! The body is never held whole: [`imap_message_append_stream`] takes only
//! the octet count (IMAP declares it up front in the literal), and asks
//! the host with [`ImapMessageBodyWrite`] to pump the octets straight from
//! its own source to the stream. Use
//! [`imap_message_append`](super::append::imap_message_append) when the
//! whole message already fits in memory.
//!
//! [`ImapMessageBodyWrite`] is not in [`Imap`](crate::coroutine::Imap):
//! the host runs the coroutine over a vocabulary of its own holding it.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::{
//!     io::{self, Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//! };
//!
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetError, NetRead, NetWrite},
//!     pump::{Pump, PumpState},
//!     vocab,
//! };
//! use io_imap::{
//!     coroutine::ImapTagNext,
//!     rfc3501::{
//!         append::ImapMessageAppendOptions,
//!         append_stream::{
//!             ImapMessageBodyWrite, imap_message_append_stream,
//!         },
//!     },
//!     types::core::TagGenerator,
//! };
//!
//! vocab! {
//!     App, AppYield, AppOutput {
//!         Read(NetRead),
//!         Write(NetWrite),
//!         Tag(ImapTagNext),
//!         Body(ImapMessageBodyWrite),
//!     }
//! }
//!
//! fn main() {
//!     let mut stream = TcpStream::connect("localhost:143").unwrap();
//!     let mut tags = TagGenerator::new();
//!
//!     let message: &[u8] = b"From: a@b\r\nSubject: hi\r\n\r\nhello";
//!     let mut source = message;
//!     let mailbox = "INBOX".try_into().unwrap();
//!     let opts = ImapMessageAppendOptions::default();
//!     let len = message.len() as u32;
//!     let append = imap_message_append_stream(
//!         Io::<App>::new(),
//!         Handle(0),
//!         mailbox,
//!         len,
//!         opts,
//!     );
//!     let coroutine = pin!(append);
//!     let buffer = ReadBuffer::new(4096, 1024 * 1024);
//!     let mut pump = Pump::<App, _, _>::new(coroutine, buffer);
//!
//!     let output = loop {
//!         match pump.resume() {
//!             PumpState::Yielded {
//!                 request,
//!                 mut answer,
//!             } => match request {
//!                 AppYield::Tag(()) => {
//!                     answer.reply(AppOutput::Tag(tags.generate()))
//!                 }
//!                 AppYield::Write((_, bytes)) => {
//!                     stream.write_all(&bytes).unwrap();
//!                     answer.reply(AppOutput::Write(Ok(())));
//!                 }
//!                 AppYield::Read((handle, _)) => {
//!                     let n = stream
//!                         .read(answer.spare(handle).unwrap())
//!                         .unwrap();
//!                     answer.filled(handle, n);
//!                 }
//!                 AppYield::Body((_, len)) => {
//!                     let len = u64::from(len);
//!                     let n = io::copy(
//!                         &mut (&mut source).take(len),
//!                         &mut stream,
//!                     )
//!                     .unwrap();
//!                     let reply = if n == len {
//!                         Ok(())
//!                     } else {
//!                         Err(NetError::Eof)
//!                     };
//!                     answer.reply(AppOutput::Body(reply));
//!                 }
//!             },
//!             PumpState::Complete(output) => break output,
//!         }
//!     };
//!
//!     let (exists, appenduid) = output.unwrap();
//!     println!("exists={exists:?} appenduid={appenduid:?}");
//! }
//! ```

use core::{error::Error, fmt};

use alloc::{boxed::Box, format, vec::Vec};

use imap_codec::{
    CommandCodec,
    encode::{Encoder, Fragment},
    imap_types::{
        command::{Command, CommandBody},
        core::Literal,
        extensions::binary::LiteralOrLiteral8,
        mailbox::Mailbox,
        response::{Code, Data},
    },
};
use io_free::{
    io::Io,
    net::{Handle, NetError},
    vocab::Yields,
};
use log::{debug, trace};

use crate::{
    coroutine::{ImapIo, ImapTagNext},
    rfc3501::{
        append::{ImapMessageAppendOptions, ImapMessageAppendOutput},
        fetch_stream::imap_body_request,
        mailbox::encode_inplace,
    },
    send::{
        ImapCommandError, ImapCommandFailure, ImapSendBudget, ImapSendError, ImapStatusError,
        imap_receive,
    },
};

imap_body_request! {
    /// Asks the host to write exactly `len` octets of the message from
    /// its own source to the stream `handle`: the literal of the APPEND.
    ///
    /// The host replies `Ok(())` once `len` octets are written, or
    /// `Err(NetError::Eof)` when its source holds fewer, which fails the
    /// coroutine with
    /// [`ShortMessage`](ImapMessageAppendStreamError::ShortMessage); it
    /// fails the request with the error of its source or of the stream
    /// otherwise. Either way the server still waits for the rest of the
    /// literal: close the stream.
    ImapMessageBodyWrite((Handle, u32));
}

/// What a streamed APPEND asks: a command's, plus the body written from
/// the host's source.
pub trait ImapMessageAppendStreamIo: ImapIo + Yields<ImapMessageBodyWrite> {}

impl<V: ImapIo + Yields<ImapMessageBodyWrite>> ImapMessageAppendStreamIo for V {}

/// Failure causes during the IMAP APPEND streaming flow.
#[derive(Clone, Debug)]
pub enum ImapMessageAppendStreamError {
    /// The command failed.
    Command(ImapCommandError),
    /// The message source delivered fewer octets than the declared
    /// literal length.
    ShortMessage,
}

impl fmt::Display for ImapMessageAppendStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::ShortMessage => f.write_str(
                "IMAP APPEND failed: message source delivered fewer octets than declared",
            ),
        }
    }
}

impl Error for ImapMessageAppendStreamError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::ShortMessage => None,
        }
    }
}

impl From<ImapCommandError> for ImapMessageAppendStreamError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

impl ImapMessageAppendStreamError {
    /// The status of the NO or BAD that refused the command.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Command(err) => err.status(),
            Self::ShortMessage => None,
        }
    }

    /// Whether the server closed the session with BYE, or the source
    /// ran short, leaving the literal half sent.
    pub(crate) fn ends_session(&self) -> bool {
        match self {
            Self::Command(err) => err.is_bye(),
            Self::ShortMessage => true,
        }
    }
}

/// The empty literal imap-codec announces in place of the message.
const EMPTY_LITERAL: &[u8] = b"{0+}\r\n";

/// Appends a `len`-octet message to `mailbox` with `APPEND`, the host
/// writing its octets.
///
/// The body octets never pass through the coroutine: it writes the
/// command line, waits for the continuation request unless
/// [`non_sync`](ImapMessageAppendOptions::non_sync) is set, asks
/// [`ImapMessageBodyWrite`] for exactly `len` octets, then writes the line
/// end closing the command and reads its completion.
///
/// A completion read in place of the continuation request refuses the
/// append before any octet is written: an `OK` there fails as `BAD`, the
/// literal never sent.
pub async fn imap_message_append_stream<V: ImapMessageAppendStreamIo>(
    io: Io<V>,
    handle: Handle,
    mut mailbox: Mailbox<'_>,
    len: u32,
    opts: ImapMessageAppendOptions,
) -> Result<ImapMessageAppendOutput, ImapMessageAppendStreamError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Append {
        mailbox,
        flags: opts.flags,
        date: opts.date,
        message: LiteralOrLiteral8::Literal(Literal::unvalidated_non_sync(Vec::new())),
    };

    trace!("send IMAP command {body:?}");

    let name = body.name();
    let failed = |failure| ImapCommandError {
        command: name,
        failure,
    };
    let broken = |err| failed(ImapCommandFailure::Send(err));

    let tag = io.r#yield::<ImapTagNext, _, _>((), |tag| tag).await;
    let command = Command {
        tag: tag.clone(),
        body,
    };
    let (header, crlf) = header_split(command, len, opts.non_sync);

    let written = io.write_owned(handle, header).await;
    written.map_err(|err| broken(ImapSendError::Net(err)))?;

    if !opts.non_sync {
        debug!("await append continuation");
        let budget = ImapSendBudget::default();
        let received = imap_receive(io, handle, tag.clone(), budget).await;
        let out = received.map_err(broken)?;

        if out.continuation_request.is_none() {
            let status = out.completed(name)?;
            let status = Box::new(status.clone().into());
            return Err(failed(ImapCommandFailure::Bad(status)).into());
        }
    }

    debug!("stream {len} append body octets");
    let body = io.r#yield::<ImapMessageBodyWrite, _, _>((handle, len), |reply| reply);

    match body.await {
        Ok(()) => {}
        Err(NetError::Eof) => return Err(ImapMessageAppendStreamError::ShortMessage),
        Err(err) => return Err(broken(ImapSendError::Net(err)).into()),
    }

    let written = io.write_owned(handle, crlf).await;
    written.map_err(|err| broken(ImapSendError::Net(err)))?;

    let received = imap_receive(io, handle, tag, ImapSendBudget::default()).await;
    let out = received.map_err(broken)?;

    let appenduid = match out.completed(name)?.code {
        Some(Code::AppendUid { uid_validity, uid }) => Some((uid_validity.get(), uid.get())),
        _ => None,
    };

    let exists = out.data.iter().rev().find_map(|data| match data {
        Data::Exists(count) => Some(*count),
        _ => None,
    });

    Ok((exists, appenduid))
}

/// The APPEND `command` encoded around its message literal: the request
/// line announcing `len` octets, and the line end following them.
///
/// The command is encoded with an empty literal, then the announcement
/// is spliced with the real count, synchronising unless `non_sync`:
/// streaming keeps the message body out of the encoder. A mailbox
/// literal (rare) precedes the message one and stays inline in the
/// request line.
fn header_split(command: Command<'_>, len: u32, non_sync: bool) -> (Vec<u8>, Vec<u8>) {
    let fragments: Vec<Fragment> = CommandCodec::new().encode(&command).collect();

    let last = fragments
        .iter()
        .rposition(|fragment| matches!(fragment, Fragment::Literal { .. }))
        .expect("APPEND always encodes a message literal");

    let mut header = Vec::new();
    let mut crlf = Vec::new();

    for (index, fragment) in fragments.into_iter().enumerate() {
        match fragment {
            Fragment::Line { data } if index < last => header.extend(data),
            Fragment::Line { data } => crlf.extend(data),
            Fragment::Literal { data, .. } if index < last => header.extend(data),
            Fragment::Literal { .. } => {}
        }
    }

    debug_assert!(header.ends_with(EMPTY_LITERAL));
    header.truncate(header.len() - EMPTY_LITERAL.len());

    let plus = if non_sync { "+" } else { "" };
    header.extend_from_slice(format!("{{{len}{plus}}}\r\n").as_bytes());

    (header, crlf)
}

#[cfg(test)]
mod tests {
    use alloc::{
        string::{String, ToString},
        vec,
    };

    use imap_codec::imap_types::response::StatusKind;
    use io_free::io::Io;

    use crate::{
        client::ImapClientError,
        coroutine::script::HANDLE,
        rfc3501::{
            append_stream::*,
            fetch_stream::script::{ImapStream, Step, Step::*, script},
        },
    };

    fn append(
        opts: ImapMessageAppendOptions,
        steps: &[Step<'_>],
    ) -> Result<ImapMessageAppendOutput, ImapMessageAppendStreamError> {
        let io = Io::<ImapStream>::new();
        let append = imap_message_append_stream(io, HANDLE, Mailbox::Inbox, 15, opts);
        script(append, steps)
    }

    fn non_sync() -> ImapMessageAppendOptions {
        ImapMessageAppendOptions {
            non_sync: true,
            ..Default::default()
        }
    }

    #[test]
    fn sync_success_with_appenduid_returns_pair() {
        let steps = [
            Write(b"A1 APPEND INBOX {15}\r\n"),
            Read(b"+ Ready for literal data\r\n"),
            Upload(15),
            Write(b"\r\n"),
            Read(b"* 42 EXISTS\r\nA1 OK [APPENDUID 1700000000 7] APPEND completed\r\n"),
        ];
        let (exists, appenduid) = append(Default::default(), &steps).unwrap();

        assert_eq!(Some(42), exists);
        assert_eq!(Some((1700000000, 7)), appenduid);
    }

    /// No continuation read: the body streams straight away.
    #[test]
    fn non_sync_streams_without_continuation() {
        let steps = [
            Write(b"A1 APPEND INBOX {15+}\r\n"),
            Upload(15),
            Write(b"\r\n"),
            Read(b"A1 OK APPEND completed\r\n"),
        ];
        let (exists, appenduid) = append(non_sync(), &steps).unwrap();

        assert!(exists.is_none());
        assert!(appenduid.is_none());
    }

    #[test]
    fn continuation_no_returns_no_error() {
        let steps = [
            Write(b"A1 APPEND INBOX {15}\r\n"),
            Read(b"A1 NO [OVERQUOTA] over quota\r\n"),
        ];
        let err = append(Default::default(), &steps).unwrap_err();

        assert_eq!("IMAP APPEND failed: NO over quota", err.to_string());

        let ImapMessageAppendStreamError::Command(ImapCommandError {
            command: "APPEND",
            failure: ImapCommandFailure::No(status),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(StatusKind::No, status.kind);
        assert_eq!(Some(Code::OverQuota), status.code);
        assert_eq!("over quota", status.text);
    }

    /// The host's source holds fewer octets than declared.
    #[test]
    fn short_stream_returns_short_message_error() {
        let steps = [
            Write(b"A1 APPEND INBOX {15}\r\n"),
            Read(b"+ go\r\n"),
            UploadShort(15),
        ];
        let err = append(Default::default(), &steps).unwrap_err();

        assert!(matches!(err, ImapMessageAppendStreamError::ShortMessage));
    }

    #[test]
    fn bye_returns_bye_error() {
        let steps = [
            Write(b"A1 APPEND INBOX {15}\r\n"),
            Read(b"+ go\r\n"),
            Upload(15),
            Write(b"\r\n"),
            Read(b"* BYE shutting down\r\n"),
        ];
        let err = append(Default::default(), &steps).unwrap_err();

        let ImapMessageAppendStreamError::Command(ImapCommandError {
            command: "APPEND",
            failure: ImapCommandFailure::Bye(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "shutting down");
    }

    /// An untagged response before the continuation request leaves the
    /// body waiting: it streams once `+` is read.
    #[test]
    fn untagged_before_continuation_keeps_waiting() {
        let steps = [
            Write(b"A1 APPEND INBOX {15}\r\n"),
            Read(b"* OK [ALERT] mailbox almost full\r\n"),
            Read(b"+ go\r\n"),
            Upload(15),
            Write(b"\r\n"),
            Read(b"A1 OK done\r\n"),
        ];

        append(Default::default(), &steps).unwrap();
    }

    /// An OK in place of the continuation request refuses the append,
    /// the literal never sent.
    #[test]
    fn ok_before_continuation_returns_bad_error() {
        let steps = [
            Write(b"A1 APPEND INBOX {15}\r\n"),
            Read(b"A1 OK nothing to do\r\n"),
        ];
        let err = append(Default::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapMessageAppendStreamError::Command(ImapCommandError {
                command: "APPEND",
                failure: ImapCommandFailure::Bad(_)
            })
        ));
    }

    /// The script failing an APPEND, the messages of its error, the kind
    /// of its status and whether the connection is lost.
    type Failure<'a> = (Vec<Step<'a>>, &'a [&'a str], Option<StatusKind>, bool);

    /// A failed streamed APPEND names the command and says each level
    /// once, before its literal and after it; the client reads its status
    /// and its lost connection.
    #[test]
    fn a_failed_append_names_itself_and_says_each_level_once() {
        const NO: Option<StatusKind> = Some(StatusKind::No);
        const BAD: Option<StatusKind> = Some(StatusKind::Bad);

        let refused = |reply| vec![Write(b"A1 APPEND INBOX {15}\r\n"), Read(reply)];
        let sent = |reply| {
            vec![
                Write(b"A1 APPEND INBOX {15}\r\n"),
                Read(b"+ go\r\n"),
                Upload(15),
                Write(b"\r\n"),
                Read(reply),
            ]
        };

        let rows: [Failure<'_>; 11] = [
            (
                refused(b"A1 NO [OVERQUOTA] refused\r\n"),
                &["IMAP APPEND failed: NO refused"],
                NO,
                false,
            ),
            (
                refused(b"A1 BAD refused\r\n"),
                &["IMAP APPEND failed: BAD refused"],
                BAD,
                false,
            ),
            (
                refused(b"* BYE going down\r\n"),
                &["IMAP APPEND failed: BYE going down"],
                None,
                true,
            ),
            (
                refused(b""),
                &[
                    "IMAP APPEND failed",
                    "Reached unexpected EOF on IMAP stream",
                ],
                None,
                true,
            ),
            (
                refused(b"A1 ?\r\n"),
                &["IMAP APPEND failed", "Decode IMAP response error"],
                None,
                false,
            ),
            (
                sent(b"A1 NO [OVERQUOTA] refused\r\n"),
                &["IMAP APPEND failed: NO refused"],
                NO,
                false,
            ),
            (
                sent(b"A1 BAD refused\r\n"),
                &["IMAP APPEND failed: BAD refused"],
                BAD,
                false,
            ),
            (
                sent(b"* BYE going down\r\n"),
                &["IMAP APPEND failed: BYE going down"],
                None,
                true,
            ),
            (
                sent(b"+ go ahead\r\n"),
                &["IMAP APPEND failed: server did not return a tagged response"],
                None,
                false,
            ),
            (
                sent(b""),
                &[
                    "IMAP APPEND failed",
                    "Reached unexpected EOF on IMAP stream",
                ],
                None,
                true,
            ),
            (
                sent(b"A1 ?\r\n"),
                &["IMAP APPEND failed", "Decode IMAP response error"],
                None,
                false,
            ),
        ];

        for (steps, messages, status, lost) in rows {
            let err = append(Default::default(), &steps).unwrap_err();
            let mut chain: Vec<String> = Vec::new();
            let mut level: Option<&dyn Error> = Some(&err);

            while let Some(err) = level {
                chain.push(err.to_string());
                level = err.source();
            }

            assert_eq!(messages, chain, "{err:?}");

            let err = ImapClientError::from(err);
            let kind = err.status().map(|status| status.kind);

            assert_eq!(status, kind, "status of {err:?}");
            assert_eq!(lost, err.is_connection_lost(), "lost on {err:?}");
        }
    }

    /// The completion's bytes are read up to its line end: what follows
    /// stays unread for the next exchange.
    #[test]
    fn bytes_past_completion_stay_unread() {
        let steps = [
            Write(b"A1 APPEND INBOX {15+}\r\n"),
            Upload(15),
            Write(b"\r\n"),
            Read(b"A1 OK done\r\n* 3 EXISTS\r\n"),
        ];
        let io = Io::<ImapStream>::new();
        let append = imap_message_append_stream(io, HANDLE, Mailbox::Inbox, 15, non_sync());
        let run = crate::rfc3501::fetch_stream::script::run(append, &steps);

        run.output.unwrap();
        assert_eq!(b"* 3 EXISTS\r\n", run.unread.as_slice());
    }
}
