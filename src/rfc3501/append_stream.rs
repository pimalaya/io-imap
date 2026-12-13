//! # Streamed APPEND
//!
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//!     vocab,
//! };
//! use io_imap::{
//!     rfc3501::{
//!         append::ImapMessageAppendOptions,
//!         append_stream::{
//!             ImapMessageBodyWrite, imap_message_append_stream,
//!         },
//!     },
//! };
//! use io_net::{
//!     NetAnswer, NetError, NetRead, NetReadParams, NetWrite, NetWriteParams,
//! };
//!
//! vocab! {
//!     App, AppYield, AppOutput {
//!         Read(NetRead),
//!         Write(NetWrite),
//!         Random(io_random::RandomBytes),
//!         Body(ImapMessageBodyWrite),
//!     }
//! }
//!
//! fn main() {
//!     let mut stream = TcpStream::connect("localhost:143").unwrap();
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
//!                 AppYield::Random(len) => {
//!                     let mut bytes = vec![0; len];
//!                     getrandom::fill(&mut bytes).unwrap();
//!                     answer.reply(AppOutput::Random(Ok(bytes)));
//!                 }
//!                 AppYield::Write(NetWriteParams { bytes, .. }) => {
//!                     stream.write_all(&bytes).unwrap();
//!                     answer.reply(AppOutput::Write(Ok(())));
//!                 }
//!                 AppYield::Read(NetReadParams { handle, .. }) => {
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
use io_free::{buffer::Handle, io::Io, vocab::Yields};
use io_net::{NetAsk, NetError};
use log::{debug, trace};

use crate::{
    coroutine::{ImapIo, imap_tag_next},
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

/// The empty literal imap-codec announces in place of the message.
const EMPTY_LITERAL: &[u8] = b"{0+}\r\n";

/// Failure causes during the IMAP APPEND streaming flow.
#[derive(Clone, Debug)]
pub enum ImapMessageAppendStreamError {
    /// The command failed.
    Command(ImapCommandError),
    /// The message source delivered fewer octets than the declared
    /// literal length.
    ShortMessage,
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

    let tag = imap_tag_next(io)
        .await
        .map_err(|err| broken(ImapSendError::Random(err)))?;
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
