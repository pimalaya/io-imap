//! # Streamed FETCH
//!
//! IMAP FETCH body-stream coroutine: fetches one message body and streams
//! it straight to the caller's sink instead of buffering it whole.
//!
//! Targets a single sequence number or UID and requests `BODY.PEEK[]` only
//! (peek so syncing does not set `\Seen`). The response lines around the
//! body are read one by one; the body literal never goes through the
//! codec: the octets already read come to the host as an
//! [`ImapMessageBodyChunk`], and the rest as an [`ImapMessageBodyStream`],
//! which the host moves from the stream straight to its sink. Line
//! reading then resumes for the tagged response.
//!
//! These two requests are not in [`Imap`](crate::coroutine::Imap): the
//! host runs the coroutine over a vocabulary of its own holding them.
//!
//! # Example
//!
//! ```rust,no_run
//! use core::num::NonZeroU32;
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
//!     rfc3501::fetch_stream::{
//!         ImapMessageBodyChunk, ImapMessageBodyStream,
//!         ImapMessageFetchStreamOptions, imap_message_fetch_stream,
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
//!         Chunk(ImapMessageBodyChunk),
//!         Stream(ImapMessageBodyStream),
//!     }
//! }
//!
//! fn main() {
//!     let mut stream = TcpStream::connect("localhost:143").unwrap();
//!     let mut sink = Vec::new();
//!
//!     let id = NonZeroU32::new(42).unwrap();
//!     let opts = ImapMessageFetchStreamOptions {
//!         uid: true,
//!         ..Default::default()
//!     };
//!     let coroutine = pin!(imap_message_fetch_stream(
//!         Io::<App>::new(),
//!         Handle(0),
//!         id,
//!         opts
//!     ));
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
//!                 AppYield::Chunk(bytes) => {
//!                     sink.write_all(&bytes).unwrap();
//!                     answer.reply(AppOutput::Chunk(Ok(())));
//!                 }
//!                 AppYield::Stream((_, len)) => {
//!                     let len = u64::from(len);
//!                     let n = io::copy(
//!                         &mut (&mut stream).take(len),
//!                         &mut sink,
//!                     )
//!                     .unwrap();
//!                     let reply = if n == len {
//!                         Ok(())
//!                     } else {
//!                         Err(NetError::Eof)
//!                     };
//!                     answer.reply(AppOutput::Stream(reply));
//!                 }
//!             },
//!             PumpState::Complete(output) => break output,
//!         }
//!     };
//!
//!     output.unwrap();
//!     println!("fetched {} body octets", sink.len());
//! }
//! ```

use core::{error::Error, fmt, num::NonZeroU32};

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use imap_codec::{
    CommandCodec, ResponseCodec,
    encode::Encoder,
    imap_types::{
        command::{Command, CommandBody},
        core::Tag,
        fetch::{MacroOrMessageDataItemNames, MessageDataItemName},
        response::{StatusKind, Tagged},
        sequence::{SeqOrUid, SequenceSet},
        utils::escape_byte_string,
    },
};
use io_free::{buffer::Handle, io::Io, vocab::Yields};
use io_net::{NetAsk, NetError};
use io_random::RandomError;
use log::{debug, trace};

use crate::{
    coroutine::{ImapIo, imap_tag_next},
    rfc3501::fetch_stream_batch::DEFAULT_MAX_LITERAL_LEN,
    send::{ImapCompletion, ImapStatusError, decode_completion, literal_len},
};

/// Longest response line accepted around the bodies, in octets.
pub(crate) const MAX_LINE_LEN: usize = 1024 * 1024;

/// Failure causes during the IMAP FETCH body-stream flow.
#[derive(Clone, Debug)]
pub enum ImapMessageFetchStreamError {
    /// The server rejected the command with a NO response.
    No(ImapStatusError),
    /// The server rejected the command with a BAD response.
    Bad(ImapStatusError),
    /// The server closed the session with an untagged BYE.
    Bye(String),
    /// The exchange ended without a tagged response from the server.
    MissingTagged,
    /// The socket reached EOF before the declared body octets were all
    /// streamed.
    ShortBody,
    /// A literal announcement appeared in the response trailer, where
    /// only plain lines are expected.
    UnexpectedLiteral,
    /// A response line ran past the given number of octets.
    LineTooLong(usize),
    /// The body announced more octets than its declared size or the
    /// [`max_literal_len`](ImapMessageFetchStreamOptions::max_literal_len).
    LiteralTooLong {
        /// The announced body length.
        len: u32,
        /// The largest length accepted for this body.
        max: u32,
    },
    /// The host failed a request: a read, a write, or a body request
    /// its sink failed.
    ///
    /// The stream is then mid-exchange: close it.
    Net(NetError),
    /// The host gave no random octets for the tag of the command, which
    /// was then never sent.
    Random(RandomError),
}

impl ImapMessageFetchStreamError {
    /// The status of the NO or BAD that refused the command.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::No(status) | Self::Bad(status) => Some(status),
            Self::Bye(_)
            | Self::MissingTagged
            | Self::ShortBody
            | Self::UnexpectedLiteral
            | Self::LineTooLong(_)
            | Self::LiteralTooLong { .. }
            | Self::Net(_)
            | Self::Random(_) => None,
        }
    }

    /// Whether the stream is left closed or inside a response: every
    /// failure but a NO, a BAD or a tag never drawn.
    pub(crate) fn ends_session(&self) -> bool {
        match self {
            Self::No(_) | Self::Bad(_) | Self::Random(_) => false,
            Self::Bye(_)
            | Self::MissingTagged
            | Self::ShortBody
            | Self::UnexpectedLiteral
            | Self::LineTooLong(_)
            | Self::LiteralTooLong { .. }
            | Self::Net(_) => true,
        }
    }
}

impl fmt::Display for ImapMessageFetchStreamError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP FETCH failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP FETCH failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP FETCH failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP FETCH failed: server did not return a tagged response")
            }
            Self::ShortBody => {
                f.write_str("IMAP FETCH failed: stream ended before the declared body length")
            }
            Self::UnexpectedLiteral => {
                f.write_str("IMAP FETCH failed: unexpected literal in response trailer")
            }
            Self::LineTooLong(len) => write!(
                f,
                "IMAP FETCH failed: response line longer than {len} octets"
            ),
            Self::LiteralTooLong { len, max } => write!(
                f,
                "IMAP FETCH failed: body announces {len} octets, over {max}"
            ),
            Self::Net(_) | Self::Random(_) => f.write_str("IMAP FETCH failed"),
        }
    }
}

impl Error for ImapMessageFetchStreamError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            Self::Random(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapFetchBodyError> for ImapMessageFetchStreamError {
    fn from(err: ImapFetchBodyError) -> Self {
        match err {
            ImapFetchBodyError::No(status) => Self::No(status),
            ImapFetchBodyError::Bad(status) => Self::Bad(status),
            ImapFetchBodyError::Bye(text) => Self::Bye(text),
            ImapFetchBodyError::MissingTagged => Self::MissingTagged,
            ImapFetchBodyError::ShortBody => Self::ShortBody,
            ImapFetchBodyError::LineTooLong(max) => Self::LineTooLong(max),
            ImapFetchBodyError::Net(err) => Self::Net(err),
            ImapFetchBodyError::Random(err) => Self::Random(err),
        }
    }
}

/// What fails a FETCH body stream, before each coroutine names it.
pub(crate) enum ImapFetchBodyError {
    No(ImapStatusError),
    Bad(ImapStatusError),
    Bye(String),
    MissingTagged,
    ShortBody,
    LineTooLong(usize),
    Net(NetError),
    Random(RandomError),
}

/// Declares requests answered with `Result<(), NetError>`, routed to the
/// [`body`](crate::body) slot: a host fails one with
/// [`Answer::fail`](io_free::pump::Answer::fail), and a layer forwards it
/// as is.
macro_rules! imap_body_request {
    ($($(#[$doc:meta])* $name:ident($params:ty);)*) => {
        $(
            $(#[$doc])*
            pub enum $name {}

            impl ::io_free::vocab::Request for $name {
                type Params = $params;
                type Output<'a> = ::core::result::Result<(), ::io_net::NetError>;
            }

            impl ::io_free::slot::Route for $name {
                type Slot = $crate::body::ImapMessageBody;
            }

            impl ::io_free::vocab::Fallible for $name {
                type Error = ::io_net::NetError;

                fn fail<'a>(err: ::io_net::NetError) -> Self::Output<'a> {
                    ::core::result::Result::Err(err)
                }
            }

            impl ::io_free::forward::Forward for $name {
                fn forward<V, W, B>(
                    io: ::io_free::io::Io<V>,
                    ask: $params,
                    answer: ::io_free::pump::Answer<'_, W, B>,
                ) -> impl ::core::future::Future<Output = ()>
                where
                    V: ::io_free::vocab::Yields<Self>,
                    W: ::io_free::vocab::Yields<Self>,
                    B: ::io_free::buffer::HostBuffers,
                {
                    ::io_free::forward::owned::<Self, _, _, _, _>(io, ask, answer)
                }
            }
        )*
    };
}

pub(crate) use imap_body_request;

imap_body_request! {
    /// Hands the host body octets the coroutine read past the line
    /// announcing the body, for its sink.
    ///
    /// They are consumed from the host's read buffer: the host writes
    /// them to its sink and replies `Ok(())`, or fails the request when
    /// its sink fails, which fails the coroutine with the network error
    /// variant, the stream left mid-response.
    ImapMessageBodyChunk(Vec<u8>);

    /// Asks the host to move the next `len` octets of the stream `handle`
    /// straight to its sink.
    ///
    /// The coroutine consumed every octet of the body the read buffer
    /// held (handed over as [`ImapMessageBodyChunk`]), so that buffer
    /// holds nothing of the rest: the host reads exactly `len` octets
    /// off the stream, not one more, since what follows belongs to the
    /// response. A host answering it below a layer that holds some of
    /// the stream's octets unread in a buffer of its own moves those
    /// first.
    ///
    /// The host replies `Ok(())` once `len` octets moved, or
    /// `Err(NetError::Eof)` when the stream ends first, which fails the
    /// coroutine as a short body; it fails the request with the error of
    /// its sink or of the stream otherwise.
    ImapMessageBodyStream((Handle, u32));
}

/// What a FETCH body stream asks: a command's, plus the body chunks and
/// streams.
pub trait ImapMessageFetchStreamIo:
    ImapIo + Yields<ImapMessageBodyChunk> + Yields<ImapMessageBodyStream>
{
}

impl<V: ImapIo + Yields<ImapMessageBodyChunk> + Yields<ImapMessageBodyStream>>
    ImapMessageFetchStreamIo for V
{
}

/// Options for [`imap_message_fetch_stream`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImapMessageFetchStreamOptions {
    /// Sends `UID FETCH` instead of `FETCH`.
    pub uid: bool,
    /// Largest body accepted, in octets; [`DEFAULT_MAX_LITERAL_LEN`] by
    /// default.
    pub max_literal_len: u32,
    /// Body size declared by the caller, e.g. from `RFC822.SIZE`.
    ///
    /// A body announcing more octets fails, so a caller facing servers
    /// that miscount pads this size.
    pub size: Option<u32>,
}

impl Default for ImapMessageFetchStreamOptions {
    fn default() -> Self {
        Self {
            uid: false,
            max_literal_len: DEFAULT_MAX_LITERAL_LEN,
            size: None,
        }
    }
}

/// Streams the `BODY.PEEK[]` of message `id` to the host's sink.
///
/// Completes on the tagged response of the command: a missing id
/// completes with no body streamed. The octets read past that response
/// stay unread in the host's buffer, for the next exchange.
pub async fn imap_message_fetch_stream<V: ImapMessageFetchStreamIo>(
    io: Io<V>,
    handle: Handle,
    id: NonZeroU32,
    opts: ImapMessageFetchStreamOptions,
) -> Result<(), ImapMessageFetchStreamError> {
    let body = CommandBody::Fetch {
        sequence_set: SequenceSet::from(SeqOrUid::from(id)),
        macro_or_item_names: MacroOrMessageDataItemNames::MessageDataItemNames(vec![
            MessageDataItemName::BodyExt {
                section: None,
                partial: None,
                peek: true,
            },
        ]),
        uid: opts.uid,
        modifiers: Vec::new(),
    };

    trace!("send IMAP command {body:?}");

    let max = match opts.size {
        Some(size) => size.min(opts.max_literal_len),
        None => opts.max_literal_len,
    };

    let tag = fetch_send(io, handle, body).await?;
    let mut streamed = false;

    while let Some((_, len)) = fetch_next(io, handle, &tag).await? {
        if streamed {
            return Err(ImapMessageFetchStreamError::UnexpectedLiteral);
        }

        let len = literal_max(len, max)
            .map_err(|len| ImapMessageFetchStreamError::LiteralTooLong { len, max })?;

        fetch_body(io, handle, len).await?;
        streamed = true;
    }

    Ok(())
}

/// Asks the tag of the FETCH `body`, writes it, and gives the tag back.
pub(crate) async fn fetch_send<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    body: CommandBody<'_>,
) -> Result<Tag<'static>, ImapFetchBodyError> {
    let tag = imap_tag_next(io)
        .await
        .map_err(ImapFetchBodyError::Random)?;

    let command = Command {
        tag: tag.clone(),
        body,
    };
    let bytes = CommandCodec::new().encode(&command).dump();

    io.write_owned(handle, bytes)
        .await
        .map_err(ImapFetchBodyError::Net)?;

    Ok(tag)
}

/// Reads lines up to the next one announcing a body literal, given with
/// the octets it announces, or up to the completion of the command
/// tagged `tag`, `None` for an OK.
///
/// Every other line is skipped: the `)` closing a body, untagged data,
/// the completion of another command.
pub(crate) async fn fetch_next<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    tag: &Tag<'_>,
) -> Result<Option<(Vec<u8>, usize)>, ImapFetchBodyError> {
    let codec = ResponseCodec::new();

    loop {
        let line = line_read(io, handle).await?;

        if let Some(len) = literal_len(&line) {
            debug!("read fetch body header announcing {len} octets");
            return Ok(Some((line, len)));
        }

        match decode_completion(&codec, &line, tag) {
            None => continue,
            Some(ImapCompletion::Tagged(Tagged { body, .. })) => {
                return match body.kind {
                    StatusKind::Ok => Ok(None),
                    StatusKind::No => Err(ImapFetchBodyError::No(body.into())),
                    StatusKind::Bad => Err(ImapFetchBodyError::Bad(body.into())),
                };
            }
            Some(ImapCompletion::Bye(bye)) => {
                return Err(ImapFetchBodyError::Bye(bye.text.to_string()));
            }
        }
    }
}

/// The announced `len` as a body length, or as the error's length when
/// it is over `max`.
pub(crate) fn literal_max(len: usize, max: u32) -> Result<u32, u32> {
    match u32::try_from(len) {
        Ok(len) if len <= max => Ok(len),
        Ok(len) => Err(len),
        Err(_) => Err(u32::MAX),
    }
}

/// Streams the `len` octets of a body: those the read buffer holds as one
/// chunk, consumed there, then the rest straight off the stream.
pub(crate) async fn fetch_body<V: ImapMessageFetchStreamIo>(
    io: Io<V>,
    handle: Handle,
    len: u32,
) -> Result<(), ImapFetchBodyError> {
    let chunk = io.peek(handle, |mut view| {
        let data = view.data();
        let n = data.len().min(len as usize);
        view.consume(n);
        data[..n].to_vec()
    });
    let chunk = chunk.await;
    let left = len - chunk.len() as u32;

    if !chunk.is_empty() {
        let chunk = io.r#yield::<ImapMessageBodyChunk, _, _>(chunk, |reply| reply);
        chunk.await.map_err(ImapFetchBodyError::Net)?;
    }

    if left == 0 {
        return Ok(());
    }

    debug!("stream {left} fetch body octets");
    let stream = io.r#yield::<ImapMessageBodyStream, _, _>((handle, left), |reply| reply);

    match stream.await {
        Ok(()) => Ok(()),
        Err(NetError::Eof) => Err(ImapFetchBodyError::ShortBody),
        Err(err) => Err(ImapFetchBodyError::Net(err)),
    }
}

/// Reads and consumes the next line, its LF included, capped at
/// [`MAX_LINE_LEN`] octets.
///
/// The search resumes where the last read left it, so an endless line
/// costs neither quadratic time nor unbounded memory.
async fn line_read<V: ImapIo>(io: Io<V>, handle: Handle) -> Result<Vec<u8>, ImapFetchBodyError> {
    let mut searched = 0;

    let read = io.read_until(handle, |mut view| {
        let data = view.data();
        let fresh = data.get(searched..).unwrap_or_default();

        let Some(rel) = fresh.iter().position(|byte| *byte == b'\n') else {
            searched = data.len();

            if searched > MAX_LINE_LEN {
                return Some(Err(ImapFetchBodyError::LineTooLong(MAX_LINE_LEN)));
            }

            return None;
        };

        let nl = searched + rel;

        if nl >= MAX_LINE_LEN {
            return Some(Err(ImapFetchBodyError::LineTooLong(MAX_LINE_LEN)));
        }

        let line = &data[..=nl];
        trace!("read line: {}", escape_byte_string(line));
        view.consume(line.len());
        Some(Ok(line.to_vec()))
    });

    match read.await {
        Ok(line) => line,
        Err(NetError::Eof) => Err(ImapFetchBodyError::MissingTagged),
        Err(err) => Err(ImapFetchBodyError::Net(err)),
    }
}
