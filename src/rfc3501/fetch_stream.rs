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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetError, NetRead, NetWrite},
//!     pump::{Pump, PumpState},
//!     vocab,
//! };
//! use io_imap::{
//!     coroutine::ImapTagNext,
//!     rfc3501::fetch_stream::{
//!         ImapMessageBodyChunk, ImapMessageBodyStream,
//!         ImapMessageFetchStreamOptions, imap_message_fetch_stream,
//!     },
//!     types::core::TagGenerator,
//! };
//!
//! vocab! {
//!     App, AppYield, AppOutput {
//!         Read(NetRead),
//!         Write(NetWrite),
//!         Tag(ImapTagNext),
//!         Chunk(ImapMessageBodyChunk),
//!         Stream(ImapMessageBodyStream),
//!     }
//! }
//!
//! fn main() {
//!     let mut stream = TcpStream::connect("localhost:143").unwrap();
//!     let mut tags = TagGenerator::new();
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
use io_free::{
    io::Io,
    net::{Handle, NetError},
    vocab::Yields,
};
use log::{debug, trace};

use crate::{
    coroutine::{ImapIo, ImapTagNext},
    rfc3501::fetch_stream_batch::DEFAULT_MAX_LITERAL_LEN,
    send::{ImapCompletion, ImapStatusError, decode_completion, literal_len},
};

/// Declares requests answered with `Result<(), NetError>`: a host fails
/// one with [`Answer::fail`](io_free::pump::Answer::fail), and a layer
/// forwards it as is.
macro_rules! imap_body_request {
    ($($(#[$doc:meta])* $name:ident($params:ty);)*) => {
        $(
            $(#[$doc])*
            pub enum $name {}

            impl ::io_free::vocab::Request for $name {
                type Params = $params;
                type Output<'a> = ::core::result::Result<(), ::io_free::net::NetError>;
            }

            impl ::io_free::net::NetFallible for $name {
                fn fail<'a>(err: ::io_free::net::NetError) -> Self::Output<'a> {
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
            Self::Net(_) => f.write_str("IMAP FETCH failed"),
        }
    }
}

impl Error for ImapMessageFetchStreamError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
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
            | Self::Net(_) => None,
        }
    }

    /// Whether the stream is left closed or inside a response: every
    /// failure but a NO or a BAD.
    pub(crate) fn ends_session(&self) -> bool {
        match self {
            Self::No(_) | Self::Bad(_) => false,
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

/// Longest response line accepted around the bodies, in octets.
pub(crate) const MAX_LINE_LEN: usize = 1024 * 1024;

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

/// What fails a FETCH body stream, before each coroutine names it.
pub(crate) enum ImapFetchBodyError {
    No(ImapStatusError),
    Bad(ImapStatusError),
    Bye(String),
    MissingTagged,
    ShortBody,
    LineTooLong(usize),
    Net(NetError),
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
        }
    }
}

/// Asks the tag of the FETCH `body`, writes it, and gives the tag back.
pub(crate) async fn fetch_send<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    body: CommandBody<'_>,
) -> Result<Tag<'static>, ImapFetchBodyError> {
    let tag = io.r#yield::<ImapTagNext, _, _>((), |tag| tag).await;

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

/// A scripted host for the streaming coroutines: [`crate::coroutine::script`]
/// with the body requests beside reads, writes and tags.
#[cfg(test)]
pub(crate) mod script {
    use core::{future::Future, pin::pin};

    use alloc::{format, string::String, vec::Vec};

    use imap_codec::imap_types::core::Tag;
    use io_free::{
        buffer::{HostBuffers, ReadBuffer},
        net::{NetError, NetRead, NetWrite},
        pump::{Pump, PumpState},
        vocab,
    };

    use crate::{
        coroutine::{ImapTagNext, script::HANDLE},
        rfc3501::{
            append_stream::ImapMessageBodyWrite,
            fetch_stream::{ImapMessageBodyChunk, ImapMessageBodyStream},
            fetch_stream_batch::{ImapMessageBodyEnd, ImapMessageBodyStart},
        },
    };

    vocab! {
        ImapStream, ImapStreamYield, ImapStreamOutput {
            Read(NetRead),
            Write(NetWrite),
            Tag(ImapTagNext),
            Start(ImapMessageBodyStart),
            Chunk(ImapMessageBodyChunk),
            Stream(ImapMessageBodyStream),
            End(ImapMessageBodyEnd),
            Upload(ImapMessageBodyWrite),
        }
    }

    /// One request the coroutine must ask, and how the host answers it.
    #[derive(Clone, Debug)]
    pub(crate) enum Step<'a> {
        /// The coroutine writes exactly these bytes in one request.
        Write(&'a [u8]),
        /// The coroutine reads; the host hands these bytes, none meaning
        /// EOF.
        Read(&'a [u8]),
        /// The coroutine starts the body of this UID.
        Start(u32),
        /// The coroutine hands exactly these body octets.
        Chunk(&'a [u8]),
        /// The coroutine asks for the next octets off the stream; the host
        /// moves these, as many as asked.
        Stream(&'a [u8]),
        /// The coroutine asks for this many octets off the stream; the
        /// stream ends first.
        Short(u32),
        /// The coroutine ends the current body.
        End,
        /// The coroutine asks this many octets of the source written.
        Upload(u32),
        /// The coroutine asks this many octets of the source written; the
        /// source holds fewer.
        UploadShort(u32),
        /// The host fails the request asked with this error.
        Fail(NetError),
    }

    /// The bodies the host's sinks got, by UID when one was started.
    pub(crate) type Bodies = Vec<(Option<u32>, Vec<u8>)>;

    /// What a scripted run gave.
    #[derive(Debug)]
    pub(crate) struct Run<T> {
        /// The output of the coroutine.
        pub output: T,
        /// The bodies the host's sinks got, by UID when one was started.
        pub bodies: Bodies,
        /// The bytes read and left unread.
        pub unread: Vec<u8>,
    }

    /// Runs `coroutine` against `steps`, then checks every step was asked.
    pub(crate) fn run<F: Future>(coroutine: F, steps: &[Step<'_>]) -> Run<F::Output> {
        let coroutine = pin!(coroutine);
        let mut buffer = ReadBuffer::new(4 * 1024 * 1024, 64 * 1024 * 1024);
        let mut pump = Pump::<ImapStream, _, _>::new(coroutine, &mut buffer);
        let mut steps = steps.iter().cloned();
        let mut bodies: Bodies = Vec::new();
        let mut tags = 0;

        let output = loop {
            let (ask, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            if let ImapStreamYield::Tag(()) = ask {
                tags += 1;
                let tag = Tag::try_from(format!("A{tags}")).unwrap();
                answer.reply(ImapStreamOutput::Tag(tag));
                continue;
            }

            let step = steps.next();

            let reply = match (ask, step) {
                (ImapStreamYield::Read(_), Some(Step::Fail(err))) => {
                    answer.fail::<NetRead>(err);
                    continue;
                }
                (ImapStreamYield::Read((handle, _)), Some(Step::Read(bytes))) => {
                    let spare = answer.spare(handle).expect("read buffer full");
                    assert!(bytes.len() <= spare.len(), "canned read too large");
                    spare[..bytes.len()].copy_from_slice(bytes);
                    answer.filled(handle, bytes.len());
                    continue;
                }
                (ImapStreamYield::Write(_), Some(Step::Fail(err))) => {
                    ImapStreamOutput::Write(Err(err))
                }
                (ImapStreamYield::Write((_, written)), Some(Step::Write(expected))) => {
                    assert_eq!(escape(&written), escape(expected), "unexpected write");
                    ImapStreamOutput::Write(Ok(()))
                }
                (ImapStreamYield::Start(_), Some(Step::Fail(err))) => {
                    ImapStreamOutput::Start(Err(err))
                }
                (ImapStreamYield::Start(uid), Some(Step::Start(expected))) => {
                    assert_eq!(uid, expected, "unexpected UID");
                    bodies.push((Some(uid), Vec::new()));
                    ImapStreamOutput::Start(Ok(()))
                }
                (ImapStreamYield::Chunk(_), Some(Step::Fail(err))) => {
                    ImapStreamOutput::Chunk(Err(err))
                }
                (ImapStreamYield::Chunk(bytes), Some(Step::Chunk(expected))) => {
                    assert_eq!(escape(&bytes), escape(expected), "unexpected chunk");
                    sink(&mut bodies, &bytes);
                    ImapStreamOutput::Chunk(Ok(()))
                }
                (ImapStreamYield::Stream(_), Some(Step::Fail(err))) => {
                    ImapStreamOutput::Stream(Err(err))
                }
                (ImapStreamYield::Stream((_, len)), Some(Step::Stream(bytes))) => {
                    assert_eq!(len as usize, bytes.len(), "unexpected stream length");
                    sink(&mut bodies, bytes);
                    ImapStreamOutput::Stream(Ok(()))
                }
                (ImapStreamYield::Stream((_, len)), Some(Step::Short(expected))) => {
                    assert_eq!(len, expected, "unexpected stream length");
                    ImapStreamOutput::Stream(Err(NetError::Eof))
                }
                (ImapStreamYield::End(()), Some(Step::Fail(err))) => {
                    ImapStreamOutput::End(Err(err))
                }
                (ImapStreamYield::End(()), Some(Step::End)) => ImapStreamOutput::End(Ok(())),
                (ImapStreamYield::Upload(_), Some(Step::Fail(err))) => {
                    ImapStreamOutput::Upload(Err(err))
                }
                (ImapStreamYield::Upload((_, len)), Some(Step::Upload(expected))) => {
                    assert_eq!(len, expected, "unexpected upload length");
                    ImapStreamOutput::Upload(Ok(()))
                }
                (ImapStreamYield::Upload((_, len)), Some(Step::UploadShort(expected))) => {
                    assert_eq!(len, expected, "unexpected upload length");
                    ImapStreamOutput::Upload(Err(NetError::Eof))
                }
                (ask, step) => panic!("expected {step:?}, got {}", describe(&ask)),
            };

            answer.reply(reply);
        };

        drop(pump);

        let left: Vec<_> = steps.collect();
        assert!(left.is_empty(), "steps never asked: {left:?}");

        let unread = buffer.view(HANDLE).data().to_vec();

        Run {
            output,
            bodies,
            unread,
        }
    }

    /// Runs `coroutine` against `steps`, giving its output.
    pub(crate) fn script<F: Future>(coroutine: F, steps: &[Step<'_>]) -> F::Output {
        run(coroutine, steps).output
    }

    /// Writes `bytes` to the sink of the body started last.
    fn sink(bodies: &mut Bodies, bytes: &[u8]) {
        match bodies.last_mut() {
            Some((_, body)) => body.extend_from_slice(bytes),
            None => bodies.push((None, bytes.to_vec())),
        }
    }

    fn describe(ask: &ImapStreamYield) -> String {
        match ask {
            ImapStreamYield::Read(_) => String::from("Read"),
            ImapStreamYield::Write((_, bytes)) => format!("Write({:?})", escape(bytes)),
            ImapStreamYield::Tag(()) => String::from("Tag"),
            ImapStreamYield::Start(uid) => format!("Start({uid})"),
            ImapStreamYield::Chunk(bytes) => format!("Chunk({:?})", escape(bytes)),
            ImapStreamYield::Stream((_, len)) => format!("Stream({len})"),
            ImapStreamYield::End(()) => String::from("End"),
            ImapStreamYield::Upload((_, len)) => format!("Upload({len})"),
        }
    }

    fn escape(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }
}

#[cfg(test)]
mod tests {
    use imap_codec::imap_types::response::Code;
    use io_free::io::Io;

    use crate::rfc3501::fetch_stream::{
        script::{ImapStream, Run, Step, Step::*, run},
        *,
    };

    fn fetch(
        id: u32,
        opts: ImapMessageFetchStreamOptions,
        steps: &[Step<'_>],
    ) -> Run<Result<(), ImapMessageFetchStreamError>> {
        let id = NonZeroU32::new(id).unwrap();
        let io = Io::<ImapStream>::new();
        run(imap_message_fetch_stream(io, HANDLE, id, opts), steps)
    }

    fn fetch_err(steps: &[Step<'_>]) -> ImapMessageFetchStreamError {
        fetch(1, uid_opts(), steps).output.unwrap_err()
    }

    fn uid_opts() -> ImapMessageFetchStreamOptions {
        ImapMessageFetchStreamOptions {
            uid: true,
            ..Default::default()
        }
    }

    const HANDLE: Handle = crate::coroutine::script::HANDLE;
    const UID_FETCH_1: Step<'static> = Write(b"A1 UID FETCH 1 BODY.PEEK[]\r\n");

    /// Header, whole body and trailer arrive together: the body is one
    /// chunk, no octet streamed.
    #[test]
    fn streams_body_in_one_read() {
        let steps = [
            UID_FETCH_1,
            Read(b"* 1 FETCH (BODY[] {5}\r\nhello)\r\nA1 OK FETCH completed\r\n"),
            Chunk(b"hello"),
        ];
        let run = fetch(1, uid_opts(), &steps);

        run.output.unwrap();
        assert_eq!(run.bodies, [(None, b"hello".to_vec())]);
    }

    /// Only the header line arrives: the body is streamed whole.
    #[test]
    fn streams_body_via_wants_stream() {
        let steps = [
            Write(b"A1 FETCH 9 BODY.PEEK[]\r\n"),
            Read(b"* 9 FETCH (BODY[] {12}\r\n"),
            Stream(b"hello world!"),
            Read(b")\r\nA1 OK FETCH completed\r\n"),
        ];
        let run = fetch(9, Default::default(), &steps);

        run.output.unwrap();
        assert_eq!(run.bodies, [(None, b"hello world!".to_vec())]);
    }

    /// The header line plus the first 3 of 5 body octets: a chunk, then
    /// the remaining 2 streamed.
    #[test]
    fn partial_body_in_header_read_chunks_then_streams() {
        let steps = [
            UID_FETCH_1,
            Read(b"* 1 FETCH (BODY[] {5}\r\nhel"),
            Chunk(b"hel"),
            Stream(b"lo"),
            Read(b")\r\nA1 OK done\r\n"),
        ];
        let run = fetch(1, uid_opts(), &steps);

        run.output.unwrap();
        assert_eq!(run.bodies, [(None, b"hello".to_vec())]);
    }

    /// No untagged FETCH: the id did not exist.
    #[test]
    fn missing_message_returns_ok_without_body() {
        let steps = [
            Write(b"A1 UID FETCH 7 BODY.PEEK[]\r\n"),
            Read(b"A1 OK FETCH completed\r\n"),
        ];
        let run = fetch(7, uid_opts(), &steps);

        run.output.unwrap();
        assert!(run.bodies.is_empty());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 UID FETCH 7 BODY.PEEK[]\r\n"),
            Read(b"A1 NO [ALERT] mailbox not selected\r\n"),
        ];
        let err = fetch(7, uid_opts(), &steps).output.unwrap_err();

        let ImapMessageFetchStreamError::No(status) = err else {
            panic!("expected ImapMessageFetchStreamError::No, got {err:?}");
        };
        assert_eq!(StatusKind::No, status.kind);
        assert_eq!(Some(Code::Alert), status.code);
        assert_eq!("mailbox not selected", status.text);
    }

    /// The stream ends mid-body: the host answers the stream short.
    #[test]
    fn short_stream_returns_short_body() {
        let steps = [UID_FETCH_1, Read(b"* 1 FETCH (BODY[] {12}\r\n"), Short(12)];
        let err = fetch_err(&steps);

        assert!(matches!(err, ImapMessageFetchStreamError::ShortBody));
    }

    #[test]
    fn endless_line_fails_past_the_cap() {
        let chunk = [b'x'; 64 * 1024];
        let mut steps = vec![UID_FETCH_1];
        steps.extend((0..=MAX_LINE_LEN / chunk.len()).map(|_| Read(&chunk)));
        let err = fetch_err(&steps);

        assert!(matches!(
            err,
            ImapMessageFetchStreamError::LineTooLong(MAX_LINE_LEN)
        ));
    }

    #[test]
    fn line_split_across_reads_is_found() {
        let steps = [
            UID_FETCH_1,
            Read(b"* 1 FETCH (BO"),
            Read(b"DY[] {2}\r\nhi"),
            Chunk(b"hi"),
            Read(b")\r\n"),
            Read(b"A1 OK done\r\n"),
        ];
        let run = fetch(1, uid_opts(), &steps);

        run.output.unwrap();
        assert_eq!(run.bodies, [(None, b"hi".to_vec())]);
    }

    /// The announcement fails before any body octet is asked for.
    #[test]
    fn literal_over_max_fails() {
        let steps = [UID_FETCH_1, Read(b"* 1 FETCH (BODY[] {4294967295}\r\n")];
        let err = fetch_err(&steps);

        let ImapMessageFetchStreamError::LiteralTooLong { len, max } = err else {
            panic!("expected LiteralTooLong, got {err:?}");
        };
        assert_eq!((len, max), (4294967295, DEFAULT_MAX_LITERAL_LEN));
    }

    #[test]
    fn foreign_completion_is_skipped() {
        let steps = [
            UID_FETCH_1,
            Read(b"B9 OK stale\r\n"),
            Read(b"A1 NO gone\r\n"),
        ];
        let err = fetch_err(&steps);

        assert!(matches!(err, ImapMessageFetchStreamError::No(status) if status.text == "gone"));
    }

    #[test]
    fn completion_holding_8bit_text_is_read() {
        let reply = "A1 NO Mailbox doesn't exist: Été\r\n";
        let err = fetch_err(&[UID_FETCH_1, Read(reply.as_bytes())]);

        let ImapMessageFetchStreamError::No(status) = err else {
            panic!("expected ImapMessageFetchStreamError::No, got {err:?}");
        };
        assert!(status.text.ends_with("??t??"));
    }

    /// The bytes past the completion stay unread in the host's buffer,
    /// where the next command reads them.
    #[test]
    fn bytes_past_completion_return_to_fragmentizer() {
        let steps = [UID_FETCH_1, Read(b"A1 OK done\r\n* BYE bye\r\n")];
        let run = fetch(1, uid_opts(), &steps);

        run.output.unwrap();
        assert_eq!(b"* BYE bye\r\n", run.unread.as_slice());
    }

    #[test]
    fn literal_over_declared_size_fails() {
        let opts = ImapMessageFetchStreamOptions {
            size: Some(4),
            ..uid_opts()
        };
        let steps = [UID_FETCH_1, Read(b"* 1 FETCH (BODY[] {5}\r\nhello)\r\n")];
        let err = fetch(1, opts, &steps).output.unwrap_err();

        let ImapMessageFetchStreamError::LiteralTooLong { len, max } = err else {
            panic!("expected LiteralTooLong, got {err:?}");
        };
        assert_eq!((len, max), (5, 4));
    }

    /// The body takes only its own octets off the buffer: the response
    /// behind it is read as lines, and the next exchange's bytes stay.
    #[test]
    fn body_chunk_stops_at_its_length() {
        let reply = b"* 1 FETCH (BODY[] {2}\r\nhi)\r\nA1 OK done\r\n* 2 EXISTS\r\n";
        let run = fetch(1, uid_opts(), &[UID_FETCH_1, Read(reply), Chunk(b"hi")]);

        run.output.unwrap();
        assert_eq!(b"* 2 EXISTS\r\n", run.unread.as_slice());
    }

    /// A second body after the first is not one this command asked for.
    #[test]
    fn second_literal_fails() {
        let reply = b"* 1 FETCH (BODY[] {2}\r\nhi BODY[1] {2}\r\n";
        let err = fetch_err(&[UID_FETCH_1, Read(reply), Chunk(b"hi")]);

        assert!(matches!(
            err,
            ImapMessageFetchStreamError::UnexpectedLiteral
        ));
    }

    /// A sink failing its chunk fails the coroutine with the host's
    /// error.
    #[test]
    fn failed_chunk_fails_with_net() {
        let reply = b"* 1 FETCH (BODY[] {2}\r\nhi)\r\nA1 OK done\r\n";
        let steps = [UID_FETCH_1, Read(reply), Fail(NetError::Interrupted)];
        let err = fetch_err(&steps);

        assert!(matches!(
            err,
            ImapMessageFetchStreamError::Net(NetError::Interrupted)
        ));
    }

    #[test]
    fn eof_before_completion_returns_missing_tagged() {
        let err = fetch_err(&[UID_FETCH_1, Read(b"* 1 EXPUNGE\r\n"), Read(b"")]);

        assert!(matches!(err, ImapMessageFetchStreamError::MissingTagged));
    }
}
