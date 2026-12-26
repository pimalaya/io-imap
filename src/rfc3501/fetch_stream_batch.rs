//! # Batched streamed FETCH
//!
//! IMAP batched FETCH body-stream coroutine: fetches the bodies of a whole
//! sequence set in **one** command and streams each straight to a
//! per-message sink, so N bodies cost one round trip instead of N.
//!
//! Sends `UID FETCH <set> (UID BODY.PEEK[])` (peek so syncing does not set
//! `\Seen`; `UID` so every returned body is self-identifying). The
//! response is a run of `* <seq> FETCH (UID <uid> BODY[] {len}\r\n<body>)`
//! items followed by the tagged status. The coroutine, per message,
//! parses the header line for its UID, announces it
//! ([`ImapMessageBodyStart`]), streams the body ([`ImapMessageBodyChunk`]
//! then [`ImapMessageBodyStream`], as the single
//! [`fetch_stream`](super::fetch_stream) does), then closes it
//! ([`ImapMessageBodyEnd`]) and moves to the next, looping until the
//! tagged response.
//!
//! [`ImapMessageBodyChunk`]: super::fetch_stream::ImapMessageBodyChunk
//! [`ImapMessageBodyStream`]: super::fetch_stream::ImapMessageBodyStream
//!
//! The host is expected to open a fresh sink at the start and commit it
//! at the end; the body of the message in between is routed to that
//! sink. A UID requested but absent on the server simply never appears
//! (fewer messages than requested). If a body's FETCH line carries no
//! parseable `UID` (a server that ordered `UID` *after* the body literal,
//! not seen in practice), the coroutine fails with
//! [`UidMissing`](ImapMessageFetchStreamBatchError::UidMissing) so the
//! caller can fall back to per-message fetches rather than misroute a
//! body.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::{
//!     fs::File,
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
//!         fetch_stream::{ImapMessageBodyChunk, ImapMessageBodyStream},
//!         fetch_stream_batch::{
//!             ImapMessageBodyEnd, ImapMessageBodyStart,
//!             ImapMessageFetchStreamBatchOptions,
//!             imap_message_fetch_stream_batch,
//!         },
//!     },
//!     types::sequence::SequenceSet,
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
//!         Start(ImapMessageBodyStart),
//!         Chunk(ImapMessageBodyChunk),
//!         Stream(ImapMessageBodyStream),
//!         End(ImapMessageBodyEnd),
//!     }
//! }
//!
//! fn main() {
//!     let mut stream = TcpStream::connect("localhost:143").unwrap();
//!     let mut sink: Option<File> = None;
//!
//!     let set: SequenceSet = "1:*".try_into().unwrap();
//!     let opts = ImapMessageFetchStreamBatchOptions {
//!         uid: true,
//!         ..Default::default()
//!     };
//!     let batch = imap_message_fetch_stream_batch(
//!         Io::<App>::new(),
//!         Handle(0),
//!         set,
//!         opts,
//!     );
//!     let coroutine = pin!(batch);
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
//!                 AppYield::Start(uid) => {
//!                     sink = Some(
//!                         File::create(format!("{uid}.eml")).unwrap(),
//!                     );
//!                     answer.reply(AppOutput::Start(Ok(())));
//!                 }
//!                 AppYield::Chunk(bytes) => {
//!                     sink.as_mut().unwrap().write_all(&bytes).unwrap();
//!                     answer.reply(AppOutput::Chunk(Ok(())));
//!                 }
//!                 AppYield::Stream((_, len)) => {
//!                     let len = u64::from(len);
//!                     let file = sink.as_mut().unwrap();
//!                     let n =
//!                         io::copy(&mut (&mut stream).take(len), file)
//!                             .unwrap();
//!                     let reply = if n == len {
//!                         Ok(())
//!                     } else {
//!                         Err(NetError::Eof)
//!                     };
//!                     answer.reply(AppOutput::Stream(reply));
//!                 }
//!                 AppYield::End(()) => {
//!                     sink.take().unwrap().sync_all().unwrap();
//!                     answer.reply(AppOutput::End(Ok(())));
//!                 }
//!             },
//!             PumpState::Complete(output) => break output,
//!         }
//!     };
//!
//!     output.unwrap();
//! }
//! ```

use core::{error::Error, fmt};

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::String,
    vec,
    vec::Vec,
};

use imap_codec::imap_types::{
    command::CommandBody,
    fetch::{MacroOrMessageDataItemNames, MessageDataItemName},
    sequence::SequenceSet,
};
use io_free::{buffer::Handle, io::Io, vocab::Yields};
use io_net::NetError;
use io_random::RandomError;
use log::{debug, trace};

use crate::{
    rfc3501::fetch_stream::{
        ImapFetchBodyError, ImapMessageFetchStreamIo, fetch_body, fetch_next, fetch_send,
        imap_body_request, literal_max,
    },
    send::ImapStatusError,
};

/// Default [`ImapMessageFetchStreamBatchOptions::max_literal_len`], in
/// octets.
pub const DEFAULT_MAX_LITERAL_LEN: u32 = 100 * 1024 * 1024;

/// Failure causes during the batched FETCH body-stream flow.
#[derive(Clone, Debug)]
pub enum ImapMessageFetchStreamBatchError {
    /// The server rejected the command with a NO response.
    No(ImapStatusError),
    /// The server rejected the command with a BAD response.
    Bad(ImapStatusError),
    /// The server closed the session with an untagged BYE.
    Bye(String),
    /// The exchange ended without a tagged response from the server.
    MissingTagged,
    /// The socket reached EOF before a message's declared body octets
    /// were all streamed.
    ShortBody,
    /// A body's FETCH line carried no parseable `UID`, so the body could
    /// not be attributed to a message. The caller should fall back to
    /// per-message fetches rather than risk misrouting.
    UidMissing,
    /// A response line ran past the given number of octets.
    LineTooLong(usize),
    /// A body announced more octets than its declared size or the
    /// [`max_literal_len`][max].
    ///
    /// [max]: ImapMessageFetchStreamBatchOptions::max_literal_len
    LiteralTooLong {
        /// The UID of the message whose body is too long.
        uid: u32,
        /// The announced body length.
        len: u32,
        /// The largest length accepted for this body.
        max: u32,
    },
    /// The server sent the body of the given UID a second time.
    UidRepeated(u32),
    /// The host failed a request: a read, a write, or a body request
    /// its sink failed.
    ///
    /// The stream is then mid-exchange: close it.
    Net(NetError),
    /// The host gave no random octets for the tag of the command, which
    /// was then never sent.
    Random(RandomError),
}

impl ImapMessageFetchStreamBatchError {
    /// The status of the NO or BAD that refused the command.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::No(status) | Self::Bad(status) => Some(status),
            Self::Bye(_)
            | Self::MissingTagged
            | Self::ShortBody
            | Self::UidMissing
            | Self::LineTooLong(_)
            | Self::LiteralTooLong { .. }
            | Self::UidRepeated(_)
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
            | Self::UidMissing
            | Self::LineTooLong(_)
            | Self::LiteralTooLong { .. }
            | Self::UidRepeated(_)
            | Self::Net(_) => true,
        }
    }
}

impl fmt::Display for ImapMessageFetchStreamBatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP batched FETCH failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP batched FETCH failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP batched FETCH failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP batched FETCH failed: server did not return a tagged response")
            }
            Self::ShortBody => f.write_str(
                "IMAP batched FETCH failed: stream ended before the declared body length",
            ),
            Self::UidMissing => {
                f.write_str("IMAP batched FETCH failed: FETCH body line without a parseable UID")
            }
            Self::LineTooLong(len) => write!(
                f,
                "IMAP batched FETCH failed: response line longer than {len} octets"
            ),
            Self::LiteralTooLong { uid, len, max } => write!(
                f,
                "IMAP batched FETCH failed: body of UID {uid} announces {len} octets, over {max}"
            ),
            Self::UidRepeated(uid) => {
                write!(f, "IMAP batched FETCH failed: body of UID {uid} sent twice")
            }
            Self::Net(_) | Self::Random(_) => f.write_str("IMAP batched FETCH failed"),
        }
    }
}

impl Error for ImapMessageFetchStreamBatchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            Self::Random(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapFetchBodyError> for ImapMessageFetchStreamBatchError {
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

imap_body_request! {
    /// Tells the host a message's body begins, the UID parsed from its
    /// FETCH line: the host opens a sink for it.
    ///
    /// The [`ImapMessageBodyChunk`] and [`ImapMessageBodyStream`] requests
    /// that follow belong to that sink, until [`ImapMessageBodyEnd`]. The
    /// host replies `Ok(())`, or fails the request when it cannot open the
    /// sink, which fails the coroutine, the stream left mid-response.
    ///
    /// [`ImapMessageBodyChunk`]: super::fetch_stream::ImapMessageBodyChunk
    /// [`ImapMessageBodyStream`]: super::fetch_stream::ImapMessageBodyStream
    ImapMessageBodyStart(u32);

    /// Tells the host the current message's body is complete: the host
    /// commits its sink and replies `Ok(())`, or fails the request when
    /// it cannot, which fails the coroutine, the stream left
    /// mid-response.
    ImapMessageBodyEnd(());
}

/// What a batched FETCH body stream asks: a single stream's, plus the
/// start and the end of each body.
pub trait ImapMessageFetchStreamBatchIo:
    ImapMessageFetchStreamIo + Yields<ImapMessageBodyStart> + Yields<ImapMessageBodyEnd>
{
}

impl<V: ImapMessageFetchStreamIo + Yields<ImapMessageBodyStart> + Yields<ImapMessageBodyEnd>>
    ImapMessageFetchStreamBatchIo for V
{
}

/// Options for [`imap_message_fetch_stream_batch`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImapMessageFetchStreamBatchOptions {
    /// Sends `UID FETCH` instead of `FETCH`.
    pub uid: bool,
    /// Largest body accepted, in octets.
    pub max_literal_len: u32,
    /// Body sizes declared per UID, e.g. from `RFC822.SIZE`.
    ///
    /// A body announcing more octets than its declared size fails, so a
    /// caller facing servers that miscount pads these sizes.
    pub sizes: BTreeMap<u32, u32>,
}

impl Default for ImapMessageFetchStreamBatchOptions {
    fn default() -> Self {
        Self {
            uid: false,
            max_literal_len: DEFAULT_MAX_LITERAL_LEN,
            sizes: BTreeMap::new(),
        }
    }
}

/// Streams the `BODY.PEEK[]` of every message in `sequence_set`, each to
/// the sink the host opens for its UID.
///
/// `UID` is asked first so it lands on the header line, ahead of the body
/// literal, and is parsed before the body streams. Completes on the
/// tagged response of the command; the octets read past it stay unread in
/// the host's buffer, for the next exchange.
pub async fn imap_message_fetch_stream_batch<V: ImapMessageFetchStreamBatchIo>(
    io: Io<V>,
    handle: Handle,
    sequence_set: SequenceSet,
    mut opts: ImapMessageFetchStreamBatchOptions,
) -> Result<(), ImapMessageFetchStreamBatchError> {
    let body = CommandBody::Fetch {
        sequence_set,
        macro_or_item_names: MacroOrMessageDataItemNames::MessageDataItemNames(vec![
            MessageDataItemName::Uid,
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

    let tag = fetch_send(io, handle, body).await?;
    let mut seen = BTreeSet::new();

    while let Some((line, len)) = fetch_next(io, handle, &tag).await? {
        let uid = parse_uid(&line).ok_or(ImapMessageFetchStreamBatchError::UidMissing)?;

        if !seen.insert(uid) {
            return Err(ImapMessageFetchStreamBatchError::UidRepeated(uid));
        }

        let max = match opts.sizes.remove(&uid) {
            Some(size) => size.min(opts.max_literal_len),
            None => opts.max_literal_len,
        };

        let len = literal_max(len, max)
            .map_err(|len| ImapMessageFetchStreamBatchError::LiteralTooLong { uid, len, max })?;

        debug!("start body of UID {uid}");
        let start = io.r#yield::<ImapMessageBodyStart, _, _>(uid, |reply| reply);
        start.await.map_err(ImapMessageFetchStreamBatchError::Net)?;

        fetch_body(io, handle, len).await?;

        debug!("end body of UID {uid}");
        let end = io.r#yield::<ImapMessageBodyEnd, _, _>((), |reply| reply);
        end.await.map_err(ImapMessageFetchStreamBatchError::Net)?;
    }

    Ok(())
}

/// Extracts the `UID` value from a FETCH response line, e.g.
/// `* 12 FETCH (UID 34 BODY[] {1234}`. Scans for a `UID` token (word
/// boundary left, whitespace and digits right); `None` when absent or
/// unparseable.
pub(crate) fn parse_uid(line: &[u8]) -> Option<u32> {
    let mut i = 0;
    while i + 3 <= line.len() {
        let is_uid = line[i..i + 3].eq_ignore_ascii_case(b"UID");
        let boundary_left = i == 0 || !line[i - 1].is_ascii_alphanumeric();
        if is_uid && boundary_left {
            let mut j = i + 3;
            let mut saw_space = false;
            while j < line.len() && line[j] == b' ' {
                j += 1;
                saw_space = true;
            }
            let start = j;
            while j < line.len() && line[j].is_ascii_digit() {
                j += 1;
            }
            if saw_space && j > start {
                return core::str::from_utf8(&line[start..j]).ok()?.parse().ok();
            }
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use crate::rfc3501::fetch_stream_batch::*;

    #[test]
    fn parse_uid_finds_the_token() {
        assert_eq!(parse_uid(b"* 12 FETCH (UID 34 BODY[] {5}\r\n"), Some(34));
        assert_eq!(
            parse_uid(b"* 1 FETCH (FLAGS (\\Seen) UID 7 BODY[] {2}\r\n"),
            Some(7)
        );
        assert_eq!(parse_uid(b"* 1 FETCH (BODY[] {2}\r\n"), None);
        assert_eq!(parse_uid(b"* 1 FETCH (XUID 9 BODY[] {2}\r\n"), None);
    }
}
