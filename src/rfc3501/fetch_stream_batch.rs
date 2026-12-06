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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetError, NetRead, NetWrite},
//!     pump::{Pump, PumpState},
//!     vocab,
//! };
//! use io_imap::{
//!     coroutine::ImapTagNext,
//!     rfc3501::{
//!         fetch_stream::{ImapMessageBodyChunk, ImapMessageBodyStream},
//!         fetch_stream_batch::{
//!             ImapMessageBodyEnd, ImapMessageBodyStart,
//!             ImapMessageFetchStreamBatchOptions,
//!             imap_message_fetch_stream_batch,
//!         },
//!     },
//!     types::{core::TagGenerator, sequence::SequenceSet},
//! };
//!
//! vocab! {
//!     App, AppYield, AppOutput {
//!         Read(NetRead),
//!         Write(NetWrite),
//!         Tag(ImapTagNext),
//!         Start(ImapMessageBodyStart),
//!         Chunk(ImapMessageBodyChunk),
//!         Stream(ImapMessageBodyStream),
//!         End(ImapMessageBodyEnd),
//!     }
//! }
//!
//! fn main() {
//!     let mut stream = TcpStream::connect("localhost:143").unwrap();
//!     let mut tags = TagGenerator::new();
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
use io_free::{
    io::Io,
    net::{Handle, NetError},
    vocab::Yields,
};
use log::{debug, trace};

use crate::{
    rfc3501::fetch_stream::{
        ImapFetchBodyError, ImapMessageFetchStreamIo, fetch_body, fetch_next, fetch_send,
        imap_body_request, literal_max,
    },
    send::ImapStatusError,
};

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
            Self::Net(_) => f.write_str("IMAP batched FETCH failed"),
        }
    }
}

impl Error for ImapMessageFetchStreamBatchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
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
            | Self::UidMissing
            | Self::LineTooLong(_)
            | Self::LiteralTooLong { .. }
            | Self::UidRepeated(_)
            | Self::Net(_) => true,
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
        }
    }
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

/// Default [`ImapMessageFetchStreamBatchOptions::max_literal_len`], in
/// octets.
pub const DEFAULT_MAX_LITERAL_LEN: u32 = 100 * 1024 * 1024;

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
fn parse_uid(line: &[u8]) -> Option<u32> {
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
    use io_free::io::Io;

    use crate::{
        coroutine::script::HANDLE,
        rfc3501::{
            fetch_stream::{
                MAX_LINE_LEN,
                script::{Bodies, ImapStream, Run, Step, Step::*, run},
            },
            fetch_stream_batch::*,
        },
    };

    const UID_FETCH_ALL: Step<'static> = Write(b"A1 UID FETCH 1:* (UID BODY.PEEK[])\r\n");

    fn batch(
        set: &str,
        opts: ImapMessageFetchStreamBatchOptions,
        steps: &[Step<'_>],
    ) -> Run<Result<(), ImapMessageFetchStreamBatchError>> {
        let set: SequenceSet = set.try_into().unwrap();
        let io = Io::<ImapStream>::new();
        run(
            imap_message_fetch_stream_batch(io, HANDLE, set, opts),
            steps,
        )
    }

    /// Runs a fetch of `1:*` against `steps`, giving the bodies by UID.
    fn bodies(
        opts: ImapMessageFetchStreamBatchOptions,
        steps: &[Step<'_>],
    ) -> Result<Bodies, ImapMessageFetchStreamBatchError> {
        let run = batch("1:*", opts, steps);
        run.output.map(|()| run.bodies)
    }

    fn uid_opts() -> ImapMessageFetchStreamBatchOptions {
        ImapMessageFetchStreamBatchOptions {
            uid: true,
            ..Default::default()
        }
    }

    /// imap-codec collapses `1,2,3` to the range `1:3`.
    #[test]
    fn command_requests_uid_and_body_peek() {
        let steps = [
            Write(b"A1 UID FETCH 1:3 (UID BODY.PEEK[])\r\n"),
            Read(b"A1 OK done\r\n"),
        ];

        batch("1,2,3", uid_opts(), &steps).output.unwrap();
    }

    #[test]
    fn streams_two_bodies_routed_by_uid() {
        let reply = b"* 1 FETCH (UID 10 BODY[] {5}\r\nhello)\r\n\
            * 2 FETCH (UID 11 BODY[] {5}\r\nworld)\r\n\
            A1 OK FETCH completed\r\n";
        let steps = [
            Write(b"A1 UID FETCH 10:11 (UID BODY.PEEK[])\r\n"),
            Read(reply),
            Start(10),
            Chunk(b"hello"),
            End,
            Start(11),
            Chunk(b"world"),
            End,
        ];
        let run = batch("10,11", uid_opts(), &steps);

        run.output.unwrap();
        let expected = [(Some(10), b"hello".to_vec()), (Some(11), b"world".to_vec())];
        assert_eq!(run.bodies, expected);
    }

    /// The server returns them in a different order than requested:
    /// routing follows the UID on each line, not arrival order.
    #[test]
    fn routes_by_uid_not_by_position() {
        let reply = b"* 2 FETCH (UID 11 BODY[] {3}\r\nBBB)\r\n\
            * 1 FETCH (UID 10 BODY[] {3}\r\nAAA)\r\n\
            A1 OK done\r\n";
        let steps = [
            UID_FETCH_ALL,
            Read(reply),
            Start(11),
            Chunk(b"BBB"),
            End,
            Start(10),
            Chunk(b"AAA"),
            End,
        ];
        let bodies = bodies(uid_opts(), &steps).unwrap();

        let expected = [(Some(11), b"BBB".to_vec()), (Some(10), b"AAA".to_vec())];
        assert_eq!(bodies, expected);
    }

    /// A requested UID with no data simply never appears; an interleaved
    /// untagged EXPUNGE between items is skipped.
    #[test]
    fn skips_interleaved_untagged_and_missing_uids() {
        let reply = b"* 1 FETCH (UID 10 BODY[] {2}\r\nhi)\r\n\
            * 3 EXPUNGE\r\n\
            * 4 FETCH (UID 12 BODY[] {2}\r\nyo)\r\n\
            A1 OK done\r\n";
        let steps = [
            UID_FETCH_ALL,
            Read(reply),
            Start(10),
            Chunk(b"hi"),
            End,
            Start(12),
            Chunk(b"yo"),
            End,
        ];
        let bodies = bodies(uid_opts(), &steps).unwrap();

        let expected = [(Some(10), b"hi".to_vec()), (Some(12), b"yo".to_vec())];
        assert_eq!(bodies, expected);
    }

    #[test]
    fn empty_result_completes_clean() {
        let bodies = bodies(uid_opts(), &[UID_FETCH_ALL, Read(b"A1 OK nothing\r\n")]).unwrap();

        assert!(bodies.is_empty());
    }

    #[test]
    fn tagged_no_is_an_error() {
        let err = bodies(
            uid_opts(),
            &[UID_FETCH_ALL, Read(b"A1 NO mailbox gone\r\n")],
        );

        let Err(ImapMessageFetchStreamBatchError::No(status)) = err else {
            panic!("expected No error, got {err:?}");
        };
        assert_eq!(status.text, "mailbox gone");
    }

    /// A body FETCH line whose UID cannot be parsed errs (so the caller
    /// falls back to per-message fetches) rather than misroute the body.
    #[test]
    fn body_line_without_uid_errs_for_fallback() {
        let reply = b"* 1 FETCH (BODY[] {3}\r\nxxx)\r\nA1 OK done\r\n";
        let err = bodies(uid_opts(), &[UID_FETCH_ALL, Read(reply)]).unwrap_err();

        assert!(matches!(err, ImapMessageFetchStreamBatchError::UidMissing));
    }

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

    #[test]
    fn line_split_across_reads_is_found() {
        let steps = [
            UID_FETCH_ALL,
            Read(b"* 1 FETCH (UID 10 BO"),
            Read(b"DY[] {2}"),
            Read(b"\r\nhi)\r\nA1 OK done\r\n"),
            Start(10),
            Chunk(b"hi"),
            End,
        ];
        let bodies = bodies(uid_opts(), &steps).unwrap();

        assert_eq!(bodies, [(Some(10), b"hi".to_vec())]);
    }

    #[test]
    fn endless_line_fails_past_the_cap() {
        let chunk = [b'x'; 64 * 1024];
        let mut steps = vec![UID_FETCH_ALL];
        steps.extend((0..=MAX_LINE_LEN / chunk.len()).map(|_| Read(&chunk)));
        let err = bodies(uid_opts(), &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapMessageFetchStreamBatchError::LineTooLong(MAX_LINE_LEN)
        ));
    }

    #[test]
    fn long_line_in_one_read_fails() {
        let mut line = vec![b'x'; MAX_LINE_LEN + 1];
        line.extend_from_slice(b"\r\n");
        let err = bodies(uid_opts(), &[UID_FETCH_ALL, Read(&line)]).unwrap_err();

        assert!(matches!(
            err,
            ImapMessageFetchStreamBatchError::LineTooLong(MAX_LINE_LEN)
        ));
    }

    #[test]
    fn literal_over_max_fails() {
        let opts = ImapMessageFetchStreamBatchOptions {
            max_literal_len: 4,
            ..uid_opts()
        };
        let reply = b"* 1 FETCH (UID 10 BODY[] {5}\r\nhello)\r\nA1 OK done\r\n";
        let err = bodies(opts, &[UID_FETCH_ALL, Read(reply)]).unwrap_err();

        let ImapMessageFetchStreamBatchError::LiteralTooLong { uid, len, max } = err else {
            panic!("expected LiteralTooLong, got {err:?}");
        };
        assert_eq!((uid, len, max), (10, 5, 4));
    }

    #[test]
    fn literal_over_declared_size_fails() {
        let opts = ImapMessageFetchStreamBatchOptions {
            sizes: BTreeMap::from([(10, 5), (11, 3)]),
            ..uid_opts()
        };
        let reply = b"* 1 FETCH (UID 10 BODY[] {5}\r\nhello)\r\n\
            * 2 FETCH (UID 11 BODY[] {5}\r\nworld)\r\n\
            A1 OK done\r\n";
        let steps = [UID_FETCH_ALL, Read(reply), Start(10), Chunk(b"hello"), End];
        let err = bodies(opts, &steps).unwrap_err();

        let ImapMessageFetchStreamBatchError::LiteralTooLong { uid, len, max } = err else {
            panic!("expected LiteralTooLong, got {err:?}");
        };
        assert_eq!((uid, len, max), (11, 5, 3));
    }

    #[test]
    fn foreign_completion_is_skipped() {
        let steps = [
            UID_FETCH_ALL,
            Read(b"B9 OK stale\r\n"),
            Read(b"* 1 FETCH (UID 10 BODY[] {5}\r\nhello)\r\nA1 OK done\r\n"),
            Start(10),
            Chunk(b"hello"),
            End,
        ];
        let bodies = bodies(uid_opts(), &steps).unwrap();

        assert_eq!(bodies, [(Some(10), b"hello".to_vec())]);
    }

    #[test]
    fn completion_holding_8bit_text_is_read() {
        let reply = "A1 NO Mailbox doesn't exist: Été\r\n";
        let err = bodies(uid_opts(), &[UID_FETCH_ALL, Read(reply.as_bytes())]).unwrap_err();

        let ImapMessageFetchStreamBatchError::No(status) = err else {
            panic!("expected ImapMessageFetchStreamBatchError::No, got {err:?}");
        };
        assert!(status.text.ends_with("??t??"));
    }

    /// The bytes past the completion stay unread in the host's buffer,
    /// where the next command reads them.
    #[test]
    fn bytes_past_completion_return_to_fragmentizer() {
        let run = batch(
            "1:*",
            uid_opts(),
            &[UID_FETCH_ALL, Read(b"A1 OK done\r\n* BYE bye\r\n")],
        );

        run.output.unwrap();
        assert_eq!(b"* BYE bye\r\n", run.unread.as_slice());
    }

    #[test]
    fn repeated_uid_fails() {
        let opts = ImapMessageFetchStreamBatchOptions {
            sizes: BTreeMap::from([(10, 5)]),
            ..uid_opts()
        };
        let reply = b"* 1 FETCH (UID 10 BODY[] {5}\r\nhello)\r\n\
            * 1 FETCH (UID 10 BODY[] {5}\r\nworld)\r\n\
            A1 OK done\r\n";
        let steps = [UID_FETCH_ALL, Read(reply), Start(10), Chunk(b"hello"), End];
        let err = bodies(opts, &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapMessageFetchStreamBatchError::UidRepeated(10)
        ));
    }

    /// A body split across the header read and the stream: the chunk
    /// holds what was read, the stream the rest, and the next message
    /// starts on a fresh read.
    #[test]
    fn body_streamed_past_the_read_then_next_message() {
        let steps = [
            UID_FETCH_ALL,
            Read(b"* 1 FETCH (UID 10 BODY[] {5}\r\nhe"),
            Start(10),
            Chunk(b"he"),
            Stream(b"llo"),
            End,
            Read(b")\r\n* 2 FETCH (UID 11 BODY[] {2}\r\n"),
            Start(11),
            Stream(b"yo"),
            End,
            Read(b")\r\nA1 OK done\r\n"),
        ];
        let bodies = bodies(uid_opts(), &steps).unwrap();

        let expected = [(Some(10), b"hello".to_vec()), (Some(11), b"yo".to_vec())];
        assert_eq!(bodies, expected);
    }

    #[test]
    fn short_stream_returns_short_body() {
        let steps = [
            UID_FETCH_ALL,
            Read(b"* 1 FETCH (UID 10 BODY[] {5}\r\n"),
            Start(10),
            Short(5),
        ];
        let err = bodies(uid_opts(), &steps).unwrap_err();

        assert!(matches!(err, ImapMessageFetchStreamBatchError::ShortBody));
    }

    /// A sink the host cannot open fails the coroutine with its error.
    #[test]
    fn failed_start_fails_with_net() {
        let steps = [
            UID_FETCH_ALL,
            Read(b"* 1 FETCH (UID 10 BODY[] {5}\r\n"),
            Fail(NetError::Interrupted),
        ];
        let err = bodies(uid_opts(), &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapMessageFetchStreamBatchError::Net(NetError::Interrupted)
        ));
    }
}
