//! IMAP raw passthrough coroutine; writes one or more caller-tagged
//! command lines byte-for-byte and returns the server's responses as the
//! exact octets received, one entry per response.
//!
//! The input is sent to the server exactly as given: no tag is asked or
//! injected, no CRLF is trimmed or appended. Callers are therefore
//! responsible for tagging every command and separating them with CRLF,
//! which makes it possible to pipeline a whole batch in a single
//! exchange, e.g.
//!
//! ```text
//! a1 SELECT INBOX\r\na2 SEARCH ALL\r\na3 FETCH 1 BODY[]\r\n
//! ```
//!
//! Before anything hits the wire the input is parsed to extract the tag
//! of every command; the exchange then reads responses until *all* those
//! tags have been acknowledged by a matching tagged completion line. This
//! tolerates the server answering pipelined commands out of order (RFC
//! 3501 §5.5), which a "wait for the last tag" strategy would not.
//!
//! Each response is framed in the host's read buffer, literals included,
//! so a literal's content never starts a response of its own, and its
//! octets are kept as sent, 8-bit and binary alike. The octets past the
//! last completion stay unread, for the next exchange.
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
//!     rfc3501::raw::imap_raw,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let command = b"a1 CAPABILITY\r\n".to_vec();
//! let raw =
//!     imap_raw(Io::<Imap>::new(), Handle(0), command, Default::default());
//! let coroutine = pin!(raw);
//! let buffer = ReadBuffer::new(4096, 1024 * 1024);
//! let mut pump = Pump::<Imap, _, _>::new(coroutine, buffer);
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded {
//!             request,
//!             mut answer,
//!         } => match request {
//!             ImapYield::Net(NetYield::Write((_, bytes))) => {
//!                 stream.write_all(&bytes).unwrap();
//!                 answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
//!             }
//!             ImapYield::Net(NetYield::Read((handle, _))) => {
//!                 let n =
//!                     stream.read(answer.spare(handle).unwrap()).unwrap();
//!                 answer.filled(handle, n);
//!             }
//!             _ => unreachable!(
//!                 "a raw exchange only asks reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! for response in output.unwrap() {
//!     println!("{}", String::from_utf8_lossy(&response));
//! }
//! ```

use core::{error::Error, fmt};

use alloc::{collections::BTreeSet, string::String, vec::Vec};

use imap_codec::imap_types::{core::Tag, utils::escape_byte_string};
use io_free::{
    io::Io,
    net::{Handle, NetError, NetRead, NetWrite},
    vocab::Yields,
};
use log::{debug, trace};

use crate::send::{IMAP_MAX_MESSAGE_LEN, ImapMessageEnd};

/// Failure causes during the IMAP raw passthrough flow.
#[derive(Clone, Debug)]
pub enum ImapRawError {
    /// The input carried no complete, tagged command.
    NoCommand,
    /// A command line carried no valid tag (untagged `*`/`+` line, a bare
    /// word with no command, or otherwise malformed).
    MissingTag,
    /// The same tag was reused by more than one command in the batch,
    /// which would make its completion ambiguous.
    DuplicateTag(String),
    /// The final command was not terminated by CRLF (or a literal was
    /// truncated), so it would reach the server incomplete.
    IncompleteCommand,
    /// The stream reached EOF before every tagged completion line arrived.
    Eof,
    /// The captured responses ran past the given number of octets.
    ResponseTooLong(usize),
    /// A response ran past
    /// [`max_message_len`](ImapRawOptions::max_message_len) octets.
    MessageTooLong,
    /// The host failed a network request.
    ///
    /// The stream is then mid-exchange: close it.
    Net(NetError),
}

impl fmt::Display for ImapRawError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoCommand => f.write_str("IMAP raw command failed: no tagged command in input"),
            Self::MissingTag => {
                f.write_str("IMAP raw command failed: a command line carries no valid tag")
            }
            Self::DuplicateTag(text) => write!(
                f,
                "IMAP raw command failed: tag `{text}` is used by more than one command"
            ),
            Self::IncompleteCommand => {
                f.write_str("IMAP raw command failed: the last command is not terminated")
            }
            Self::Eof => f.write_str("IMAP raw command failed: reached unexpected EOF on stream"),
            Self::ResponseTooLong(len) => write!(
                f,
                "IMAP raw command failed: response longer than {len} octets"
            ),
            Self::MessageTooLong => {
                f.write_str("IMAP raw command failed: a response is longer than the read limit")
            }
            Self::Net(_) => f.write_str("IMAP raw command failed"),
        }
    }
}

impl Error for ImapRawError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
}

impl From<NetError> for ImapRawError {
    fn from(err: NetError) -> Self {
        match err {
            NetError::Eof => Self::Eof,
            err => Self::Net(err),
        }
    }
}

impl ImapRawError {
    /// Whether the stream ended before every completion arrived.
    pub(crate) fn ends_session(&self) -> bool {
        match self {
            Self::Eof => true,
            Self::NoCommand
            | Self::MissingTag
            | Self::DuplicateTag(_)
            | Self::IncompleteCommand
            | Self::ResponseTooLong(_)
            | Self::MessageTooLong
            | Self::Net(_) => false,
        }
    }
}

/// Default [`ImapRawOptions::max_response_len`], in octets.
pub const DEFAULT_MAX_RESPONSE_LEN: usize = 1024 * 1024 * 1024;

/// Options for [`imap_raw`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImapRawOptions {
    /// Largest number of octets captured, all responses together;
    /// [`DEFAULT_MAX_RESPONSE_LEN`] by default.
    pub max_response_len: usize,
    /// Largest number of octets of one response, its literals included;
    /// [`IMAP_MAX_MESSAGE_LEN`] by default.
    pub max_message_len: usize,
}

impl Default for ImapRawOptions {
    fn default() -> Self {
        Self {
            max_response_len: DEFAULT_MAX_RESPONSE_LEN,
            max_message_len: IMAP_MAX_MESSAGE_LEN,
        }
    }
}

/// Writes `command` verbatim and returns every response read until the
/// completion of each of its commands, in the order received, as their
/// exact octets: their lines with their CRLF and their literals.
///
/// The input must contain one or more IMAP commands, each carrying its
/// own tag and terminated by CRLF; the tags are extracted up front, so
/// the exchange knows exactly how many tagged completions to wait for.
/// Nothing is added to or stripped from the bytes sent on the wire, and
/// they are never logged: a raw LOGIN carries credentials.
///
/// Fails before writing anything when the input holds no tagged command,
/// when a command carries no valid tag, when a tag is reused, or when the
/// last command is not terminated. A tagged NO or BAD is a response like
/// any other, returned rather than failing.
pub async fn imap_raw<V: Yields<NetRead> + Yields<NetWrite>>(
    io: Io<V>,
    handle: Handle,
    command: Vec<u8>,
    opts: ImapRawOptions,
) -> Result<Vec<Vec<u8>>, ImapRawError> {
    let mut pending = imap_raw_tags(&command)?;
    trace!("build raw batch ({} command(s))", pending.len());

    io.write_owned(handle, command).await?;

    let mut end = ImapMessageEnd::default();
    let mut traced = 0;
    let mut responses = Vec::new();
    let mut len: usize = 0;

    let read = io.read_until(handle, |mut view| {
        loop {
            let data = view.data();

            if let Some(fresh) = data.get(traced..).filter(|fresh| !fresh.is_empty()) {
                trace!("read bytes: {}", escape_byte_string(fresh));
            }

            traced = data.len();

            let Some(n) = end.find(data) else {
                let long = data.len() >= opts.max_message_len;
                return long.then_some(Err(ImapRawError::MessageTooLong));
            };

            if n > opts.max_message_len {
                return Some(Err(ImapRawError::MessageTooLong));
            }

            if n > opts.max_response_len.saturating_sub(len) {
                return Some(Err(ImapRawError::ResponseTooLong(opts.max_response_len)));
            }

            let response = &data[..n];
            view.consume(n);
            traced -= n;
            len += n;

            if let Some(tag) = tag_parse(response) {
                pending.remove(tag.as_ref().as_bytes());
            }

            responses.push(response.to_vec());

            if pending.is_empty() {
                return Some(Ok(()));
            }
        }
    });

    read.await??;
    debug!("raw response complete ({len} bytes)");

    Ok(responses)
}

/// The tags of the commands of `command`, each framed as a response is,
/// a line inside a literal never starting a command.
///
/// Fails as [`imap_raw`] does before writing anything, so a caller can
/// refuse a batch without opening a session.
pub fn imap_raw_tags(command: &[u8]) -> Result<BTreeSet<Vec<u8>>, ImapRawError> {
    let mut tags = BTreeSet::new();
    let mut rest = command;

    while !rest.is_empty() {
        let Some(n) = ImapMessageEnd::default().find(rest) else {
            return Err(ImapRawError::IncompleteCommand);
        };

        let tag = tag_parse(&rest[..n]).ok_or(ImapRawError::MissingTag)?;

        if !tags.insert(tag.as_ref().as_bytes().to_vec()) {
            return Err(ImapRawError::DuplicateTag(String::from(tag.as_ref())));
        }

        rest = &rest[n..];
    }

    if tags.is_empty() {
        return Err(ImapRawError::NoCommand);
    }

    Ok(tags)
}

/// The tag a message starts with: its bytes up to the first space of its
/// first line, when they make a valid tag. Untagged (`*`) and
/// continuation (`+`) lines have none.
fn tag_parse(message: &[u8]) -> Option<Tag<'_>> {
    let sp = message
        .iter()
        .position(|byte| matches!(byte, b' ' | b'\n'))
        .filter(|sp| message[*sp] == b' ')?;

    Tag::try_from(&message[..sp]).ok()
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, run, script},
        },
        rfc3501::raw::*,
    };

    fn raw_with(
        command: &[u8],
        opts: ImapRawOptions,
        steps: &[Step<'_>],
    ) -> Result<Vec<Vec<u8>>, ImapRawError> {
        let raw = imap_raw(Io::<Imap>::new(), HANDLE, command.to_vec(), opts);
        script(raw, steps)
    }

    fn raw(command: &[u8], steps: &[Step<'_>]) -> Result<Vec<Vec<u8>>, ImapRawError> {
        raw_with(command, Default::default(), steps)
    }

    #[test]
    fn command_is_written_verbatim() {
        let input = b"a1 CAPABILITY\r\n";
        let steps = [Write(input), Read(b"a1 OK done\r\n")];
        let run = run(
            imap_raw(
                Io::<Imap>::new(),
                HANDLE,
                input.to_vec(),
                Default::default(),
            ),
            &steps,
        );

        run.output.unwrap();
        assert_eq!(0, run.tags);
    }

    #[test]
    fn success_returns_full_raw_response() {
        let input = b"a1 CAPABILITY\r\n";
        let reply = b"* CAPABILITY IMAP4REV1 IDLE\r\na1 OK CAPABILITY completed\r\n";
        let out = raw(input, &[Write(input), Read(reply)]).unwrap();

        assert_eq!(
            out,
            [
                b"* CAPABILITY IMAP4REV1 IDLE\r\n".to_vec(),
                b"a1 OK CAPABILITY completed\r\n".to_vec(),
            ]
        );
    }

    /// The server answers the second command before the first.
    #[test]
    fn batch_waits_for_every_tag_out_of_order() {
        let input = b"a1 SELECT INBOX\r\na2 CAPABILITY\r\n";
        let first = "* CAPABILITY IMAP4REV1\r\na2 OK CAPABILITY completed\r\n";
        let second = "* 3 EXISTS\r\na1 OK [READ-WRITE] SELECT completed\r\n";
        let steps = [
            Write(input),
            Read(first.as_bytes()),
            Read(second.as_bytes()),
        ];
        let out = raw(input, &steps).unwrap();

        assert_eq!(out.concat(), [first, second].concat().as_bytes());
        assert_eq!(out.len(), 4);
    }

    #[test]
    fn response_over_max_len_returns_too_long_error() {
        let opts = ImapRawOptions {
            max_response_len: 24,
            ..Default::default()
        };
        let steps = [
            Write(b"a1 NOOP\r\n"),
            Read(b"* 1 EXISTS\r\n* 2 EXISTS\r\n"),
            Read(b"* 3 EXISTS\r\n"),
        ];
        let err = raw_with(b"a1 NOOP\r\n", opts, &steps).unwrap_err();

        assert!(matches!(err, ImapRawError::ResponseTooLong(24)), "{err:?}");
    }

    #[test]
    fn tagged_no_is_returned_as_payload_not_error() {
        let reply = b"a1 NO mailbox does not exist\r\n";
        let steps = [Write(b"a1 SELECT INBOX\r\n"), Read(reply)];
        let out = raw(b"a1 SELECT INBOX\r\n", &steps).unwrap();

        assert_eq!(out, [reply.to_vec()]);
    }

    #[test]
    fn response_with_literal_is_captured_verbatim() {
        let input = b"a1 FETCH 1 BODY[]\r\n";
        let reply = b"* 1 FETCH (BODY[] {3}\r\nabc)\r\na1 OK FETCH completed\r\n";
        let out = raw(input, &[Write(input), Read(reply)]).unwrap();

        assert_eq!(out.concat(), reply);
        assert_eq!(out[0], b"* 1 FETCH (BODY[] {3}\r\nabc)\r\n");
    }

    #[test]
    fn response_with_8bit_literal_is_returned_exactly() {
        let input = b"a1 FETCH 1 BODY[]\r\n";
        let reply = b"* 1 FETCH (BODY[] {4}\r\nab\xe9c)\r\na1 OK done\r\n";
        let out = raw(input, &[Write(input), Read(reply)]).unwrap();

        assert_eq!(out.concat(), reply);
    }

    #[test]
    fn literal_line_spelling_a_completion_stays_in_its_response() {
        let input = b"A1 FETCH 1 BODY[]\r\n";

        let mut literal = [0xe9; 7].to_vec();
        literal.extend_from_slice(b"\r\nA1 NO forged");

        let mut fetch = b"* 1 FETCH (BODY[] {21}\r\n".to_vec();
        fetch.extend_from_slice(&literal);
        fetch.extend_from_slice(b")\r\n");

        let mut reply = fetch.clone();
        reply.extend_from_slice(b"A1 OK done\r\n");

        let out = raw(input, &[Write(input), Read(&reply)]).unwrap();
        assert_eq!(out, [fetch, b"A1 OK done\r\n".to_vec()]);
    }

    #[test]
    fn message_over_fragmentizer_limit_returns_error() {
        let opts = ImapRawOptions {
            max_message_len: 32,
            ..Default::default()
        };
        let input = b"a1 FETCH 1 BODY[]\r\n";
        let reply = b"* 1 FETCH (BODY[] {40}\r\n0123456789012345678901234567890123456789)\r\na1 OK done\r\n";
        let err = raw_with(input, opts, &[Write(input), Read(reply)]).unwrap_err();

        assert!(matches!(err, ImapRawError::MessageTooLong), "{err:?}");
    }

    /// The command itself spans a synchronizing literal; its single tag
    /// must still be extracted so exactly one completion is awaited.
    #[test]
    fn command_with_literal_is_parsed_for_its_tag() {
        let tags = imap_raw_tags(b"a1 LOGIN {5}\r\nADMIN {5}\r\nsesam\r\n").unwrap();

        assert_eq!(tags.len(), 1);
        assert!(tags.contains(b"a1".as_slice()));
    }

    #[test]
    fn missing_tag_is_rejected() {
        let err = raw(b"CAPABILITY\r\n", &[]).unwrap_err();
        assert!(matches!(err, ImapRawError::MissingTag));
    }

    #[test]
    fn duplicate_tag_is_rejected() {
        let err = raw(b"a1 NOOP\r\na1 NOOP\r\n", &[]).unwrap_err();
        assert!(matches!(err, ImapRawError::DuplicateTag(tag) if tag == "a1"));
    }

    #[test]
    fn unterminated_command_is_rejected() {
        let err = raw(b"a1 CAPABILITY", &[]).unwrap_err();
        assert!(matches!(err, ImapRawError::IncompleteCommand));
    }

    #[test]
    fn empty_input_is_rejected() {
        let err = raw(b"", &[]).unwrap_err();
        assert!(matches!(err, ImapRawError::NoCommand));
    }

    #[test]
    fn eof_before_tagged_returns_error() {
        let input = b"a1 CAPABILITY\r\n";
        let err = raw(input, &[Write(input), Read(b"")]).unwrap_err();

        assert!(matches!(err, ImapRawError::Eof));
    }

    /// The exchange ends on the last completion: the bytes past it stay
    /// unread, for the next exchange.
    #[test]
    fn bytes_past_last_completion_stay_unread() {
        let input = b"a1 NOOP\r\n";
        let steps = [Write(input), Read(b"a1 OK done\r\n* 4 EXISTS\r\n")];
        let run = run(
            imap_raw(
                Io::<Imap>::new(),
                HANDLE,
                input.to_vec(),
                Default::default(),
            ),
            &steps,
        );

        assert_eq!(run.output.unwrap(), vec![b"a1 OK done\r\n".to_vec()]);
        assert_eq!(b"* 4 EXISTS\r\n", run.unread.as_slice());
    }

    /// A response split across reads, inside its literal, is returned
    /// whole.
    #[test]
    fn response_split_across_reads_is_whole() {
        let input = b"a1 FETCH 1 BODY[]\r\n";
        let steps = [
            Write(input),
            Read(b"* 1 FETCH (BODY[] {6}\r\nab\r"),
            Read(b"\ncd)\r\na1 OK done\r\n"),
        ];
        let out = raw(input, &steps).unwrap();

        assert_eq!(out[0], b"* 1 FETCH (BODY[] {6}\r\nab\r\ncd)\r\n");
        assert_eq!(out.len(), 2);
    }
}
