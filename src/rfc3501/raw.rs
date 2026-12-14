//! # Raw commands
//!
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::raw::imap_raw,
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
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
//!             ImapYield::Net(NetYield::Write(write)) => {
//!                 stream.write_all(&write.bytes).unwrap();
//!                 answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
//!             }
//!             ImapYield::Net(NetYield::Read(read)) => {
//!                 let spare = answer.spare(read.handle).unwrap();
//!                 let n = stream.read(spare).unwrap();
//!                 answer.filled(read.handle, n);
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
use io_free::{buffer::Handle, io::Io, vocab::Yields};
use io_net::{NetAsk, NetError, NetRead, NetWrite};
use log::{debug, trace};

use crate::send::{IMAP_MAX_MESSAGE_LEN, ImapMessageEnd};

/// Default [`ImapRawOptions::max_response_len`], in octets.
pub const DEFAULT_MAX_RESPONSE_LEN: usize = 1024 * 1024 * 1024;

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
    use crate::rfc3501::raw::*;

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
        let err = imap_raw_tags(b"CAPABILITY\r\n").unwrap_err();
        assert!(matches!(err, ImapRawError::MissingTag));
    }

    #[test]
    fn duplicate_tag_is_rejected() {
        let err = imap_raw_tags(b"a1 NOOP\r\na1 NOOP\r\n").unwrap_err();
        assert!(matches!(err, ImapRawError::DuplicateTag(tag) if tag == "a1"));
    }

    #[test]
    fn unterminated_command_is_rejected() {
        let err = imap_raw_tags(b"a1 CAPABILITY").unwrap_err();
        assert!(matches!(err, ImapRawError::IncompleteCommand));
    }

    #[test]
    fn empty_input_is_rejected() {
        let err = imap_raw_tags(b"").unwrap_err();
        assert!(matches!(err, ImapRawError::NoCommand));
    }
}
