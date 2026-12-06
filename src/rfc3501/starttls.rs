//! IMAP STARTTLS coroutine; refuses the upgrade when the server sent
//! bytes past its tagged response.
//!
//! RFC 3501 §6.2.1 forbids trailing bytes, so their presence is a
//! STARTTLS-injection signal: the coroutine fails with
//! [`ImapStartTlsError::Injection`], the bytes left unread.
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
//!     rfc3501::starttls::imap_start_tls,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let coroutine = pin!(imap_start_tls(Io::<Imap>::new(), Handle(0)));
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
//!             _ => unreachable!(
//!                 "STARTTLS only asks tags, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use imap_codec::imap_types::utils::escape_byte_string;
use io_free::{
    io::Io,
    net::{Handle, NetError},
};
use log::{debug, trace};

use crate::coroutine::{ImapIo, ImapTagNext};

/// Failure causes during the IMAP STARTTLS handshake.
#[derive(Clone, Debug)]
pub enum ImapStartTlsError {
    /// The server rejected the command with a NO response.
    No(String),
    /// The server rejected the command with a BAD response.
    Bad(String),
    /// The server greeted with a BYE.
    Bye(String),
    /// The stream reached EOF during the STARTTLS exchange.
    Eof,
    /// A response line ran past the given number of octets.
    LineTooLong(usize),
    /// The server sent bytes past its tagged OK.
    ///
    /// RFC 3501 §6.2.1 forbids them, so their presence means an attacker
    /// injected plaintext the stream would read as if sent over TLS. The
    /// bytes stay unread in the host's buffer: the stream must not be
    /// upgraded, nor that buffer read once it is.
    Injection,
    /// The host failed a network request.
    Net(NetError),
}

impl fmt::Display for ImapStartTlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(text) => write!(f, "IMAP STARTTLS failed: NO {text}"),
            Self::Bad(text) => write!(f, "IMAP STARTTLS failed: BAD {text}"),
            Self::Bye(text) => write!(f, "IMAP STARTTLS failed: BYE {text}"),
            Self::Eof => f.write_str("IMAP STARTTLS failed: reached unexpected EOF on stream"),
            Self::LineTooLong(len) => write!(
                f,
                "IMAP STARTTLS failed: response line longer than {len} octets"
            ),
            Self::Injection => f.write_str(
                "IMAP STARTTLS failed: bytes past the tagged response, refusing the TLS upgrade",
            ),
            Self::Net(_) => f.write_str("IMAP STARTTLS failed"),
        }
    }
}

impl Error for ImapStartTlsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
}

impl From<NetError> for ImapStartTlsError {
    fn from(err: NetError) -> Self {
        match err {
            NetError::Eof => Self::Eof,
            err => Self::Net(err),
        }
    }
}

impl ImapStartTlsError {
    /// Whether the server closed the session with BYE, or the stream
    /// ended during the exchange.
    pub(crate) fn ends_session(&self) -> bool {
        match self {
            Self::Bye(_) | Self::Eof => true,
            Self::No(_) | Self::Bad(_) | Self::LineTooLong(_) | Self::Injection | Self::Net(_) => {
                false
            }
        }
    }
}

/// Longest response line accepted before the upgrade, in octets.
const MAX_LINE_LEN: usize = 64 * 1024;

/// Discards the plaintext greeting, sends `STARTTLS` and reads its tagged
/// response, failing with [`ImapStartTlsError::Injection`] when the
/// server sent bytes past it.
///
/// The responses are read line by line without a codec, each line
/// capped: this runs in plaintext, so anyone on the path controls the
/// input. The whole lines read past the greeting before the command is
/// written answer nothing and are discarded. Only an OK lets the upgrade
/// begin, and a refusal comes before an injection, so no caller can
/// upgrade the stream past them.
pub async fn imap_start_tls<V: ImapIo>(io: Io<V>, handle: Handle) -> Result<(), ImapStartTlsError> {
    let greeting = line_read(io, handle).await?;
    trace!("discard greeting line: {}", escape_byte_string(&greeting));

    if let Some(text) = strip_word(&greeting, b"* BYE") {
        return Err(ImapStartTlsError::Bye(text));
    }

    let tag = io.r#yield::<ImapTagNext, _, _>((), |tag| tag).await;
    let tag = tag.as_ref().as_bytes();

    let early = io.peek(handle, |mut view| {
        let data = view.data();
        let lines = data.iter().rposition(|byte| *byte == b'\n');
        let n = lines.map_or(0, |nl| nl + 1);
        view.consume(n);
        n
    });

    if early.await > 0 {
        debug!("discard the lines read before the starttls command");
    }

    let mut command = Vec::with_capacity(tag.len() + 11);
    command.extend_from_slice(tag);
    command.extend_from_slice(b" STARTTLS\r\n");
    trace!("write starttls command: {}", escape_byte_string(&command));
    io.write_owned(handle, command).await?;

    let status = loop {
        let line = line_read(io, handle).await?;
        trace!(
            "discard STARTTLS response line: {}",
            escape_byte_string(&line)
        );

        let tagged = line.starts_with(tag) && line.get(tag.len()) == Some(&b' ');

        if tagged {
            break line[tag.len() + 1..].to_vec();
        }
    };

    if strip_word(&status, b"OK").is_none() {
        return Err(match strip_word(&status, b"NO") {
            Some(text) => ImapStartTlsError::No(text),
            None => ImapStartTlsError::Bad(strip_word(&status, b"BAD").unwrap_or_default()),
        });
    }

    if io.peek(handle, |view| !view.data().is_empty()).await {
        debug!("starttls response followed by unread bytes, refusing the upgrade");
        return Err(ImapStartTlsError::Injection);
    }

    debug!("starttls accepted, ready to upgrade");
    Ok(())
}

/// Reads and consumes the next line, its LF included, capped at
/// [`MAX_LINE_LEN`] octets.
async fn line_read<V: ImapIo>(io: Io<V>, handle: Handle) -> Result<Vec<u8>, ImapStartTlsError> {
    let mut searched = 0;

    let read = io.read_until(handle, |mut view| {
        let data = view.data();
        let fresh = data.get(searched..).unwrap_or_default();

        let Some(rel) = fresh.iter().position(|byte| *byte == b'\n') else {
            searched = data.len();

            if searched > MAX_LINE_LEN {
                return Some(Err(ImapStartTlsError::LineTooLong(MAX_LINE_LEN)));
            }

            return None;
        };

        let nl = searched + rel;

        if nl >= MAX_LINE_LEN {
            return Some(Err(ImapStartTlsError::LineTooLong(MAX_LINE_LEN)));
        }

        view.consume(nl + 1);
        Some(Ok(data[..=nl].to_vec()))
    });

    read.await?
}

/// The text following `word` when `line` starts with it, whatever its
/// case: a byte compare, the codec being of no use in cleartext.
fn strip_word(line: &[u8], word: &[u8]) -> Option<String> {
    let (head, rest) = line.split_at_checked(word.len())?;

    if !head.eq_ignore_ascii_case(word) || !matches!(rest.first(), Some(b' ' | b'\r' | b'\n')) {
        return None;
    }

    Some(String::from_utf8_lossy(rest).trim().into())
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::starttls::*,
    };

    fn starttls(steps: &[Step<'_>]) -> Result<(), ImapStartTlsError> {
        script(imap_start_tls(Io::<Imap>::new(), HANDLE), steps)
    }

    fn after_command<'a>(reads: &[Step<'a>]) -> Vec<Step<'a>> {
        let mut steps = Vec::from([Read(b"* OK ready\r\n"), Write(b"A1 STARTTLS\r\n")]);
        steps.extend_from_slice(reads);
        steps
    }

    #[test]
    fn tagged_response_completes_without_leftover() {
        let steps = after_command(&[Read(b"* CAPABILITY IMAP4rev1\r\nA1 OK begin TLS\r\n")]);
        starttls(&steps).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let steps = after_command(&[Read(b"A1 NO TLS not available\r\n")]);
        let res = starttls(&steps);

        assert!(matches!(res, Err(ImapStartTlsError::No(text)) if text == "TLS not available"));
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let steps = after_command(&[Read(b"A1 BAD unknown command\r\n")]);
        let res = starttls(&steps);

        assert!(matches!(res, Err(ImapStartTlsError::Bad(text)) if text == "unknown command"));
    }

    #[test]
    fn bye_greeting_returns_bye_error() {
        let res = starttls(&[Read(b"* BYE overloaded\r\n")]);
        assert!(matches!(res, Err(ImapStartTlsError::Bye(text)) if text == "overloaded"));
    }

    #[test]
    fn injected_bytes_refuse_the_upgrade() {
        let steps = after_command(&[Read(b"A1 OK begin TLS\r\n* injected\r\n")]);
        let run = crate::coroutine::script::run(imap_start_tls(Io::<Imap>::new(), HANDLE), &steps);

        assert!(matches!(run.output, Err(ImapStartTlsError::Injection)));
        assert_eq!(b"* injected\r\n", &*run.unread);
    }

    #[test]
    fn tag_inside_a_line_is_not_the_tagged_response() {
        let steps = after_command(&[Read(b"* OK A1 OK fake\r\n"), Read(b"")]);
        let res = starttls(&steps);

        assert!(matches!(res, Err(ImapStartTlsError::Eof)));
    }

    #[test]
    fn endless_greeting_fails_past_the_cap() {
        let chunk = [b'x'; 1024];
        let err = starttls(&[ReadForever(&chunk)]).unwrap_err();

        assert!(matches!(err, ImapStartTlsError::LineTooLong(MAX_LINE_LEN)));
    }

    /// A tagged OK read with the greeting, before STARTTLS was written,
    /// is not its answer: the coroutine reads on for the server's own.
    #[test]
    fn an_ok_read_before_its_command_is_not_its_answer() {
        let steps = [
            Read(b"* OK ready\r\nA1 OK begin TLS\r\n"),
            Write(b"A1 STARTTLS\r\n"),
            Read(b"A1 OK real\r\n"),
        ];
        starttls(&steps).unwrap();
    }

    #[test]
    fn eof_returns_eof_error() {
        let err = starttls(&[Read(b"")]).unwrap_err();
        assert!(matches!(err, ImapStartTlsError::Eof));
    }
}
