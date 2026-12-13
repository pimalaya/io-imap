//! # STARTTLS
//!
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::starttls::imap_start_tls,
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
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
//!             ImapYield::Random(len) => {
//!                 let mut bytes = vec![0; len];
//!                 getrandom::fill(&mut bytes).unwrap();
//!                 answer.reply(ImapOutput::Random(Ok(bytes)))
//!             }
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
//!                 "STARTTLS only asks random octets, reads and writes"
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
use io_free::{buffer::Handle, io::Io};
use io_net::{NetAsk, NetError};
use io_random::RandomError;
use log::{debug, trace};

use crate::coroutine::{ImapIo, imap_tag_next};

/// Longest response line accepted before the upgrade, in octets.
const MAX_LINE_LEN: usize = 64 * 1024;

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
    /// The host gave no random octets for the tag of the command, which
    /// was then never sent.
    Random(RandomError),
}

impl ImapStartTlsError {
    /// Whether the server closed the session with BYE, or the stream
    /// ended during the exchange.
    pub(crate) fn ends_session(&self) -> bool {
        match self {
            Self::Bye(_) | Self::Eof => true,
            Self::No(_)
            | Self::Bad(_)
            | Self::LineTooLong(_)
            | Self::Injection
            | Self::Net(_)
            | Self::Random(_) => false,
        }
    }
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
            Self::Net(_) | Self::Random(_) => f.write_str("IMAP STARTTLS failed"),
        }
    }
}

impl Error for ImapStartTlsError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            Self::Random(err) => Some(err),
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

    let tag = imap_tag_next(io).await.map_err(ImapStartTlsError::Random)?;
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
