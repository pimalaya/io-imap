//! IMAP server greeting reader; optionally forces a CAPABILITY
//! round-trip if the greeting carries none.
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
//!     rfc3501::greeting::{ImapGreetingGetOptions, imap_greeting_get},
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let opts = ImapGreetingGetOptions {
//!     ensure_capabilities: true,
//! };
//! let coroutine =
//!     pin!(imap_greeting_get(Io::<Imap>::new(), Handle(0), opts));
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
//!                 "the greeting only asks tags, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().capability);
//! ```

use core::{error::Error, fmt};

use alloc::{
    boxed::Box,
    string::{String, ToString},
    vec::Vec,
};

use imap_codec::{
    GreetingCodec,
    decode::Decoder,
    imap_types::{
        IntoStatic,
        response::{Capability, Code, Greeting, GreetingKind},
        secret::Secret,
        utils::escape_byte_string,
    },
};
use io_free::{
    io::Io,
    net::{Handle, NetError},
};
use log::{debug, trace};

use crate::{
    coroutine::ImapIo,
    rfc3501::capability::{ImapCapabilityGetError, imap_capability_get},
    send::{ImapSendBudget, error_bytes, literal_len},
};

/// Failure causes while reading the IMAP greeting.
#[derive(Clone, Debug)]
pub enum ImapGreetingGetError {
    /// The server refused the connection with a BYE greeting.
    Bye(String),
    /// The stream reached EOF before a complete greeting arrived.
    Eof,
    /// The greeting line could not be decoded; carries its first octets.
    DecodingFailure(Secret<Box<[u8]>>),
    /// The greeting line grew past the response bound of the commands
    /// sent before authentication; carries its first octets.
    MessageTooLong(Secret<Box<[u8]>>),
    /// The follow-up CAPABILITY round-trip failed.
    Capability(ImapCapabilityGetError),
    /// The host failed the read.
    Net(NetError),
}

impl fmt::Display for ImapGreetingGetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bye(text) => write!(f, "IMAP greeting failed: BYE {text}"),
            Self::Eof => f.write_str("IMAP greeting failed: reached unexpected EOF on stream"),
            Self::DecodingFailure(_) => f.write_str("IMAP greeting failed: decode error"),
            Self::MessageTooLong(_) => {
                f.write_str("IMAP greeting failed: parse error: message is too long")
            }
            Self::Capability(err) => fmt::Display::fmt(err, f),
            Self::Net(_) => f.write_str("IMAP greeting failed"),
        }
    }
}

impl Error for ImapGreetingGetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Capability(err) => err.source(),
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapCapabilityGetError> for ImapGreetingGetError {
    fn from(err: ImapCapabilityGetError) -> Self {
        Self::Capability(err)
    }
}

impl From<NetError> for ImapGreetingGetError {
    fn from(err: NetError) -> Self {
        Self::Net(err)
    }
}

impl ImapGreetingGetError {
    /// Whether the server refused the connection with BYE, or the stream
    /// ended before the greeting.
    pub(crate) fn ends_session(&self) -> bool {
        match self {
            Self::Bye(_) | Self::Eof => true,
            Self::DecodingFailure(_)
            | Self::MessageTooLong(_)
            | Self::Capability(_)
            | Self::Net(_) => false,
        }
    }
}

/// Decoded greeting outcome.
#[derive(Debug)]
pub struct ImapGreetingOk {
    /// Capabilities advertised in the greeting (or fetched right after,
    /// see [`ImapGreetingGetOptions::ensure_capabilities`]).
    pub capability: Vec<Capability<'static>>,
    /// Whether the greeting was `PREAUTH`: the session is already
    /// authenticated and LOGIN must be skipped.
    pub pre_authenticated: bool,
}

/// Options for [`imap_greeting_get`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapGreetingGetOptions {
    /// Fetch capabilities explicitly when the greeting carries none.
    pub ensure_capabilities: bool,
}

/// Reads the server greeting; depending on `opts`, follows up with
/// CAPABILITY when the greeting has none.
///
/// The greeting is one line, read within the response bound of the
/// commands sent before authentication. It never carries a literal, and
/// may come in plaintext from anyone on the path: a line announcing one
/// fails at once rather than waiting for its octets.
pub async fn imap_greeting_get<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    opts: ImapGreetingGetOptions,
) -> Result<ImapGreetingOk, ImapGreetingGetError> {
    let greeting = greeting_read(io, handle).await?;

    if greeting.kind == GreetingKind::Bye {
        return Err(ImapGreetingGetError::Bye(greeting.text.to_string()));
    }

    let pre_authenticated = greeting.kind == GreetingKind::PreAuth;

    let mut capability = match greeting.code {
        Some(Code::Capability(capability)) => capability.into_iter().collect(),
        _ => Vec::new(),
    };

    if opts.ensure_capabilities && capability.is_empty() {
        debug!("fetch capabilities");
        capability = imap_capability_get(io, handle).await?;
    }

    Ok(ImapGreetingOk {
        capability,
        pre_authenticated,
    })
}

/// Reads and decodes the greeting line, consuming no byte past it.
async fn greeting_read<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<Greeting<'static>, ImapGreetingGetError> {
    let max = ImapSendBudget::PRE_AUTH.message;
    let mut searched = 0;

    let read = io.read_until(handle, |mut view| {
        let data = view.data();
        let fresh = data.get(searched..).unwrap_or_default();

        let Some(rel) = fresh.iter().position(|byte| *byte == b'\n') else {
            searched = data.len();

            if data.len() >= max {
                let err = ImapGreetingGetError::MessageTooLong(error_bytes(data));
                return Some(Err(err));
            }

            return None;
        };

        let line = &data[..searched + rel + 1];
        view.consume(line.len());
        trace!("read greeting line: {}", escape_byte_string(line));

        if line.len() > max {
            let err = ImapGreetingGetError::MessageTooLong(error_bytes(line));
            return Some(Err(err));
        }

        if literal_len(line).is_some() {
            let err = ImapGreetingGetError::DecodingFailure(error_bytes(line));
            return Some(Err(err));
        }

        Some(match GreetingCodec::new().decode(line) {
            Ok(([], greeting)) => Ok(greeting.into_static()),
            _ => Err(ImapGreetingGetError::DecodingFailure(error_bytes(line))),
        })
    });

    match read.await {
        Ok(greeting) => greeting,
        Err(NetError::Eof) => Err(ImapGreetingGetError::Eof),
        Err(err) => Err(ImapGreetingGetError::Net(err)),
    }
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::greeting::*,
    };

    fn greeting(
        ensure_capabilities: bool,
        steps: &[Step<'_>],
    ) -> Result<ImapGreetingOk, ImapGreetingGetError> {
        let opts = ImapGreetingGetOptions {
            ensure_capabilities,
        };
        script(imap_greeting_get(Io::<Imap>::new(), HANDLE, opts), steps)
    }

    #[test]
    fn ok_with_inline_capability_returns_ok() {
        let reply = b"* OK [CAPABILITY IMAP4REV1 IDLE] hello\r\n";
        let ok = greeting(true, &[Read(reply)]).unwrap();

        assert!(!ok.pre_authenticated);
        assert_eq!(2, ok.capability.len());
    }

    #[test]
    fn ok_without_inline_capability_triggers_extra_round_trip() {
        let steps = [
            Read(b"* OK hello\r\n"),
            Write(b"A1 CAPABILITY\r\n"),
            Read(b"* CAPABILITY IMAP4REV1\r\nA1 OK done\r\n"),
        ];
        let ok = greeting(true, &steps).unwrap();

        assert_eq!([Capability::Imap4Rev1], *ok.capability);
    }

    #[test]
    fn preauth_sets_flag() {
        let reply = b"* PREAUTH [CAPABILITY IMAP4REV1] welcome\r\n";
        let ok = greeting(false, &[Read(reply)]).unwrap();

        assert!(ok.pre_authenticated);
    }

    #[test]
    fn bye_returns_bye_error() {
        let err = greeting(false, &[Read(b"* BYE service unavailable\r\n")]).unwrap_err();

        let ImapGreetingGetError::Bye(text) = err else {
            panic!("expected ImapGreetingGetError::Bye, got {err:?}");
        };
        assert_eq!(text, "service unavailable");
    }

    #[test]
    fn eof_returns_eof_error() {
        let err = greeting(false, &[Read(b"")]).unwrap_err();
        assert!(matches!(err, ImapGreetingGetError::Eof));
    }

    #[test]
    fn literal_returns_decoding_failure() {
        let err = greeting(false, &[Read(b"* OK {3}\r\nabc\r\n")]).unwrap_err();
        assert!(matches!(err, ImapGreetingGetError::DecodingFailure(_)));
    }

    #[test]
    fn literal_announcement_fails_before_its_octets() {
        let err = greeting(false, &[Read(b"* OK {4294967295}\r\n")]).unwrap_err();
        assert!(matches!(err, ImapGreetingGetError::DecodingFailure(_)));
    }

    /// The greeting is one line: the bytes past it stay for the next
    /// exchange, and a line cut across reads waits for its end.
    #[test]
    fn a_greeting_split_across_reads_leaves_the_bytes_past_it() {
        let steps = [Read(b"* OK hel"), Read(b"lo\r\n* 1 EXISTS\r\n")];
        let run = crate::coroutine::script::run(
            imap_greeting_get(Io::<Imap>::new(), HANDLE, Default::default()),
            &steps,
        );

        assert!(run.output.is_ok());
        assert_eq!(b"* 1 EXISTS\r\n", &*run.unread);
    }

    #[test]
    fn an_endless_greeting_line_returns_too_long_error() {
        let line = [b'x'; 64 * 1024];
        let err = greeting(false, &[ReadForever(&line)]).unwrap_err();

        assert!(matches!(err, ImapGreetingGetError::MessageTooLong(_)));
    }
}
