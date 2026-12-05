#![cfg(any())]
//! IMAP CLOSE coroutine: expunge \Deleted and unselect.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::{
//!     io::{Read, Write},
//!     net::TcpStream,
//! };
//!
//! use io_imap::{
//!     codec::{fragmentizer::Fragmentizer, imap_types::core::TagGenerator},
//!     coroutine::{ImapCoroutine, ImapCoroutineState, ImapYield},
//!     rfc3501::close::ImapMailboxClose,
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negotiated, IMAP-authenticated)
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let mut fragmentizer = Fragmentizer::new(50 * 1024 * 1024);
//! let mut buf = [0u8; 4096];
//!
//! let mut coroutine = ImapMailboxClose::new();
//! let mut tags = TagGenerator::new();
//! let mut tag;
//! let mut arg = None;
//!
//! loop {
//!     match coroutine.resume(&mut fragmentizer, arg.take()) {
//!         ImapCoroutineState::Yielded(ImapYield::WantsWrite(bytes)) => {
//!             stream.write_all(&bytes).unwrap();
//!         }
//!         ImapCoroutineState::Yielded(ImapYield::WantsTag) => {
//!             tag = tags.generate();
//!             arg = Some(tag.as_ref().as_bytes());
//!         }
//!         ImapCoroutineState::Yielded(ImapYield::WantsRead) => {
//!             let n = stream.read(&mut buf).unwrap();
//!             arg = Some(&buf[..n]);
//!         }
//!         ImapCoroutineState::Complete(Ok(())) => break,
//!         ImapCoroutineState::Complete(Err(err)) => panic!("{err}"),
//!     }
//! }
//! ```

use core::fmt;

use alloc::string::{String, ToString};

use imap_codec::{
    CommandCodec,
    fragmentizer::Fragmentizer,
    imap_types::{
        command::CommandBody,
        response::{StatusKind, Tagged},
    },
};
use log::trace;
use thiserror::Error;

use crate::{coroutine::*, imap_try, send::*};

/// Failure causes during the IMAP CLOSE flow.
#[derive(Clone, Debug, Error)]
pub enum ImapMailboxCloseError {
    /// The server rejected the command with a NO response.
    #[error("IMAP CLOSE failed: NO {0}")]
    No(ImapStatusError),
    /// The server rejected the command with a BAD response.
    #[error("IMAP CLOSE failed: BAD {0}")]
    Bad(ImapStatusError),
    /// The server closed the session with an untagged BYE.
    #[error("IMAP CLOSE failed: BYE {0}")]
    Bye(String),
    /// The exchange ended without a tagged response from the server.
    #[error("IMAP CLOSE failed: server did not return a tagged response")]
    MissingTagged,
    /// The underlying send/receive exchange failed (EOF, decode, framing).
    #[error("IMAP CLOSE failed: {0}")]
    Send(#[from] ImapSendError),
}

/// I/O-free IMAP CLOSE coroutine.
pub struct ImapMailboxClose {
    state: State,
}

impl ImapMailboxClose {
    /// Builds a CLOSE coroutine expunging `\Deleted` messages and
    /// unselecting the mailbox.
    pub fn new() -> Self {
        let body = CommandBody::Close;

        trace!("send IMAP command {body:?}");

        let state = State::Send(ImapSend::command(body));

        Self { state }
    }
}

impl Default for ImapMailboxClose {
    fn default() -> Self {
        Self::new()
    }
}

impl ImapCoroutine for ImapMailboxClose {
    type Yield = ImapYield;
    type Return = Result<(), ImapMailboxCloseError>;

    fn resume(
        &mut self,
        fragmentizer: &mut Fragmentizer,
        arg: Option<&[u8]>,
    ) -> ImapCoroutineState<Self::Yield, Self::Return> {
        match &mut self.state {
            State::Send(send) => {
                let out = imap_try!(send, fragmentizer, arg);

                if let Some(bye) = out.bye {
                    let err = ImapMailboxCloseError::Bye(bye.text.to_string());
                    return ImapCoroutineState::Complete(Err(err));
                }

                let Some(Tagged { body, .. }) = out.tagged else {
                    let err = ImapMailboxCloseError::MissingTagged;
                    return ImapCoroutineState::Complete(Err(err));
                };

                match body.kind {
                    StatusKind::Ok => ImapCoroutineState::Complete(Ok(())),
                    StatusKind::No => {
                        let err = ImapMailboxCloseError::No(body.into());
                        ImapCoroutineState::Complete(Err(err))
                    }
                    StatusKind::Bad => {
                        let err = ImapMailboxCloseError::Bad(body.into());
                        ImapCoroutineState::Complete(Err(err))
                    }
                }
            }
        }
    }
}

enum State {
    Send(ImapSend<CommandCodec>),
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Send(_) => f.write_str("send close"),
        }
    }
}

#[cfg(test)]
mod tests {
    use core::str;

    use alloc::{borrow::ToOwned, format, vec::Vec};

    use crate::rfc3501::close::*;

    #[test]
    fn success_returns_ok() {
        let mut close = ImapMailboxClose::new();
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut close, &mut frag);
        let bytes = expect_wants_write(&mut close, &mut frag, Some(b"A1"));
        let line = str::from_utf8(&bytes).expect("utf8 command");
        let tag = first_word(line).to_owned();
        assert!(line.trim_end().ends_with("CLOSE"));

        expect_wants_read(&mut close, &mut frag);

        let reply = format!("{tag} OK CLOSE completed\r\n");
        expect_complete_ok(&mut close, &mut frag, reply.as_bytes());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let mut close = ImapMailboxClose::new();
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut close, &mut frag);
        let bytes = expect_wants_write(&mut close, &mut frag, Some(b"A1"));
        let tag = first_word(str::from_utf8(&bytes).expect("utf8 command")).to_owned();

        expect_wants_read(&mut close, &mut frag);

        let reply = format!("{tag} NO no mailbox selected\r\n");
        let err = expect_complete_err(&mut close, &mut frag, reply.as_bytes());
        let ImapMailboxCloseError::No(text) = err else {
            panic!("expected ImapMailboxCloseError::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let mut close = ImapMailboxClose::new();
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut close, &mut frag);
        let bytes = expect_wants_write(&mut close, &mut frag, Some(b"A1"));
        let tag = first_word(str::from_utf8(&bytes).expect("utf8 command")).to_owned();

        expect_wants_read(&mut close, &mut frag);

        let reply = format!("{tag} BAD CLOSE syntax error\r\n");
        let err = expect_complete_err(&mut close, &mut frag, reply.as_bytes());
        let ImapMailboxCloseError::Bad(text) = err else {
            panic!("expected ImapMailboxCloseError::Bad, got {err:?}");
        };
        assert_eq!(text.text, "CLOSE syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let mut close = ImapMailboxClose::new();
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut close, &mut frag);
        let _ = expect_wants_write(&mut close, &mut frag, Some(b"A1"));
        expect_wants_read(&mut close, &mut frag);

        let err = expect_complete_err(&mut close, &mut frag, b"* BYE going down\r\n");
        let ImapMailboxCloseError::Bye(text) = err else {
            panic!("expected ImapMailboxCloseError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    fn expect_wants_tag(cor: &mut ImapMailboxClose, frag: &mut Fragmentizer) {
        match cor.resume(frag, None) {
            ImapCoroutineState::Yielded(ImapYield::WantsTag) => {}
            state => panic!("expected WantsTag, got {state:?}"),
        }
    }

    fn expect_wants_write(
        cor: &mut ImapMailboxClose,
        frag: &mut Fragmentizer,
        arg: Option<&[u8]>,
    ) -> Vec<u8> {
        match cor.resume(frag, arg) {
            ImapCoroutineState::Yielded(ImapYield::WantsWrite(bytes)) => bytes,
            state => panic!("expected WantsWrite, got {state:?}"),
        }
    }

    fn expect_wants_read(cor: &mut ImapMailboxClose, frag: &mut Fragmentizer) {
        match cor.resume(frag, None) {
            ImapCoroutineState::Yielded(ImapYield::WantsRead) => {}
            state => panic!("expected WantsRead, got {state:?}"),
        }
    }

    fn expect_complete_ok(cor: &mut ImapMailboxClose, frag: &mut Fragmentizer, reply: &[u8]) {
        match cor.resume(frag, Some(reply)) {
            ImapCoroutineState::Complete(Ok(())) => {}
            state => panic!("expected Complete(Ok), got {state:?}"),
        }
    }

    fn expect_complete_err(
        cor: &mut ImapMailboxClose,
        frag: &mut Fragmentizer,
        reply: &[u8],
    ) -> ImapMailboxCloseError {
        match cor.resume(frag, Some(reply)) {
            ImapCoroutineState::Complete(Err(err)) => err,
            state => panic!("expected Complete(Err), got {state:?}"),
        }
    }

    fn first_word(line: &str) -> &str {
        line.split_whitespace()
            .next()
            .expect("first whitespace-separated token")
    }
}
