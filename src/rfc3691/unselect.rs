#![cfg(any())]
//! IMAP UNSELECT coroutine: like CLOSE but without expunging \Deleted.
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
//!     rfc3691::unselect::ImapMailboxUnselect,
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negotiated, IMAP-authenticated)
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let mut fragmentizer = Fragmentizer::new(50 * 1024 * 1024);
//! let mut buf = [0u8; 4096];
//!
//! let mut coroutine = ImapMailboxUnselect::new();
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

/// Failure causes during the IMAP UNSELECT flow.
#[derive(Clone, Debug, Error)]
pub enum ImapMailboxUnselectError {
    /// The server rejected the UNSELECT command with a NO response.
    #[error("IMAP UNSELECT failed: NO {0}")]
    No(ImapStatusError),
    /// The server rejected the UNSELECT command with a BAD response.
    #[error("IMAP UNSELECT failed: BAD {0}")]
    Bad(ImapStatusError),
    /// The server closed the connection with a BYE response.
    #[error("IMAP UNSELECT failed: BYE {0}")]
    Bye(String),
    /// The server never answered with a tagged response.
    #[error("IMAP UNSELECT failed: server did not return a tagged response")]
    MissingTagged,
    /// The underlying send sub-coroutine failed.
    #[error("IMAP UNSELECT failed: {0}")]
    Send(#[from] ImapSendError),
}

/// I/O-free IMAP UNSELECT coroutine.
pub struct ImapMailboxUnselect {
    state: State,
}

impl ImapMailboxUnselect {
    /// Creates a coroutine that UNSELECTs the current mailbox without
    /// expunging its \Deleted messages.
    pub fn new() -> Self {
        let body = CommandBody::Unselect;

        trace!("send IMAP command {body:?}");

        let state = State::Send(ImapSend::command(body));

        Self { state }
    }
}

impl Default for ImapMailboxUnselect {
    fn default() -> Self {
        Self::new()
    }
}

impl ImapCoroutine for ImapMailboxUnselect {
    type Yield = ImapYield;
    type Return = Result<(), ImapMailboxUnselectError>;

    fn resume(
        &mut self,
        fragmentizer: &mut Fragmentizer,
        arg: Option<&[u8]>,
    ) -> ImapCoroutineState<Self::Yield, Self::Return> {
        match &mut self.state {
            State::Send(send) => {
                let out = imap_try!(send, fragmentizer, arg);

                if let Some(bye) = out.bye {
                    let err = ImapMailboxUnselectError::Bye(bye.text.to_string());
                    return ImapCoroutineState::Complete(Err(err));
                }

                let Some(Tagged { body, .. }) = out.tagged else {
                    let err = ImapMailboxUnselectError::MissingTagged;
                    return ImapCoroutineState::Complete(Err(err));
                };

                match body.kind {
                    StatusKind::Ok => ImapCoroutineState::Complete(Ok(())),
                    StatusKind::No => {
                        let err = ImapMailboxUnselectError::No(body.into());
                        ImapCoroutineState::Complete(Err(err))
                    }
                    StatusKind::Bad => {
                        let err = ImapMailboxUnselectError::Bad(body.into());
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
            Self::Send(_) => f.write_str("send unselect"),
        }
    }
}

#[cfg(test)]
mod tests {
    use core::str;

    use alloc::{borrow::ToOwned, format, vec::Vec};

    use crate::rfc3691::unselect::*;

    #[test]
    fn success_returns_ok() {
        let mut unselect = ImapMailboxUnselect::new();
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut unselect, &mut frag);
        let bytes = expect_wants_write(&mut unselect, &mut frag, Some(b"A1"));
        let line = str::from_utf8(&bytes).expect("utf8 command");
        let tag = first_word(line).to_owned();
        assert!(line.trim_end().ends_with("UNSELECT"));

        expect_wants_read(&mut unselect, &mut frag);

        let reply = format!("{tag} OK UNSELECT completed\r\n");
        expect_complete_ok(&mut unselect, &mut frag, reply.as_bytes());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let mut unselect = ImapMailboxUnselect::new();
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut unselect, &mut frag);
        let bytes = expect_wants_write(&mut unselect, &mut frag, Some(b"A1"));
        let tag = first_word(str::from_utf8(&bytes).expect("utf8 command")).to_owned();

        expect_wants_read(&mut unselect, &mut frag);

        let reply = format!("{tag} NO no mailbox selected\r\n");
        let err = expect_complete_err(&mut unselect, &mut frag, reply.as_bytes());
        let ImapMailboxUnselectError::No(text) = err else {
            panic!("expected ImapMailboxUnselectError::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let mut unselect = ImapMailboxUnselect::new();
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut unselect, &mut frag);
        let bytes = expect_wants_write(&mut unselect, &mut frag, Some(b"A1"));
        let tag = first_word(str::from_utf8(&bytes).expect("utf8 command")).to_owned();

        expect_wants_read(&mut unselect, &mut frag);

        let reply = format!("{tag} BAD UNSELECT not supported\r\n");
        let err = expect_complete_err(&mut unselect, &mut frag, reply.as_bytes());
        let ImapMailboxUnselectError::Bad(text) = err else {
            panic!("expected ImapMailboxUnselectError::Bad, got {err:?}");
        };
        assert_eq!(text.text, "UNSELECT not supported");
    }

    #[test]
    fn bye_returns_bye_error() {
        let mut unselect = ImapMailboxUnselect::new();
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut unselect, &mut frag);
        let _ = expect_wants_write(&mut unselect, &mut frag, Some(b"A1"));
        expect_wants_read(&mut unselect, &mut frag);

        let err = expect_complete_err(&mut unselect, &mut frag, b"* BYE going down\r\n");
        let ImapMailboxUnselectError::Bye(text) = err else {
            panic!("expected ImapMailboxUnselectError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    fn expect_wants_tag(cor: &mut ImapMailboxUnselect, frag: &mut Fragmentizer) {
        match cor.resume(frag, None) {
            ImapCoroutineState::Yielded(ImapYield::WantsTag) => {}
            state => panic!("expected WantsTag, got {state:?}"),
        }
    }

    fn expect_wants_write(
        cor: &mut ImapMailboxUnselect,
        frag: &mut Fragmentizer,
        arg: Option<&[u8]>,
    ) -> Vec<u8> {
        match cor.resume(frag, arg) {
            ImapCoroutineState::Yielded(ImapYield::WantsWrite(bytes)) => bytes,
            state => panic!("expected WantsWrite, got {state:?}"),
        }
    }

    fn expect_wants_read(cor: &mut ImapMailboxUnselect, frag: &mut Fragmentizer) {
        match cor.resume(frag, None) {
            ImapCoroutineState::Yielded(ImapYield::WantsRead) => {}
            state => panic!("expected WantsRead, got {state:?}"),
        }
    }

    fn expect_complete_ok(cor: &mut ImapMailboxUnselect, frag: &mut Fragmentizer, reply: &[u8]) {
        match cor.resume(frag, Some(reply)) {
            ImapCoroutineState::Complete(Ok(())) => {}
            state => panic!("expected Complete(Ok), got {state:?}"),
        }
    }

    fn expect_complete_err(
        cor: &mut ImapMailboxUnselect,
        frag: &mut Fragmentizer,
        reply: &[u8],
    ) -> ImapMailboxUnselectError {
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
