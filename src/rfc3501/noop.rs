#![cfg(any())]
//! IMAP NOOP coroutine, useful as keep-alive or update poll.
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
//!     rfc3501::noop::ImapNoop,
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negotiated, IMAP-authenticated)
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let mut fragmentizer = Fragmentizer::new(50 * 1024 * 1024);
//! let mut buf = [0u8; 4096];
//!
//! let mut coroutine = ImapNoop::new();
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
//!         ImapCoroutineState::Complete(Ok(_out)) => break,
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

use crate::{coroutine::*, imap_try, rfc3501::updates::ImapMailboxUpdates, send::*};

/// Failure causes during the IMAP NOOP flow.
#[derive(Clone, Debug, Error)]
pub enum ImapNoopError {
    /// The server rejected the command with a NO response.
    #[error("IMAP NOOP failed: NO {0}")]
    No(ImapStatusError),
    /// The server rejected the command with a BAD response.
    #[error("IMAP NOOP failed: BAD {0}")]
    Bad(ImapStatusError),
    /// The server closed the session with an untagged BYE.
    #[error("IMAP NOOP failed: BYE {0}")]
    Bye(String),
    /// The exchange ended without a tagged response from the server.
    #[error("IMAP NOOP failed: server did not return a tagged response")]
    MissingTagged,
    /// The underlying send/receive exchange failed (EOF, decode, framing).
    #[error("IMAP NOOP failed: {0}")]
    Send(#[from] ImapSendError),
}

/// I/O-free IMAP NOOP coroutine.
pub struct ImapNoop {
    state: State,
}

impl ImapNoop {
    /// Builds a NOOP coroutine polling the server for pending updates
    /// (or just keeping the session alive).
    pub fn new() -> Self {
        let body = CommandBody::Noop;

        trace!("send IMAP command {body:?}");

        let state = State::Send(ImapSend::command(body));

        Self { state }
    }
}

impl Default for ImapNoop {
    fn default() -> Self {
        Self::new()
    }
}

impl ImapCoroutine for ImapNoop {
    type Yield = ImapYield;
    type Return = Result<ImapOutput<ImapMailboxUpdates>, ImapNoopError>;

    fn resume(
        &mut self,
        fragmentizer: &mut Fragmentizer,
        arg: Option<&[u8]>,
    ) -> ImapCoroutineState<Self::Yield, Self::Return> {
        match &mut self.state {
            State::Send(send) => {
                let out = imap_try!(send, fragmentizer, arg);
                let alerts = out.alerts();

                if let Some(bye) = out.bye {
                    let err = ImapNoopError::Bye(bye.text.to_string());
                    return ImapCoroutineState::Complete(Err(err));
                }

                let Some(Tagged { body, .. }) = out.tagged else {
                    let err = ImapNoopError::MissingTagged;
                    return ImapCoroutineState::Complete(Err(err));
                };

                match body.kind {
                    StatusKind::Ok => ImapCoroutineState::Complete(Ok(ImapOutput {
                        data: ImapMailboxUpdates::from_data(out.data),
                        alerts,
                        skipped: out.skipped,
                        partial: out.partial,
                    })),
                    StatusKind::No => {
                        let err = ImapNoopError::No(body.into());
                        ImapCoroutineState::Complete(Err(err))
                    }
                    StatusKind::Bad => {
                        let err = ImapNoopError::Bad(body.into());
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
            Self::Send(_) => f.write_str("send noop"),
        }
    }
}

#[cfg(test)]
mod tests {
    use core::str;

    use alloc::{borrow::ToOwned, format, vec, vec::Vec};

    use crate::rfc3501::noop::*;

    #[test]
    fn success_returns_ok() {
        let mut noop = ImapNoop::new();
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut noop, &mut frag);
        let bytes = expect_wants_write(&mut noop, &mut frag, Some(b"A1"));
        let line = str::from_utf8(&bytes).expect("utf8 command");
        let tag = first_word(line).to_owned();
        assert!(line.trim_end().ends_with("NOOP"));

        expect_wants_read(&mut noop, &mut frag);

        let reply = format!("{tag} OK NOOP completed\r\n");
        expect_complete_ok(&mut noop, &mut frag, reply.as_bytes());
    }

    #[test]
    fn success_returns_mailbox_updates() {
        let mut noop = ImapNoop::new();
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut noop, &mut frag);
        let _ = expect_wants_write(&mut noop, &mut frag, Some(b"A1"));
        expect_wants_read(&mut noop, &mut frag);

        let reply = b"* 3 EXPUNGE\r\n\
            * 3 EXPUNGE\r\n\
            * 5 EXISTS\r\n\
            * 1 RECENT\r\n\
            * 2 FETCH (FLAGS (\\Seen))\r\n\
            * 4 FETCH (FLAGS (OIB-Seen-[Gmail]/All Mail))\r\n\
            * OK [ALERT] maintenance at midnight\r\n\
            A1 OK NOOP completed\r\n";
        let out = expect_complete_ok(&mut noop, &mut frag, reply);
        assert!(out.skipped.is_empty());
        assert_eq!(4, out.partial[0].seq.get());
        assert_eq!(["maintenance at midnight"], *out.alerts);

        let updates = out.data;
        let expunged: Vec<u32> = updates.expunged.iter().map(|seq| seq.get()).collect();
        assert_eq!(vec![3, 3], expunged);
        assert_eq!(Some(5), updates.exists);
        assert_eq!(Some(1), updates.recent);
        assert_eq!(1, updates.fetched.len());
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let mut noop = ImapNoop::new();
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut noop, &mut frag);
        let bytes = expect_wants_write(&mut noop, &mut frag, Some(b"A1"));
        let tag = first_word(str::from_utf8(&bytes).expect("utf8 command")).to_owned();

        expect_wants_read(&mut noop, &mut frag);

        let reply = format!("{tag} BAD NOOP syntax error\r\n");
        let err = expect_complete_err(&mut noop, &mut frag, reply.as_bytes());
        let ImapNoopError::Bad(text) = err else {
            panic!("expected ImapNoopError::Bad, got {err:?}");
        };
        assert_eq!(text.text, "NOOP syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let mut noop = ImapNoop::new();
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut noop, &mut frag);
        let _ = expect_wants_write(&mut noop, &mut frag, Some(b"A1"));
        expect_wants_read(&mut noop, &mut frag);

        let err = expect_complete_err(&mut noop, &mut frag, b"* BYE going down\r\n");
        let ImapNoopError::Bye(text) = err else {
            panic!("expected ImapNoopError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    fn expect_wants_tag(cor: &mut ImapNoop, frag: &mut Fragmentizer) {
        match cor.resume(frag, None) {
            ImapCoroutineState::Yielded(ImapYield::WantsTag) => {}
            state => panic!("expected WantsTag, got {state:?}"),
        }
    }

    fn expect_wants_write(
        cor: &mut ImapNoop,
        frag: &mut Fragmentizer,
        arg: Option<&[u8]>,
    ) -> Vec<u8> {
        match cor.resume(frag, arg) {
            ImapCoroutineState::Yielded(ImapYield::WantsWrite(bytes)) => bytes,
            state => panic!("expected WantsWrite, got {state:?}"),
        }
    }

    fn expect_wants_read(cor: &mut ImapNoop, frag: &mut Fragmentizer) {
        match cor.resume(frag, None) {
            ImapCoroutineState::Yielded(ImapYield::WantsRead) => {}
            state => panic!("expected WantsRead, got {state:?}"),
        }
    }

    fn expect_complete_ok(
        cor: &mut ImapNoop,
        frag: &mut Fragmentizer,
        reply: &[u8],
    ) -> ImapOutput<ImapMailboxUpdates> {
        match cor.resume(frag, Some(reply)) {
            ImapCoroutineState::Complete(Ok(updates)) => updates,
            state => panic!("expected Complete(Ok), got {state:?}"),
        }
    }

    fn expect_complete_err(
        cor: &mut ImapNoop,
        frag: &mut Fragmentizer,
        reply: &[u8],
    ) -> ImapNoopError {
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
