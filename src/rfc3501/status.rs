#![cfg(any())]
//! IMAP STATUS coroutine returning the requested status items.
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
//!     rfc3501::status::ImapMailboxStatus,
//!     types::status::StatusDataItemName,
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negotiated, IMAP-authenticated)
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let mut fragmentizer = Fragmentizer::new(50 * 1024 * 1024);
//! let mut buf = [0u8; 4096];
//!
//! let mailbox = "INBOX".try_into().unwrap();
//! let item_names = vec![
//!     StatusDataItemName::Messages,
//!     StatusDataItemName::Recent,
//! ];
//! let mut coroutine = ImapMailboxStatus::new(mailbox, item_names);
//! let mut tags = TagGenerator::new();
//! let mut tag;
//! let mut arg = None;
//!
//! let items = loop {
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
//!         ImapCoroutineState::Complete(Ok(out)) => break out.data,
//!         ImapCoroutineState::Complete(Err(err)) => panic!("{err}"),
//!     }
//! };
//!
//! println!("{items:?}");
//! ```

use core::fmt;

use alloc::{borrow::Cow, string::String, string::ToString, vec::Vec};

use imap_codec::{
    CommandCodec,
    fragmentizer::Fragmentizer,
    imap_types::{
        command::CommandBody,
        mailbox::Mailbox,
        response::{Data, StatusKind, Tagged},
        status::{StatusDataItem, StatusDataItemName},
    },
};
use log::trace;
use thiserror::Error;

use crate::{coroutine::*, imap_try, rfc3501::mailbox::encode_inplace, send::*};

/// Failure causes during the IMAP STATUS flow.
#[derive(Clone, Debug, Error)]
pub enum ImapMailboxStatusError {
    /// The server rejected the command with a NO response.
    #[error("IMAP STATUS failed: NO {0}")]
    No(ImapStatusError),
    /// The server rejected the command with a BAD response.
    #[error("IMAP STATUS failed: BAD {0}")]
    Bad(ImapStatusError),
    /// The server closed the session with an untagged BYE.
    #[error("IMAP STATUS failed: BYE {0}")]
    Bye(String),
    /// The exchange ended without a tagged response from the server.
    #[error("IMAP STATUS failed: server did not return a tagged response")]
    MissingTagged,
    /// The underlying send/receive exchange failed (EOF, decode, framing).
    #[error("IMAP STATUS failed: {0}")]
    Send(#[from] ImapSendError),
}

/// I/O-free IMAP STATUS coroutine.
pub struct ImapMailboxStatus {
    state: State,
}

impl ImapMailboxStatus {
    /// Builds a STATUS coroutine requesting the `item_names` counters of
    /// `mailbox`.
    pub fn new(
        mut mailbox: Mailbox<'static>,
        item_names: impl Into<Cow<'static, [StatusDataItemName]>>,
    ) -> Self {
        encode_inplace(&mut mailbox);

        let body = CommandBody::Status {
            mailbox,
            item_names: item_names.into(),
        };

        trace!("send IMAP command {body:?}");

        let state = State::Send(ImapSend::command(body));

        Self { state }
    }
}

impl ImapCoroutine for ImapMailboxStatus {
    type Yield = ImapYield;
    type Return = Result<ImapOutput<Vec<StatusDataItem>>, ImapMailboxStatusError>;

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
                    let err = ImapMailboxStatusError::Bye(bye.text.to_string());
                    return ImapCoroutineState::Complete(Err(err));
                }

                let Some(Tagged { body, .. }) = out.tagged else {
                    let err = ImapMailboxStatusError::MissingTagged;
                    return ImapCoroutineState::Complete(Err(err));
                };

                let mut items = Vec::new();
                for data in out.data {
                    if let Data::Status {
                        mailbox: _,
                        items: status_items,
                    } = data
                    {
                        items.extend(status_items.into_owned());
                    }
                }

                match body.kind {
                    StatusKind::Ok => ImapCoroutineState::Complete(Ok(ImapOutput {
                        data: items,
                        alerts,
                        skipped: out.skipped,
                        partial: out.partial,
                    })),
                    StatusKind::No => {
                        let err = ImapMailboxStatusError::No(body.into());
                        ImapCoroutineState::Complete(Err(err))
                    }
                    StatusKind::Bad => {
                        let err = ImapMailboxStatusError::Bad(body.into());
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
            Self::Send(_) => f.write_str("send status"),
        }
    }
}

#[cfg(test)]
mod tests {
    use core::str;

    use alloc::{borrow::ToOwned, format, vec, vec::Vec};

    use crate::rfc3501::status::*;

    fn items() -> Vec<StatusDataItemName> {
        vec![StatusDataItemName::Messages, StatusDataItemName::Recent]
    }

    #[test]
    fn success_returns_items() {
        let mut status =
            ImapMailboxStatus::new("INBOX".try_into().expect("valid mailbox"), items());
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut status, &mut frag);
        let bytes = expect_wants_write(&mut status, &mut frag, Some(b"A1"));
        let line = str::from_utf8(&bytes).expect("utf8 command");
        let tag = first_word(line).to_owned();
        assert!(line.contains("STATUS INBOX"));

        expect_wants_read(&mut status, &mut frag);

        let reply =
            format!("* STATUS INBOX (MESSAGES 42 RECENT 3)\r\n{tag} OK STATUS completed\r\n");
        let out = expect_complete_ok(&mut status, &mut frag, reply.as_bytes());
        assert_eq!(2, out.data.len());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let mut status =
            ImapMailboxStatus::new("INBOX".try_into().expect("valid mailbox"), items());
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut status, &mut frag);
        let bytes = expect_wants_write(&mut status, &mut frag, Some(b"A1"));
        let tag = first_word(str::from_utf8(&bytes).expect("utf8 command")).to_owned();

        expect_wants_read(&mut status, &mut frag);

        let reply = format!("{tag} NO mailbox does not exist\r\n");
        let err = expect_complete_err(&mut status, &mut frag, reply.as_bytes());
        let ImapMailboxStatusError::No(text) = err else {
            panic!("expected ImapMailboxStatusError::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox does not exist");
    }

    #[test]
    fn bye_returns_bye_error() {
        let mut status =
            ImapMailboxStatus::new("INBOX".try_into().expect("valid mailbox"), items());
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut status, &mut frag);
        let _ = expect_wants_write(&mut status, &mut frag, Some(b"A1"));
        expect_wants_read(&mut status, &mut frag);

        let err = expect_complete_err(&mut status, &mut frag, b"* BYE going down\r\n");
        let ImapMailboxStatusError::Bye(text) = err else {
            panic!("expected ImapMailboxStatusError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    fn expect_wants_tag(cor: &mut ImapMailboxStatus, frag: &mut Fragmentizer) {
        match cor.resume(frag, None) {
            ImapCoroutineState::Yielded(ImapYield::WantsTag) => {}
            state => panic!("expected WantsTag, got {state:?}"),
        }
    }

    fn expect_wants_write(
        cor: &mut ImapMailboxStatus,
        frag: &mut Fragmentizer,
        arg: Option<&[u8]>,
    ) -> Vec<u8> {
        match cor.resume(frag, arg) {
            ImapCoroutineState::Yielded(ImapYield::WantsWrite(bytes)) => bytes,
            state => panic!("expected WantsWrite, got {state:?}"),
        }
    }

    fn expect_wants_read(cor: &mut ImapMailboxStatus, frag: &mut Fragmentizer) {
        match cor.resume(frag, None) {
            ImapCoroutineState::Yielded(ImapYield::WantsRead) => {}
            state => panic!("expected WantsRead, got {state:?}"),
        }
    }

    fn expect_complete_ok(
        cor: &mut ImapMailboxStatus,
        frag: &mut Fragmentizer,
        reply: &[u8],
    ) -> ImapOutput<Vec<StatusDataItem>> {
        match cor.resume(frag, Some(reply)) {
            ImapCoroutineState::Complete(Ok(value)) => value,
            state => panic!("expected Complete(Ok), got {state:?}"),
        }
    }

    fn expect_complete_err(
        cor: &mut ImapMailboxStatus,
        frag: &mut Fragmentizer,
        reply: &[u8],
    ) -> ImapMailboxStatusError {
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
