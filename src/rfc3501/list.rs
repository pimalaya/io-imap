#![cfg(any())]
//! IMAP LIST coroutine returning matched mailbox rows.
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
//!     rfc3501::list::ImapMailboxList,
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negotiated, IMAP-authenticated)
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let mut fragmentizer = Fragmentizer::new(50 * 1024 * 1024);
//! let mut buf = [0u8; 4096];
//!
//! let reference = "".try_into().unwrap();
//! let pattern = "*".try_into().unwrap();
//! let mut coroutine = ImapMailboxList::new(reference, pattern);
//! let mut tags = TagGenerator::new();
//! let mut tag;
//! let mut arg = None;
//!
//! let mailboxes = loop {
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
//! println!("{mailboxes:?}");
//! ```

use core::fmt;

use alloc::{string::String, string::ToString, vec::Vec};

use imap_codec::{
    CommandCodec,
    fragmentizer::Fragmentizer,
    imap_types::{
        command::CommandBody,
        core::QuotedChar,
        flag::FlagNameAttribute,
        mailbox::{ListMailbox, Mailbox},
        response::{Data, StatusKind, Tagged},
    },
};
use log::trace;
use thiserror::Error;

use crate::{
    coroutine::*,
    imap_try,
    rfc3501::mailbox::{decode_inplace, encode_inplace, encode_list_inplace},
    send::*,
};

/// `(mailbox, hierarchy delimiter, attributes)` rows from LIST or LSUB.
pub type ImapMailboxListing = Vec<(
    Mailbox<'static>,
    Option<QuotedChar>,
    Vec<FlagNameAttribute<'static>>,
)>;

/// Failure causes during the IMAP LIST flow.
#[derive(Clone, Debug, Error)]
pub enum ImapMailboxListError {
    /// The server rejected the command with a NO response.
    #[error("IMAP LIST failed: NO {0}")]
    No(ImapStatusError),
    /// The server rejected the command with a BAD response.
    #[error("IMAP LIST failed: BAD {0}")]
    Bad(ImapStatusError),
    /// The server closed the session with an untagged BYE.
    #[error("IMAP LIST failed: BYE {0}")]
    Bye(String),
    /// The exchange ended without a tagged response from the server.
    #[error("IMAP LIST failed: server did not return a tagged response")]
    MissingTagged,
    /// The underlying send/receive exchange failed (EOF, decode, framing).
    #[error("IMAP LIST failed: {0}")]
    Send(#[from] ImapSendError),
}

/// I/O-free IMAP LIST coroutine.
pub struct ImapMailboxList {
    state: State,
}

impl ImapMailboxList {
    /// Builds a LIST coroutine listing mailboxes matching
    /// `mailbox_wildcard` under `reference`.
    pub fn new(
        mut reference: Mailbox<'static>,
        mut mailbox_wildcard: ListMailbox<'static>,
    ) -> Self {
        encode_inplace(&mut reference);
        encode_list_inplace(&mut mailbox_wildcard);

        let body = CommandBody::List {
            reference,
            mailbox_wildcard,
        };

        trace!("send IMAP command {body:?}");

        let state = State::Send(ImapSend::command(body));

        Self { state }
    }
}

impl ImapCoroutine for ImapMailboxList {
    type Yield = ImapYield;
    type Return = Result<ImapOutput<ImapMailboxListing>, ImapMailboxListError>;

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
                    let err = ImapMailboxListError::Bye(bye.text.to_string());
                    return ImapCoroutineState::Complete(Err(err));
                }

                let Some(Tagged { body, .. }) = out.tagged else {
                    let err = ImapMailboxListError::MissingTagged;
                    return ImapCoroutineState::Complete(Err(err));
                };

                let mut mailboxes = Vec::new();
                for data in out.data {
                    if let Data::List {
                        items,
                        delimiter,
                        mailbox,
                    } = data
                    {
                        let mut mailbox = mailbox;
                        decode_inplace(&mut mailbox);
                        mailboxes.push((mailbox, delimiter, items));
                    }
                }

                match body.kind {
                    StatusKind::Ok => ImapCoroutineState::Complete(Ok(ImapOutput {
                        data: mailboxes,
                        alerts,
                        skipped: out.skipped,
                        partial: out.partial,
                    })),
                    StatusKind::No => {
                        let err = ImapMailboxListError::No(body.into());
                        ImapCoroutineState::Complete(Err(err))
                    }
                    StatusKind::Bad => {
                        let err = ImapMailboxListError::Bad(body.into());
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
            Self::Send(_) => f.write_str("send list"),
        }
    }
}

#[cfg(test)]
mod tests {
    use core::str;

    use alloc::{borrow::ToOwned, format, vec::Vec};

    use crate::rfc3501::list::*;

    #[test]
    fn success_returns_rows() {
        let reference: Mailbox = "".try_into().expect("valid reference");
        let pattern: ListMailbox = "*".try_into().expect("valid pattern");
        let mut list = ImapMailboxList::new(reference, pattern);
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut list, &mut frag);
        let bytes = expect_wants_write(&mut list, &mut frag, Some(b"A1"));
        let tag = first_word(str::from_utf8(&bytes).expect("utf8 command")).to_owned();

        expect_wants_read(&mut list, &mut frag);

        let reply = format!(
            "* LIST (\\HasNoChildren) \"/\" INBOX\r\n\
             * LIST (\\HasNoChildren) \"/\" Archive\r\n\
             {tag} OK LIST completed\r\n",
        );
        let rows = expect_complete_ok(&mut list, &mut frag, reply.as_bytes());
        assert_eq!(2, rows.data.len());
        assert!(rows.skipped.is_empty());
    }

    #[test]
    fn skipped_row_is_returned_beside_the_rows() {
        let mut list = ImapMailboxList::new(
            "".try_into().expect("valid reference"),
            "*".try_into().expect("valid pattern"),
        );
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut list, &mut frag);
        let _ = expect_wants_write(&mut list, &mut frag, Some(b"A1"));
        expect_wants_read(&mut list, &mut frag);

        let skipped = b"* LIST (\\HasNoChildren) \"//\" Archive\r\n";
        let reply = [
            b"* LIST (\\HasNoChildren) \"/\" INBOX\r\n".as_slice(),
            skipped,
            b"A1 OK LIST completed\r\n",
        ]
        .concat();
        let rows = expect_complete_ok(&mut list, &mut frag, &reply);

        assert_eq!(1, rows.data.len());
        assert_eq!(1, rows.skipped.len());
        assert_eq!(skipped, &**rows.skipped[0].declassify());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let mut list = ImapMailboxList::new(
            "".try_into().expect("valid reference"),
            "*".try_into().expect("valid pattern"),
        );
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut list, &mut frag);
        let bytes = expect_wants_write(&mut list, &mut frag, Some(b"A1"));
        let tag = first_word(str::from_utf8(&bytes).expect("utf8 command")).to_owned();

        expect_wants_read(&mut list, &mut frag);

        let reply = format!("{tag} NO not allowed\r\n");
        let err = expect_complete_err(&mut list, &mut frag, reply.as_bytes());
        let ImapMailboxListError::No(text) = err else {
            panic!("expected ImapMailboxListError::No, got {err:?}");
        };
        assert_eq!(text.text, "not allowed");
    }

    #[test]
    fn bye_returns_bye_error() {
        let mut list = ImapMailboxList::new(
            "".try_into().expect("valid reference"),
            "*".try_into().expect("valid pattern"),
        );
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut list, &mut frag);
        let _ = expect_wants_write(&mut list, &mut frag, Some(b"A1"));
        expect_wants_read(&mut list, &mut frag);

        let err = expect_complete_err(&mut list, &mut frag, b"* BYE going down\r\n");
        let ImapMailboxListError::Bye(text) = err else {
            panic!("expected ImapMailboxListError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    fn expect_wants_tag(cor: &mut ImapMailboxList, frag: &mut Fragmentizer) {
        match cor.resume(frag, None) {
            ImapCoroutineState::Yielded(ImapYield::WantsTag) => {}
            state => panic!("expected WantsTag, got {state:?}"),
        }
    }

    fn expect_wants_write(
        cor: &mut ImapMailboxList,
        frag: &mut Fragmentizer,
        arg: Option<&[u8]>,
    ) -> Vec<u8> {
        match cor.resume(frag, arg) {
            ImapCoroutineState::Yielded(ImapYield::WantsWrite(bytes)) => bytes,
            state => panic!("expected WantsWrite, got {state:?}"),
        }
    }

    fn expect_wants_read(cor: &mut ImapMailboxList, frag: &mut Fragmentizer) {
        match cor.resume(frag, None) {
            ImapCoroutineState::Yielded(ImapYield::WantsRead) => {}
            state => panic!("expected WantsRead, got {state:?}"),
        }
    }

    fn expect_complete_ok(
        cor: &mut ImapMailboxList,
        frag: &mut Fragmentizer,
        reply: &[u8],
    ) -> ImapOutput<ImapMailboxListing> {
        match cor.resume(frag, Some(reply)) {
            ImapCoroutineState::Complete(Ok(value)) => value,
            state => panic!("expected Complete(Ok), got {state:?}"),
        }
    }

    fn expect_complete_err(
        cor: &mut ImapMailboxList,
        frag: &mut Fragmentizer,
        reply: &[u8],
    ) -> ImapMailboxListError {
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
