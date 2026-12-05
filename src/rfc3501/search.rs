#![cfg(any())]
//! IMAP SEARCH coroutine returning the matched ids in server order.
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
//!     codec::{
//!         fragmentizer::Fragmentizer,
//!         imap_types::core::{TagGenerator, Vec1},
//!     },
//!     coroutine::{ImapCoroutine, ImapCoroutineState, ImapYield},
//!     rfc3501::search::{ImapMessageSearch, ImapMessageSearchOptions},
//!     types::search::SearchKey,
//! };
//!
//! // Ready stream needed (TCP-connected, TLS-negotiated, IMAP-authenticated)
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let mut fragmentizer = Fragmentizer::new(50 * 1024 * 1024);
//! let mut buf = [0u8; 4096];
//!
//! let criteria = Vec1::try_from(vec![SearchKey::Unseen]).unwrap();
//! let opts = ImapMessageSearchOptions::default();
//! let mut coroutine = ImapMessageSearch::new(criteria, opts);
//! let mut tags = TagGenerator::new();
//! let mut tag;
//! let mut arg = None;
//!
//! let ids = loop {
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
//! println!("{ids:?}");
//! ```

use core::{fmt, num::NonZeroU32};

use alloc::{string::String, string::ToString, vec::Vec};

use imap_codec::{
    CommandCodec,
    encode::Encoder,
    fragmentizer::Fragmentizer,
    imap_types::{
        command::{Command, CommandBody},
        core::{Charset, Tag, Vec1},
        response::{Data, StatusKind, Tagged},
        search::SearchKey,
    },
};
use log::trace;
use thiserror::Error;

use crate::{coroutine::*, imap_try, send::*};

/// Failure causes during the IMAP SEARCH flow.
#[derive(Clone, Debug, Error)]
pub enum ImapMessageSearchError {
    /// The server rejected the command with a NO response.
    #[error("IMAP SEARCH failed: NO {0}")]
    No(ImapStatusError),
    /// The server rejected the command with a BAD response.
    #[error("IMAP SEARCH failed: BAD {0}")]
    Bad(ImapStatusError),
    /// The server closed the session with an untagged BYE.
    #[error("IMAP SEARCH failed: BYE {0}")]
    Bye(String),
    /// The exchange ended without a tagged response from the server.
    #[error("IMAP SEARCH failed: server did not return a tagged response")]
    MissingTagged,
    /// The underlying send/receive exchange failed (EOF, decode, framing).
    #[error("IMAP SEARCH failed: {0}")]
    Send(#[from] ImapSendError),
}

/// Options for [`ImapMessageSearch::new`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMessageSearchOptions {
    /// When `true`, send `UID SEARCH`; returned ids are UIDs.
    pub uid: bool,
}

/// I/O-free IMAP SEARCH coroutine.
pub struct ImapMessageSearch {
    state: State,
}

impl ImapMessageSearch {
    /// Builds a SEARCH coroutine matching messages against `criteria`.
    ///
    /// The command carries `CHARSET UTF-8` only when the criteria hold
    /// non-ASCII bytes. RFC 3501 section 6.4.4 makes US-ASCII the default
    /// every server supports, and servers disagree beyond it: Gmail
    /// rejects non-ASCII criteria without the charset, Outlook rejects
    /// the charset itself.
    pub fn new(criteria: Vec1<SearchKey<'static>>, opts: ImapMessageSearchOptions) -> Self {
        // NOTE: the probe tag only lets the codec serialise the criteria
        // for the ASCII check; the real tag comes from the caller.
        let mut command = Command {
            tag: Tag::try_from("A").expect("A is a valid tag"),
            body: CommandBody::Search {
                charset: None,
                criteria,
                uid: opts.uid,
            },
        };

        let ascii = CommandCodec::new().encode(&command).dump().is_ascii();

        if let CommandBody::Search { charset, .. } = &mut command.body
            && !ascii
        {
            *charset = Some(Charset::try_from("UTF-8").expect("UTF-8 is a valid charset"));
        }

        let body = command.body;

        trace!("send IMAP command {body:?}");

        let state = State::Send(ImapSend::command(body));

        Self { state }
    }
}

impl ImapCoroutine for ImapMessageSearch {
    type Yield = ImapYield;
    type Return = Result<ImapOutput<Vec<NonZeroU32>>, ImapMessageSearchError>;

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
                    let err = ImapMessageSearchError::Bye(bye.text.to_string());
                    return ImapCoroutineState::Complete(Err(err));
                }

                let Some(Tagged { body, .. }) = out.tagged else {
                    let err = ImapMessageSearchError::MissingTagged;
                    return ImapCoroutineState::Complete(Err(err));
                };

                let mut ids = Vec::new();
                for data in out.data {
                    if let Data::Search(search_ids, _) = data {
                        ids = search_ids;
                    }
                }

                match body.kind {
                    StatusKind::Ok => ImapCoroutineState::Complete(Ok(ImapOutput {
                        data: ids,
                        alerts,
                        skipped: out.skipped,
                        partial: out.partial,
                    })),
                    StatusKind::No => {
                        let err = ImapMessageSearchError::No(body.into());
                        ImapCoroutineState::Complete(Err(err))
                    }
                    StatusKind::Bad => {
                        let err = ImapMessageSearchError::Bad(body.into());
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
            Self::Send(_) => f.write_str("send search"),
        }
    }
}

#[cfg(test)]
mod tests {
    use core::str;

    use alloc::{borrow::ToOwned, format, vec, vec::Vec};
    use imap_codec::imap_types::core::AString;

    use crate::rfc3501::search::*;

    fn criteria() -> Vec1<SearchKey<'static>> {
        Vec1::try_from(vec![SearchKey::All]).expect("one criterion")
    }

    #[test]
    fn success_returns_ids() {
        let mut search = ImapMessageSearch::new(criteria(), ImapMessageSearchOptions::default());
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut search, &mut frag);
        let bytes = expect_wants_write(&mut search, &mut frag, Some(b"A1"));
        let line = str::from_utf8(&bytes).expect("utf8 command");
        let tag = first_word(line).to_owned();
        assert!(line.contains(" SEARCH ALL\r\n"));

        expect_wants_read(&mut search, &mut frag);

        let reply = format!("* SEARCH 1 2 5\r\n{tag} OK SEARCH completed\r\n");
        let ids = expect_complete_ok(&mut search, &mut frag, reply.as_bytes()).data;
        assert_eq!(3, ids.len());
        assert_eq!(1, ids[0].get());
        assert_eq!(5, ids[2].get());
    }

    #[test]
    fn uid_variant_sends_uid_search() {
        let mut search = ImapMessageSearch::new(criteria(), ImapMessageSearchOptions { uid: true });
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut search, &mut frag);
        let bytes = expect_wants_write(&mut search, &mut frag, Some(b"A1"));
        let line = str::from_utf8(&bytes).expect("utf8 command");
        assert!(line.contains(" UID SEARCH ALL\r\n"));
    }

    #[test]
    fn non_ascii_criteria_send_charset_utf8() {
        let from = AString::try_from("билеты").expect("valid astring");
        let criteria = Vec1::from(SearchKey::From(from));
        let mut search = ImapMessageSearch::new(criteria, ImapMessageSearchOptions::default());
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut search, &mut frag);
        let bytes = expect_wants_write(&mut search, &mut frag, Some(b"A1"));
        let line = str::from_utf8(&bytes).expect("utf8 command");
        assert!(line.contains(" SEARCH CHARSET UTF-8 FROM "));
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let mut search = ImapMessageSearch::new(criteria(), ImapMessageSearchOptions::default());
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut search, &mut frag);
        let bytes = expect_wants_write(&mut search, &mut frag, Some(b"A1"));
        let tag = first_word(str::from_utf8(&bytes).expect("utf8 command")).to_owned();

        expect_wants_read(&mut search, &mut frag);

        let reply = format!("{tag} NO no mailbox selected\r\n");
        let err = expect_complete_err(&mut search, &mut frag, reply.as_bytes());
        let ImapMessageSearchError::No(text) = err else {
            panic!("expected ImapMessageSearchError::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn bye_returns_bye_error() {
        let mut search = ImapMessageSearch::new(criteria(), ImapMessageSearchOptions::default());
        let mut frag = Fragmentizer::new(50 * 1024 * 1024);

        expect_wants_tag(&mut search, &mut frag);
        let _ = expect_wants_write(&mut search, &mut frag, Some(b"A1"));
        expect_wants_read(&mut search, &mut frag);

        let err = expect_complete_err(&mut search, &mut frag, b"* BYE going down\r\n");
        let ImapMessageSearchError::Bye(text) = err else {
            panic!("expected ImapMessageSearchError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    fn expect_wants_tag(cor: &mut ImapMessageSearch, frag: &mut Fragmentizer) {
        match cor.resume(frag, None) {
            ImapCoroutineState::Yielded(ImapYield::WantsTag) => {}
            state => panic!("expected WantsTag, got {state:?}"),
        }
    }

    fn expect_wants_write(
        cor: &mut ImapMessageSearch,
        frag: &mut Fragmentizer,
        arg: Option<&[u8]>,
    ) -> Vec<u8> {
        match cor.resume(frag, arg) {
            ImapCoroutineState::Yielded(ImapYield::WantsWrite(bytes)) => bytes,
            state => panic!("expected WantsWrite, got {state:?}"),
        }
    }

    fn expect_wants_read(cor: &mut ImapMessageSearch, frag: &mut Fragmentizer) {
        match cor.resume(frag, None) {
            ImapCoroutineState::Yielded(ImapYield::WantsRead) => {}
            state => panic!("expected WantsRead, got {state:?}"),
        }
    }

    fn expect_complete_ok(
        cor: &mut ImapMessageSearch,
        frag: &mut Fragmentizer,
        reply: &[u8],
    ) -> ImapOutput<Vec<NonZeroU32>> {
        match cor.resume(frag, Some(reply)) {
            ImapCoroutineState::Complete(Ok(value)) => value,
            state => panic!("expected Complete(Ok), got {state:?}"),
        }
    }

    fn expect_complete_err(
        cor: &mut ImapMessageSearch,
        frag: &mut Fragmentizer,
        reply: &[u8],
    ) -> ImapMessageSearchError {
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
