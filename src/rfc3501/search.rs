//! IMAP SEARCH coroutine returning the matched ids in server order.
//!
//! # Example
//!
//! Every coroutine runs the same way: a pump over the [`Imap`]
//! vocabulary, its host answering tags, reads and writes.
//!
//! [`Imap`]: crate::coroutine::Imap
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
//!     rfc3501::search::{ImapMessageSearchOptions, imap_message_search},
//!     types::{
//!         core::{TagGenerator, Vec1},
//!         search::SearchKey,
//!     },
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let criteria = Vec1::from(SearchKey::Unseen);
//! let opts = ImapMessageSearchOptions::default();
//! let io = Io::<Imap>::new();
//! let coroutine =
//!     pin!(imap_message_search(io, Handle(0), criteria, opts));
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
//!             _ => {
//!                 unreachable!("SEARCH only asks tags, reads and writes")
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use core::{error::Error, fmt, num::NonZeroU32};

use alloc::{string::String, vec::Vec};

use imap_codec::{
    CommandCodec,
    encode::Encoder,
    imap_types::{
        command::{Command, CommandBody},
        core::{Charset, Tag, Vec1},
        response::Data,
        search::SearchKey,
    },
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapCommandOutput, ImapSendError, ImapStatusError, imap_command_error, imap_send},
};

/// Failure causes during the IMAP SEARCH flow.
#[derive(Clone, Debug)]
pub enum ImapMessageSearchError {
    /// The server rejected the command with a NO response.
    No(ImapStatusError),
    /// The server rejected the command with a BAD response.
    Bad(ImapStatusError),
    /// The server closed the session with an untagged BYE.
    Bye(String),
    /// The exchange ended without a tagged response from the server.
    MissingTagged,
    /// The underlying send/receive exchange failed (EOF, decode, framing).
    Send(ImapSendError),
}

impl fmt::Display for ImapMessageSearchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP SEARCH failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP SEARCH failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP SEARCH failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP SEARCH failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP SEARCH failed"),
        }
    }
}

impl Error for ImapMessageSearchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMessageSearchError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMessageSearchError);

/// Options for [`imap_message_search`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMessageSearchOptions {
    /// When `true`, send `UID SEARCH`; returned ids are UIDs.
    pub uid: bool,
}

/// Searches the selected mailbox for the messages matching `criteria`.
///
/// The command carries `CHARSET UTF-8` only when the criteria hold
/// non-ASCII bytes. RFC 3501 section 6.4.4 makes US-ASCII the default
/// every server supports, and servers disagree beyond it: Gmail rejects
/// non-ASCII criteria without the charset, Outlook rejects the charset
/// itself. The criteria are encoded once under a probe tag for that
/// check; the command goes out under the tag of the caller.
pub async fn imap_message_search<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    criteria: Vec1<SearchKey<'_>>,
    opts: ImapMessageSearchOptions,
) -> Result<ImapCommandOutput<Vec<NonZeroU32>>, ImapMessageSearchError> {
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

    let mut out = imap_send(io, handle, body).await?;
    out.completed::<ImapMessageSearchError>()?;

    let ids = out.data.drain(..).fold(Vec::new(), |ids, data| match data {
        Data::Search(ids, _) => ids,
        _ => ids,
    });

    Ok(out.output(ids))
}

#[cfg(test)]
mod tests {
    use imap_codec::imap_types::core::AString;
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::search::*,
    };

    fn search(
        criteria: Vec1<SearchKey<'static>>,
        uid: bool,
        steps: &[Step<'_>],
    ) -> Result<ImapCommandOutput<Vec<NonZeroU32>>, ImapMessageSearchError> {
        let opts = ImapMessageSearchOptions { uid };
        let search = imap_message_search(Io::<Imap>::new(), HANDLE, criteria, opts);
        script(search, steps)
    }

    fn all(uid: bool, steps: &[Step<'_>]) -> Result<Vec<NonZeroU32>, ImapMessageSearchError> {
        let out = search(Vec1::from(SearchKey::All), uid, steps)?;
        Ok(out.data)
    }

    #[test]
    fn success_returns_ids() {
        let steps = [
            Write(b"A1 SEARCH ALL\r\n"),
            Read(b"* SEARCH 1 2 5\r\nA1 OK SEARCH completed\r\n"),
        ];
        let ids = all(false, &steps).unwrap();

        assert_eq!(3, ids.len());
        assert_eq!(1, ids[0].get());
        assert_eq!(5, ids[2].get());
    }

    #[test]
    fn uid_variant_sends_uid_search() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"A1 OK SEARCH completed\r\n"),
        ];
        assert!(all(true, &steps).unwrap().is_empty());
    }

    #[test]
    fn non_ascii_criteria_send_charset_utf8() {
        let from = AString::try_from("билеты").expect("valid astring");
        let steps = [
            Write(b"A1 SEARCH CHARSET UTF-8 FROM {12}\r\n"),
            Read(b"+ go\r\n"),
            Write("билеты".as_bytes()),
            Write(b"\r\n"),
            Read(b"A1 OK SEARCH completed\r\n"),
        ];
        let out = search(Vec1::from(SearchKey::From(from)), false, &steps).unwrap();
        assert!(out.data.is_empty());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 SEARCH ALL\r\n"),
            Read(b"A1 NO no mailbox selected\r\n"),
        ];
        let err = all(false, &steps).unwrap_err();

        let ImapMessageSearchError::No(text) = err else {
            panic!("expected ImapMessageSearchError::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn bye_returns_bye_error() {
        let steps = [Write(b"A1 SEARCH ALL\r\n"), Read(b"* BYE going down\r\n")];
        let err = all(false, &steps).unwrap_err();

        let ImapMessageSearchError::Bye(text) = err else {
            panic!("expected ImapMessageSearchError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
