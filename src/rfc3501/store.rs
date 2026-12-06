//! IMAP STORE coroutines: echo ([`imap_message_store`]) and silent
//! ([`imap_message_store_silent`]) variants.
//!
//! # Examples
//!
//! Every coroutine runs the same way: a pump over the [`Imap`]
//! vocabulary, its host answering tags, reads and writes.
//!
//! [`Imap`]: crate::coroutine::Imap
//!
//! Echo variant (server returns updated FETCH items per message):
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
//!     rfc3501::store::{ImapMessageStoreOptions, imap_message_store},
//!     types::{
//!         core::TagGenerator,
//!         flag::{Flag, StoreType},
//!     },
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let set = "1:3".try_into().unwrap();
//! let flags = vec![Flag::Seen];
//! let opts = ImapMessageStoreOptions::default();
//! let io = Io::<Imap>::new();
//! let kind = StoreType::Add;
//! let store = imap_message_store(io, Handle(0), set, kind, flags, opts);
//! let coroutine = pin!(store);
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
//!             _ => unreachable!("STORE only asks tags, reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```
//!
//! Silent variant (`STORE.SILENT`, no FETCH echoes):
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
//!     rfc3501::store::{
//!         ImapMessageStoreOptions, imap_message_store_silent,
//!     },
//!     types::{
//!         core::TagGenerator,
//!         flag::{Flag, StoreType},
//!     },
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let set = "1:3".try_into().unwrap();
//! let flags = vec![Flag::Seen];
//! let opts = ImapMessageStoreOptions::default();
//! let io = Io::<Imap>::new();
//! let kind = StoreType::Add;
//! let store =
//!     imap_message_store_silent(io, Handle(0), set, kind, flags, opts);
//! let coroutine = pin!(store);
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
//!             _ => unreachable!("STORE only asks tags, reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt, num::NonZeroU32};

use alloc::{collections::BTreeMap, string::String, vec::Vec};

use imap_codec::imap_types::{
    command::CommandBody,
    core::Vec1,
    fetch::MessageDataItem,
    flag::{Flag, StoreResponse, StoreType},
    response::Data,
    sequence::SequenceSet,
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{
        ImapCommandOutput, ImapSendError, ImapSendOutput, ImapStatusError, imap_command_error,
        imap_send,
    },
};

/// Failure causes during the IMAP STORE flow.
#[derive(Clone, Debug)]
pub enum ImapMessageStoreError {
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

impl fmt::Display for ImapMessageStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP STORE failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP STORE failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP STORE failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP STORE failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP STORE failed"),
        }
    }
}

impl Error for ImapMessageStoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMessageStoreError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMessageStoreError);

/// Options for the IMAP STORE coroutines.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMessageStoreOptions {
    /// When `true`, send `UID STORE` and treat `sequence_set` as UIDs.
    pub uid: bool,
}

/// Applies the `kind` flag change with `flags` to the `sequence_set`
/// messages; the server echoes a FETCH for each modified message.
pub async fn imap_message_store<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sequence_set: SequenceSet,
    kind: StoreType,
    flags: Vec<Flag<'_>>,
    opts: ImapMessageStoreOptions,
) -> Result<
    ImapCommandOutput<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>>,
    ImapMessageStoreError,
> {
    let response = StoreResponse::Answer;
    let mut out = store(io, handle, sequence_set, kind, response, flags, opts).await?;

    let data = out.data.drain(..).filter_map(|data| match data {
        Data::Fetch { seq, items } => Some((seq, items)),
        _ => None,
    });
    let data = data.collect();

    Ok(out.output(data))
}

/// Applies the `kind` flag change with `flags` to the `sequence_set`
/// messages with `STORE.SILENT`, the server suppressing the FETCH
/// echoes.
pub async fn imap_message_store_silent<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sequence_set: SequenceSet,
    kind: StoreType,
    flags: Vec<Flag<'_>>,
    opts: ImapMessageStoreOptions,
) -> Result<(), ImapMessageStoreError> {
    let response = StoreResponse::Silent;
    store(io, handle, sequence_set, kind, response, flags, opts).await?;
    Ok(())
}

/// Sends the STORE and checks its completion.
async fn store<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sequence_set: SequenceSet,
    kind: StoreType,
    response: StoreResponse,
    flags: Vec<Flag<'_>>,
    opts: ImapMessageStoreOptions,
) -> Result<ImapSendOutput, ImapMessageStoreError> {
    let body = CommandBody::Store {
        modifiers: Default::default(),
        sequence_set,
        kind,
        response,
        flags,
        uid: opts.uid,
    };

    trace!("send IMAP command {body:?}");

    let out = imap_send(io, handle, body).await?;
    out.completed::<ImapMessageStoreError>()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::store::*,
    };

    fn opts(uid: bool) -> ImapMessageStoreOptions {
        ImapMessageStoreOptions { uid }
    }

    fn echo(
        sequence_set: &str,
        uid: bool,
        steps: &[Step<'_>],
    ) -> Result<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>, ImapMessageStoreError> {
        let sequence_set = sequence_set.try_into().expect("valid sequence set");
        let flags = vec![Flag::Seen];
        let io = Io::<Imap>::new();
        let store = imap_message_store(io, HANDLE, sequence_set, StoreType::Add, flags, opts(uid));
        Ok(script(store, steps)?.data)
    }

    #[test]
    fn echo_success_returns_map() {
        let steps = [
            Write(b"A1 STORE 1 +FLAGS (\\Seen)\r\n"),
            Read(b"* 1 FETCH (FLAGS (\\Seen))\r\nA1 OK STORE completed\r\n"),
        ];
        assert_eq!(1, echo("1", false, &steps).unwrap().len());
    }

    #[test]
    fn echo_uid_variant_sends_uid_store() {
        let steps = [
            Write(b"A1 UID STORE 42 +FLAGS (\\Seen)\r\n"),
            Read(b"A1 OK STORE completed\r\n"),
        ];
        assert!(echo("42", true, &steps).unwrap().is_empty());
    }

    #[test]
    fn silent_success_returns_ok() {
        let steps = [
            Write(b"A1 STORE 1 +FLAGS.SILENT (\\Seen)\r\n"),
            Read(b"A1 OK STORE completed\r\n"),
        ];
        let sequence_set = "1".try_into().expect("valid sequence set");
        let flags = vec![Flag::Seen];
        let io = Io::<Imap>::new();
        let kind = StoreType::Add;
        let store = imap_message_store_silent(io, HANDLE, sequence_set, kind, flags, opts(false));

        script(store, &steps).unwrap();
    }

    #[test]
    fn echo_tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 STORE 1 +FLAGS (\\Seen)\r\n"),
            Read(b"A1 NO mailbox is read-only\r\n"),
        ];
        let err = echo("1", false, &steps).unwrap_err();

        let ImapMessageStoreError::No(text) = err else {
            panic!("expected ImapMessageStoreError::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox is read-only");
    }
}
