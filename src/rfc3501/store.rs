//! # STORE
//!
//! IMAP STORE coroutines: echo ([`imap_message_store`]) and silent
//! ([`imap_message_store_silent`]) variants.
//!
//! # Examples
//!
//! Every coroutine runs the same way: a pump over the [`Imap`]
//! vocabulary, its host answering random octets, reads and writes.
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::store::{ImapMessageStoreOptions, imap_message_store},
//!     types::flag::{Flag, StoreType},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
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
//!                 "STORE only asks random octets, reads and writes"
//!             ),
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::store::{
//!         ImapMessageStoreOptions, imap_message_store_silent,
//!     },
//!     types::flag::{Flag, StoreType},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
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
//!                 "STORE only asks random octets, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::num::NonZeroU32;

use alloc::{collections::BTreeMap, vec::Vec};

use imap_codec::imap_types::{
    command::CommandBody,
    core::Vec1,
    fetch::MessageDataItem,
    flag::{Flag, StoreResponse, StoreType},
    response::Data,
    sequence::SequenceSet,
};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapCommandError, ImapCommandOutput, ImapSendOutput, imap_send_ok},
};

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
) -> Result<ImapCommandOutput<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>>, ImapCommandError>
{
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
) -> Result<(), ImapCommandError> {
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
) -> Result<ImapSendOutput, ImapCommandError> {
    let body = CommandBody::Store {
        modifiers: Default::default(),
        sequence_set,
        kind,
        response,
        flags,
        uid: opts.uid,
    };

    trace!("send IMAP command {body:?}");

    imap_send_ok(io, handle, body).await
}
