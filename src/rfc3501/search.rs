//! # SEARCH
//!
//! IMAP SEARCH coroutine returning the matched ids in server order.
//!
//! # Example
//!
//! Every coroutine runs the same way: a pump over the [`Imap`]
//! vocabulary, its host answering random octets, reads and writes.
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::search::{ImapMessageSearchOptions, imap_message_search},
//!     types::{
//!         core::Vec1,
//!         search::SearchKey,
//!     },
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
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
//!             _ => {
//!                 unreachable!(
//!                     "SEARCH only asks random octets, reads and writes"
//!                 )
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use core::num::NonZeroU32;

use alloc::vec::Vec;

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
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapCommandError, ImapCommandOutput, imap_send_ok},
};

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
) -> Result<ImapCommandOutput<Vec<NonZeroU32>>, ImapCommandError> {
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

    let mut out = imap_send_ok(io, handle, body).await?;

    let ids = out.data.drain(..).fold(Vec::new(), |ids, data| match data {
        Data::Search(ids, _) => ids,
        _ => ids,
    });

    Ok(out.output(ids))
}
