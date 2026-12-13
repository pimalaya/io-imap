//! # THREAD
//!
//! IMAP THREAD coroutine returning the server-built thread tree.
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
//!     rfc5256::thread::{ImapMessageThreadOptions, imap_message_thread},
//!     types::{
//!         core::Vec1,
//!         extensions::thread::ThreadingAlgorithm,
//!         search::SearchKey,
//!     },
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let algorithm = ThreadingAlgorithm::OrderedSubject;
//! let search_criteria = Vec1::from(SearchKey::All);
//! let opts = ImapMessageThreadOptions::default();
//! let io = Io::<Imap>::new();
//! let thread = imap_message_thread(
//!     io,
//!     Handle(0),
//!     algorithm,
//!     search_criteria,
//!     opts,
//! );
//! let coroutine = pin!(thread);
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
//!                     "THREAD only asks random octets, reads and writes"
//!                 )
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use core::{error::Error, fmt};

use alloc::vec::Vec;

use imap_codec::imap_types::{
    command::CommandBody,
    core::{Charset, Vec1},
    extensions::thread::{Thread, ThreadingAlgorithm},
    response::Data,
    search::SearchKey,
};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapCommandError, ImapCommandOutput, ImapStatusError, imap_send_ok},
};

/// Failure causes during the IMAP THREAD flow.
#[derive(Clone, Debug)]
pub enum ImapMessageThreadError {
    /// The command failed.
    Command(ImapCommandError),
    /// The server returned OK without any THREAD data.
    MissingData,
}

impl ImapMessageThreadError {
    /// The status of the NO or BAD that refused the command.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Command(err) => err.status(),
            Self::MissingData => None,
        }
    }

    /// Whether the server closed the session with BYE.
    pub(crate) fn is_bye(&self) -> bool {
        match self {
            Self::Command(err) => err.is_bye(),
            Self::MissingData => false,
        }
    }
}

impl fmt::Display for ImapMessageThreadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::MissingData => f.write_str("IMAP THREAD failed: server did not return any data"),
        }
    }
}

impl Error for ImapMessageThreadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::MissingData => None,
        }
    }
}

impl From<ImapCommandError> for ImapMessageThreadError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

/// Options for [`imap_message_thread`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMessageThreadOptions {
    /// When `true`, send `UID THREAD`; returned ids are UIDs.
    pub uid: bool,
}

/// THREADs the messages matching `search_criteria` with `algorithm`
/// and returns the thread tree.
pub async fn imap_message_thread<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    algorithm: ThreadingAlgorithm<'_>,
    search_criteria: Vec1<SearchKey<'_>>,
    opts: ImapMessageThreadOptions,
) -> Result<ImapCommandOutput<Vec<Thread>>, ImapMessageThreadError> {
    let body = CommandBody::Thread {
        algorithm,
        charset: Charset::try_from("UTF-8").expect("UTF-8 is a valid charset"),
        search_criteria,
        uid: opts.uid,
    };

    trace!("send IMAP command {body:?}");

    let mut out = imap_send_ok(io, handle, body).await?;

    let threads = out.data.drain(..).fold(None, |threads, data| match data {
        Data::Thread(found) => Some(found),
        _ => threads,
    });

    let threads = threads.ok_or(ImapMessageThreadError::MissingData)?;
    Ok(out.output(threads))
}
