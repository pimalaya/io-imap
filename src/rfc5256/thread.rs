//! IMAP THREAD coroutine returning the server-built thread tree.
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
//!     rfc5256::thread::{ImapMessageThreadOptions, imap_message_thread},
//!     types::{
//!         core::{TagGenerator, Vec1},
//!         extensions::thread::ThreadingAlgorithm,
//!         search::SearchKey,
//!     },
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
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
//!                 unreachable!("THREAD only asks tags, reads and writes")
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data);
//! ```

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use imap_codec::imap_types::{
    command::CommandBody,
    core::{Charset, Vec1},
    extensions::thread::{Thread, ThreadingAlgorithm},
    response::Data,
    search::SearchKey,
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapCommandOutput, ImapSendError, ImapStatusError, imap_command_error, imap_send},
};

/// Failure causes during the IMAP THREAD flow.
#[derive(Clone, Debug)]
pub enum ImapMessageThreadError {
    /// The server rejected the THREAD command with a NO response.
    No(ImapStatusError),
    /// The server rejected the THREAD command with a BAD response.
    Bad(ImapStatusError),
    /// The server closed the connection with a BYE response.
    Bye(String),
    /// The server never answered with a tagged response.
    MissingTagged,
    /// The server returned OK without any THREAD data.
    MissingData,
    /// The underlying exchange failed.
    Send(ImapSendError),
}

impl fmt::Display for ImapMessageThreadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP THREAD failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP THREAD failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP THREAD failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP THREAD failed: server did not return a tagged response")
            }
            Self::MissingData => f.write_str("IMAP THREAD failed: server did not return any data"),
            Self::Send(_) => f.write_str("IMAP THREAD failed"),
        }
    }
}

impl Error for ImapMessageThreadError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMessageThreadError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMessageThreadError);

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

    let mut out = imap_send(io, handle, body).await?;
    out.completed::<ImapMessageThreadError>()?;

    let threads = out.data.drain(..).fold(None, |threads, data| match data {
        Data::Thread(found) => Some(found),
        _ => threads,
    });

    let threads = threads.ok_or(ImapMessageThreadError::MissingData)?;
    Ok(out.output(threads))
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc5256::thread::*,
    };

    fn thread(steps: &[Step<'_>]) -> Result<Vec<Thread>, ImapMessageThreadError> {
        let algorithm = ThreadingAlgorithm::OrderedSubject;
        let criteria = Vec1::from(SearchKey::All);
        let opts = ImapMessageThreadOptions::default();
        let thread = imap_message_thread(Io::<Imap>::new(), HANDLE, algorithm, criteria, opts);
        Ok(script(thread, steps)?.data)
    }

    const COMMAND: &[u8] = b"A1 THREAD ORDEREDSUBJECT UTF-8 ALL\r\n";

    #[test]
    fn success_returns_threads() {
        let reply = b"* THREAD (1)(2 3)\r\nA1 OK THREAD completed\r\n";
        let threads = thread(&[Write(COMMAND), Read(reply)]).unwrap();
        assert_eq!(2, threads.len());
    }

    #[test]
    fn missing_data_returns_missing_data_error() {
        let reply = b"A1 OK THREAD completed\r\n";
        let err = thread(&[Write(COMMAND), Read(reply)]).unwrap_err();
        assert!(matches!(err, ImapMessageThreadError::MissingData));
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO no mailbox selected\r\n";
        let err = thread(&[Write(COMMAND), Read(reply)]).unwrap_err();

        let ImapMessageThreadError::No(text) = err else {
            panic!("expected ImapMessageThreadError::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = thread(&[Write(COMMAND), Read(reply)]).unwrap_err();

        let ImapMessageThreadError::Bye(text) = err else {
            panic!("expected ImapMessageThreadError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
