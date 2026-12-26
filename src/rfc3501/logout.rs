//! # LOGOUT
//!
//! IMAP LOGOUT coroutine terminating the session.
//!
//! # Example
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
//!     rfc3501::logout::imap_logout,
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let coroutine = pin!(imap_logout(Io::<Imap>::new(), Handle(0)));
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
//!                     "LOGOUT only asks random octets, reads and writes"
//!                 )
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt};

use alloc::boxed::Box;

use imap_codec::imap_types::{command::CommandBody, response::StatusKind};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapCommandError, ImapCommandFailure, ImapStatusError, imap_send},
};

/// Failure causes during the IMAP LOGOUT flow.
#[derive(Clone, Debug)]
pub enum ImapLogoutError {
    /// The command failed.
    Command(ImapCommandError),
    /// The server completed LOGOUT without the mandatory untagged BYE.
    MissingBye,
}

impl ImapLogoutError {
    /// The status of the NO or BAD that refused the command.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Command(err) => err.status(),
            Self::MissingBye => None,
        }
    }
}

impl fmt::Display for ImapLogoutError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::MissingBye => {
                f.write_str("IMAP LOGOUT failed: server did not send the expected BYE")
            }
        }
    }
}

impl Error for ImapLogoutError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::MissingBye => None,
        }
    }
}

impl From<ImapCommandError> for ImapLogoutError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

/// Terminates the session with `LOGOUT`.
///
/// The BYE of the server precedes the completion (RFC 3501 §6.1.3): the
/// exchange reads on past it to that completion, and a server closing the
/// stream right after its BYE has logged out as well.
pub async fn imap_logout<V: ImapIo>(io: Io<V>, handle: Handle) -> Result<(), ImapLogoutError> {
    let body = CommandBody::Logout;
    trace!("send IMAP command {body:?}");

    let failed = |failure| ImapCommandError {
        command: "LOGOUT",
        failure,
    };

    let sent = imap_send(io, handle, body).await;
    let out = sent.map_err(|err| failed(ImapCommandFailure::Send(err)))?;

    if out.bye.is_none() {
        return Err(ImapLogoutError::MissingBye);
    }

    let Some(tagged) = out.tagged else {
        return Ok(());
    };

    let failure = match tagged.body.kind {
        StatusKind::Ok => return Ok(()),
        StatusKind::No => ImapCommandFailure::No(Box::new(tagged.body.into())),
        StatusKind::Bad => ImapCommandFailure::Bad(Box::new(tagged.body.into())),
    };

    Err(failed(failure).into())
}
