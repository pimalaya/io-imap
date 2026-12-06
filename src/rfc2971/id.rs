//! IMAP ID coroutine returning the server's identification parameters.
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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc2971::id::{ImapServerIdOptions, imap_server_id},
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let opts = ImapServerIdOptions::default();
//! let coroutine =
//!     pin!(imap_server_id(Io::<Imap>::new(), Handle(0), opts));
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
//!             _ => unreachable!("ID only asks tags, reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap());
//! ```

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use imap_codec::imap_types::{
    command::CommandBody,
    core::{IString, NString},
    response::Data,
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapSendBudget, ImapSendError, ImapStatusError, imap_command_error, imap_send_with},
};

/// The identification parameters of an ID exchange, `None` for `NIL`.
pub type ImapServerIdParameters = Option<Vec<(IString<'static>, NString<'static>)>>;

/// Failure causes during the IMAP ID flow.
#[derive(Clone, Debug)]
pub enum ImapServerIdError {
    /// The server rejected the ID command with a NO response.
    No(ImapStatusError),
    /// The server rejected the ID command with a BAD response.
    Bad(ImapStatusError),
    /// The server closed the connection with a BYE response.
    Bye(String),
    /// The server never answered with a tagged response.
    MissingTagged,
    /// The underlying exchange failed.
    Send(ImapSendError),
}

impl fmt::Display for ImapServerIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP ID failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP ID failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP ID failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP ID failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP ID failed"),
        }
    }
}

impl Error for ImapServerIdError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapServerIdError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapServerIdError);

/// Options for [`imap_server_id`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapServerIdOptions {
    /// `None` sends `ID NIL`; `Some(_)` sends `ID (key val ...)`.
    pub parameters: ImapServerIdParameters,
}

/// Sends `ID` with the client parameters of `opts`, within the budget of
/// the commands sent before authentication, and returns the server's
/// identification.
pub async fn imap_server_id<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    opts: ImapServerIdOptions,
) -> Result<ImapServerIdParameters, ImapServerIdError> {
    let body = CommandBody::Id {
        parameters: opts.parameters,
    };

    trace!("send IMAP command {body:?}");

    let out = imap_send_with(io, handle, body, ImapSendBudget::PRE_AUTH).await?;
    out.completed::<ImapServerIdError>()?;

    let server_id = out.data.into_iter().rev().find_map(|data| match data {
        Data::Id { parameters } => Some(parameters),
        _ => None,
    });

    Ok(server_id.flatten())
}

#[cfg(test)]
mod tests {
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc2971::id::*,
    };

    fn id(steps: &[Step<'_>]) -> Result<ImapServerIdParameters, ImapServerIdError> {
        let opts = ImapServerIdOptions::default();
        script(imap_server_id(Io::<Imap>::new(), HANDLE, opts), steps)
    }

    #[test]
    fn nil_success_returns_none() {
        let reply = b"* ID NIL\r\nA1 OK ID completed\r\n";
        let result = id(&[Write(b"A1 ID NIL\r\n"), Read(reply)]).unwrap();

        assert!(result.is_none());
    }

    #[test]
    fn server_parameters_returns_some() {
        let reply = b"* ID (\"name\" \"Dovecot\" \"version\" \"2.3\")\r\nA1 OK ID completed\r\n";
        let result = id(&[Write(b"A1 ID NIL\r\n"), Read(reply)]).unwrap();

        let params = result.expect("server returned parameters");
        assert_eq!(2, params.len());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO ID rejected\r\n";
        let err = id(&[Write(b"A1 ID NIL\r\n"), Read(reply)]).unwrap_err();

        let ImapServerIdError::No(text) = err else {
            panic!("expected ImapServerIdError::No, got {err:?}");
        };
        assert_eq!(text.text, "ID rejected");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD ID not supported\r\n";
        let err = id(&[Write(b"A1 ID NIL\r\n"), Read(reply)]).unwrap_err();

        let ImapServerIdError::Bad(text) = err else {
            panic!("expected ImapServerIdError::Bad, got {err:?}");
        };
        assert_eq!(text.text, "ID not supported");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE shutting down\r\n";
        let err = id(&[Write(b"A1 ID NIL\r\n"), Read(reply)]).unwrap_err();

        let ImapServerIdError::Bye(text) = err else {
            panic!("expected ImapServerIdError::Bye, got {err:?}");
        };
        assert_eq!(text, "shutting down");
    }
}
