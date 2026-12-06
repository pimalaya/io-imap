//! IMAP MOVE coroutine surfacing the optional COPYUID code.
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
//!     rfc6851::r#move::{ImapMessageMoveOptions, imap_message_move},
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let sequence_set = "1:3".try_into().unwrap();
//! let mailbox = "Archive".try_into().unwrap();
//! let opts = ImapMessageMoveOptions::default();
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_message_move(
//!     io,
//!     Handle(0),
//!     sequence_set,
//!     mailbox,
//!     opts
//! ));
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
//!             _ => unreachable!("MOVE only asks tags, reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap());
//! ```

use core::{error::Error, fmt};

use alloc::string::String;

use imap_codec::imap_types::{command::CommandBody, mailbox::Mailbox, sequence::SequenceSet};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::{
        copy::{ImapCopyUid, copyuid_from_code},
        mailbox::encode_inplace,
    },
    send::{ImapSendError, ImapStatusError, imap_command_error, imap_send},
};

/// Failure causes during the IMAP MOVE flow.
#[derive(Clone, Debug)]
pub enum ImapMessageMoveError {
    /// The server rejected the MOVE command with a NO response.
    No(ImapStatusError),
    /// The server rejected the MOVE command with a BAD response.
    Bad(ImapStatusError),
    /// The server closed the connection with a BYE response.
    Bye(String),
    /// The server never answered with a tagged response.
    MissingTagged,
    /// The underlying exchange failed.
    Send(ImapSendError),
}

impl fmt::Display for ImapMessageMoveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP MOVE failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP MOVE failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP MOVE failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP MOVE failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP MOVE failed"),
        }
    }
}

impl Error for ImapMessageMoveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMessageMoveError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMessageMoveError);

/// Options for [`imap_message_move`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMessageMoveOptions {
    /// When `true`, send `UID MOVE` and treat `sequence_set` as UIDs.
    pub uid: bool,
}

/// MOVEs the messages in `sequence_set` to `mailbox` and returns the
/// COPYUID code when present.
///
/// COPY carries COPYUID in the tagged OK (RFC 4315), but MOVE (RFC 6851
/// §4.4) emits it in an untagged OK before the EXPUNGE, so either
/// placement is read, the tagged one first.
pub async fn imap_message_move<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sequence_set: SequenceSet,
    mut mailbox: Mailbox<'_>,
    opts: ImapMessageMoveOptions,
) -> Result<Option<ImapCopyUid>, ImapMessageMoveError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Move {
        sequence_set,
        mailbox,
        uid: opts.uid,
    };

    trace!("send IMAP command {body:?}");

    let out = imap_send(io, handle, body).await?;
    let completion = out.completed::<ImapMessageMoveError>()?;

    let copyuid = copyuid_from_code(completion.code.clone()).or_else(|| {
        out.untagged
            .into_iter()
            .find_map(|status| copyuid_from_code(status.code))
    });

    Ok(copyuid)
}

#[cfg(test)]
mod tests {
    use alloc::{vec, vec::Vec};

    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc6851::r#move::*,
    };

    fn mov(
        sequence_set: &str,
        uid: bool,
        steps: &[Step<'_>],
    ) -> Result<Option<ImapCopyUid>, ImapMessageMoveError> {
        let sequence_set = sequence_set.try_into().expect("valid sequence set");
        let mailbox = "Archive".try_into().expect("valid mailbox");
        let opts = ImapMessageMoveOptions { uid };
        let mov = imap_message_move(Io::<Imap>::new(), HANDLE, sequence_set, mailbox, opts);
        script(mov, steps)
    }

    #[test]
    fn success_with_copyuid_returns_uids() {
        let steps = [
            Write(b"A1 MOVE 1:3 Archive\r\n"),
            Read(b"A1 OK [COPYUID 1700 1:3 10:12] MOVE completed\r\n"),
        ];
        let copyuid = mov("1:3", false, &steps)
            .unwrap()
            .expect("server returned COPYUID");

        assert_eq!(1700, copyuid.uid_validity);
        assert_eq!(vec![(1, 10), (2, 11), (3, 12)], pairs(&copyuid));
    }

    /// RFC 6851 §4.4 (and Fastmail in practice): MOVE carries COPYUID in
    /// an untagged OK before the EXPUNGE, not the tagged reply.
    #[test]
    fn success_with_untagged_copyuid_returns_uids() {
        let reply = b"* OK [COPYUID 1700 1:3 10:12] Completed\r\n\
            * 1 EXPUNGE\r\n\
            A1 OK MOVE completed\r\n";
        let steps = [Write(b"A1 MOVE 1:3 Archive\r\n"), Read(reply)];
        let copyuid = mov("1:3", false, &steps)
            .unwrap()
            .expect("server returned untagged COPYUID");

        assert_eq!(1700, copyuid.uid_validity);
        assert_eq!(vec![(1, 10), (2, 11), (3, 12)], pairs(&copyuid));
    }

    /// Mailo-style UIDVALIDITY 0 (pimalaya/himalaya#781), which the
    /// strict grammar rejects, in either placement.
    #[test]
    fn success_with_uidvalidity_zero_returns_uids() {
        for (reply, copyuid) in [
            (
                b"* OK [COPYUID 0 1582 22704] Completed\r\n\
                  * 1 EXPUNGE\r\n\
                  A1 OK UID MOVE done\r\n"
                    .as_slice(),
                Some((0, vec![(1582, 22704)])),
            ),
            (
                b"* 1 EXPUNGE\r\n\
                  A1 OK [COPYUID 0 1582 22704] UID MOVE done\r\n",
                Some((0, vec![(1582, 22704)])),
            ),
            (
                b"* OK [COPYUID 0 1582 *] Completed\r\n\
                  * 1 EXPUNGE\r\n\
                  A1 OK UID MOVE done\r\n",
                None,
            ),
        ] {
            let steps = [Write(b"A1 UID MOVE 1582 Archive\r\n"), Read(reply)];
            let got = mov("1582", true, &steps).unwrap();
            let got = got.map(|got| (got.uid_validity, pairs(&got)));
            assert_eq!(copyuid, got, "{reply:?}");
        }
    }

    #[test]
    fn uid_variant_sends_uid_move() {
        let steps = [
            Write(b"A1 UID MOVE 42 Archive\r\n"),
            Read(b"A1 OK MOVE completed\r\n"),
        ];
        assert!(mov("42", true, &steps).unwrap().is_none());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 MOVE 1 Archive\r\n"),
            Read(b"A1 NO destination mailbox does not exist\r\n"),
        ];
        let err = mov("1", false, &steps).unwrap_err();

        let ImapMessageMoveError::No(text) = err else {
            panic!("expected ImapMessageMoveError::No, got {err:?}");
        };
        assert_eq!(text.text, "destination mailbox does not exist");
    }

    #[test]
    fn bye_returns_bye_error() {
        let steps = [
            Write(b"A1 MOVE 1 Archive\r\n"),
            Read(b"* BYE going down\r\n"),
        ];
        let err = mov("1", false, &steps).unwrap_err();

        let ImapMessageMoveError::Bye(text) = err else {
            panic!("expected ImapMessageMoveError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    fn pairs(copyuid: &ImapCopyUid) -> Vec<(u32, u32)> {
        let pairs = copyuid.pairs();
        pairs.map(|(src, dst)| (src.get(), dst.get())).collect()
    }
}
