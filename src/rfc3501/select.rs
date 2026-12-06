//! IMAP SELECT coroutine; accepts SELECT parameters (RFC 4466) to opt
//! into CONDSTORE/QRESYNC extras.
//!
//! # Example
//!
//! Every coroutine runs the same way: a pump over the [`Imap`]
//! vocabulary, its host answering tags, reads and writes. The std client
//! ([`ImapClientStd`]) is such a host, over pimalaya-stream.
//!
//! [`Imap`]: crate::coroutine::Imap
//! [`ImapClientStd`]: crate::client::ImapClientStd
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
//!     rfc3501::select::{ImapMailboxSelectOptions, imap_mailbox_select},
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let mailbox = "INBOX".try_into().unwrap();
//! let opts = ImapMailboxSelectOptions::default();
//! let coroutine = pin!(imap_mailbox_select(
//!     Io::<Imap>::new(),
//!     Handle(0),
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
//!             _ => {
//!                 unreachable!("SELECT only asks tags, reads and writes")
//!             }
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap().data.exists);
//! ```

use core::{error::Error, fmt, num::NonZeroU32, ops::RangeInclusive};

use alloc::{string::String, vec::Vec};

use imap_codec::imap_types::{
    command::{CommandBody, SelectParameter},
    core::Vec1,
    fetch::MessageDataItem,
    flag::{Flag, FlagPerm},
    mailbox::Mailbox,
    response::{Code, Data, StatusBody, StatusKind},
    sequence::{Sequence, SequenceSet},
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::mailbox::encode_inplace,
    send::{
        ImapCommandOutput, ImapSendError, ImapSendOutput, ImapStatusError, imap_command_error,
        imap_send,
    },
};

/// Failure causes during the IMAP SELECT flow.
#[derive(Clone, Debug)]
pub enum ImapMailboxSelectError {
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

impl fmt::Display for ImapMailboxSelectError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP SELECT failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP SELECT failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP SELECT failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP SELECT failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP SELECT failed"),
        }
    }
}

impl Error for ImapMailboxSelectError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMailboxSelectError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMailboxSelectError);

/// Decoded SELECT (or EXAMINE) response.
///
/// CONDSTORE/QRESYNC extras (`highest_mod_seq`, `vanished_earlier`,
/// `changed`) stay empty on the base call.
#[derive(Clone, Debug, Default)]
pub struct ImapMailboxSelectData {
    /// Flags defined in the mailbox (untagged FLAGS).
    pub flags: Option<Vec<Flag<'static>>>,
    /// Number of messages in the mailbox (untagged EXISTS).
    pub exists: Option<u32>,
    /// Number of messages with the `\Recent` flag (untagged RECENT).
    pub recent: Option<u32>,
    /// Sequence number of the first unseen message (UNSEEN code).
    pub unseen: Option<NonZeroU32>,
    /// Flags the client can change permanently (PERMANENTFLAGS code).
    pub permanent_flags: Option<Vec<FlagPerm<'static>>>,
    /// Predicted UID of the next message (UIDNEXT code).
    pub uid_next: Option<NonZeroU32>,
    /// UID validity of the mailbox (UIDVALIDITY code).
    pub uid_validity: Option<NonZeroU32>,
    /// Highest modification sequence (CONDSTORE HIGHESTMODSEQ code).
    pub highest_mod_seq: Option<u64>,
    /// UIDs expunged since the last sync (QRESYNC `VANISHED (EARLIER)`),
    /// kept as the inclusive ranges the server announced.
    pub vanished_earlier: Vec<RangeInclusive<NonZeroU32>>,
    /// Implicit FETCH responses for changed messages (QRESYNC).
    pub changed: Vec<ImapMailboxSelectFetch>,
    /// Whether the mailbox was opened read-only (READ-ONLY or
    /// READ-WRITE code of the completion), `None` when the server
    /// said neither.
    pub read_only: Option<bool>,
    /// Whether the mailbox keeps no modification sequences (NOMODSEQ
    /// code).
    pub no_mod_seq: bool,
}

impl ImapMailboxSelectData {
    /// Reads what a response code says of the opened mailbox itself.
    pub(crate) fn read_access_code(&mut self, code: Option<&Code<'_>>) {
        match code {
            Some(Code::ReadOnly) => self.read_only = Some(true),
            Some(Code::ReadWrite) => self.read_only = Some(false),
            Some(Code::NoModSeq) => self.no_mod_seq = true,
            _ => {}
        }
    }

    /// Reads the mailbox off the exchange of a SELECT or an EXAMINE that
    /// completed with `completion`, taking its data and untagged
    /// statuses.
    pub(crate) fn from_exchange(out: &mut ImapSendOutput, completion: Option<&Code<'_>>) -> Self {
        let mut mailbox = Self::default();

        for data in out.data.drain(..) {
            match data {
                Data::Flags(flags) => mailbox.flags = Some(flags),
                Data::Exists(count) => mailbox.exists = Some(count),
                Data::Recent(count) => mailbox.recent = Some(count),
                Data::Fetch { seq, items } => {
                    mailbox.changed.push(ImapMailboxSelectFetch { seq, items });
                }
                Data::Vanished {
                    earlier,
                    known_uids,
                } if earlier => {
                    mailbox.vanished_earlier.extend(uid_ranges(&known_uids));
                }
                _ => {}
            }
        }

        mailbox.read_access_code(completion);

        for StatusBody { kind, code, .. } in &out.untagged {
            if let StatusKind::Ok = kind {
                mailbox.read_access_code(code.as_ref());

                match code {
                    Some(Code::Unseen(seq)) => mailbox.unseen = Some(*seq),
                    Some(Code::PermanentFlags(flags)) => {
                        mailbox.permanent_flags = Some(flags.clone())
                    }
                    Some(Code::UidNext(uid)) => mailbox.uid_next = Some(*uid),
                    Some(Code::UidValidity(uid)) => mailbox.uid_validity = Some(*uid),
                    Some(Code::HighestModSeq(modseq)) => {
                        mailbox.highest_mod_seq = Some(modseq.get());
                    }
                    _ => {}
                }
            }
        }

        mailbox
    }
}

/// Implicit FETCH returned during a QRESYNC SELECT.
#[derive(Clone, Debug)]
pub struct ImapMailboxSelectFetch {
    /// Sequence number of the changed message.
    pub seq: NonZeroU32,
    /// FETCH data items carried by the response.
    pub items: Vec1<MessageDataItem<'static>>,
}

/// Options for [`imap_mailbox_select`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMailboxSelectOptions {
    /// SELECT/EXAMINE parameters (RFC 4466), e.g. CONDSTORE/QRESYNC.
    pub parameters: Vec<SelectParameter>,
}

/// Opens `mailbox` read-write with `SELECT`; `opts.parameters` opts into
/// CONDSTORE/QRESYNC extras.
pub async fn imap_mailbox_select<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    mut mailbox: Mailbox<'_>,
    opts: ImapMailboxSelectOptions,
) -> Result<ImapCommandOutput<ImapMailboxSelectData>, ImapMailboxSelectError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Select {
        mailbox,
        parameters: opts.parameters,
    };

    trace!("send IMAP command {body:?}");

    let mut out = imap_send(io, handle, body).await?;
    let completion = out.completed::<ImapMailboxSelectError>()?.code.clone();
    let mailbox = ImapMailboxSelectData::from_exchange(&mut out, completion.as_ref());

    Ok(out.output(mailbox))
}

/// Reads a `VANISHED (EARLIER)` uid-set as inclusive ranges, never
/// expanded: a server may announce any span, such as `1:4294967295`.
///
/// RFC 7162 §3.2.10 forbids `*`; one read anyway stands for the largest
/// UID. Reversed ranges (`9:3`) are normalised.
pub(crate) fn uid_ranges(
    uid_set: &SequenceSet,
) -> impl Iterator<Item = RangeInclusive<NonZeroU32>> + '_ {
    uid_set.0.as_ref().iter().map(|seq| match seq {
        Sequence::Single(uid) => {
            let uid = uid.expand(NonZeroU32::MAX);
            uid..=uid
        }
        Sequence::Range(a, b) => {
            let a = a.expand(NonZeroU32::MAX);
            let b = b.expand(NonZeroU32::MAX);
            a.min(b)..=a.max(b)
        }
    })
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::select::*,
    };

    fn select(
        steps: &[Step<'_>],
    ) -> Result<ImapCommandOutput<ImapMailboxSelectData>, ImapMailboxSelectError> {
        let opts = ImapMailboxSelectOptions::default();
        let select = imap_mailbox_select(Io::<Imap>::new(), HANDLE, Mailbox::Inbox, opts);
        script(select, steps)
    }

    #[test]
    fn success_collects_response() {
        let reply = b"* FLAGS (\\Seen)\r\n\
            * 42 EXISTS\r\n\
            * 7 RECENT\r\n\
            * OK [UIDVALIDITY 1700] uid validity\r\n\
            * OK [NOMODSEQ] no modification sequences\r\n\
            A1 OK [READ-WRITE] SELECT completed\r\n";
        let data = select(&[Write(b"A1 SELECT INBOX\r\n"), Read(reply)])
            .unwrap()
            .data;

        assert_eq!(Some(42), data.exists);
        assert_eq!(Some(7), data.recent);
        assert_eq!(1700, data.uid_validity.expect("uid validity").get());
        assert_eq!(Some(false), data.read_only);
        assert!(data.no_mod_seq);
    }

    /// Expanded, the first range would be four billion UIDs.
    #[test]
    fn vanished_earlier_keeps_ranges() {
        let reply = b"* VANISHED (EARLIER) 1:4294967295\r\n\
            * VANISHED (EARLIER) 9:3,12\r\n\
            A1 OK [READ-WRITE] SELECT completed\r\n";
        let data = select(&[Write(b"A1 SELECT INBOX\r\n"), Read(reply)])
            .unwrap()
            .data;

        let uid = |n| NonZeroU32::new(n).expect("non-zero");
        let expected = Vec::from([uid(1)..=NonZeroU32::MAX, uid(3)..=uid(9), uid(12)..=uid(12)]);
        assert_eq!(expected, data.vanished_earlier);
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox does not exist\r\n";
        let err = select(&[Write(b"A1 SELECT INBOX\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxSelectError::No(text) = err else {
            panic!("expected ImapMailboxSelectError::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox does not exist");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = select(&[Write(b"A1 SELECT INBOX\r\n"), Read(reply)]).unwrap_err();

        let ImapMailboxSelectError::Bye(text) = err else {
            panic!("expected ImapMailboxSelectError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
