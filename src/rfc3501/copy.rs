//! IMAP COPY coroutine surfacing the optional COPYUID code.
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
//!     rfc3501::copy::{ImapMessageCopyOptions, imap_message_copy},
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let sequence_set = "1:3".try_into().unwrap();
//! let mailbox = "Archive".try_into().unwrap();
//! let opts = ImapMessageCopyOptions::default();
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_message_copy(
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
//!             _ => unreachable!("COPY only asks tags, reads and writes"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap());
//! ```

use core::{error::Error, fmt, num::NonZeroU32, ops::RangeInclusive};

use alloc::{string::String, vec::Vec};

use imap_codec::imap_types::{
    command::CommandBody,
    core::Vec1,
    extensions::uidplus::{UidElement, UidSet},
    mailbox::Mailbox,
    response::Code,
    sequence::SequenceSet,
};
use io_free::{io::Io, net::Handle};
use log::{debug, trace};

use crate::{
    coroutine::ImapIo,
    rfc3501::mailbox::encode_inplace,
    send::{ImapSendError, ImapStatusError, imap_command_error, imap_send},
};

/// COPYUID response code of COPY and MOVE: the UIDs of the copied
/// messages, source and destination paired in the order of the code.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc4315#section-3>
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImapCopyUid {
    /// UIDVALIDITY of the destination mailbox, `0` when the server sent
    /// that forbidden value.
    pub uid_validity: u32,
    /// Source UIDs, as ascending ranges in the order of the code.
    pub source: Vec<RangeInclusive<NonZeroU32>>,
    /// Destination UIDs, as ascending ranges in the order of the code.
    pub destination: Vec<RangeInclusive<NonZeroU32>>,
}

impl ImapCopyUid {
    /// Builds the code from its two sets, never expanded; `None` when
    /// they do not hold the same number of UIDs.
    fn from_sets(uid_validity: u32, source: UidSet, destination: UidSet) -> Option<Self> {
        let copyuid = Self {
            uid_validity,
            source: uid_ranges(source),
            destination: uid_ranges(destination),
        };

        if uid_count(&copyuid.source) != uid_count(&copyuid.destination) {
            debug!("skipping COPYUID whose sets differ in length");
            return None;
        }

        Some(copyuid)
    }

    /// Number of copied messages, which a server may announce in the
    /// billions: check it before collecting [`Self::pairs`].
    pub fn count(&self) -> u64 {
        uid_count(&self.source)
    }

    /// Iterates lazily over the `(source, destination)` UID pairs.
    pub fn pairs(&self) -> impl Iterator<Item = (NonZeroU32, NonZeroU32)> + '_ {
        uids(&self.source).zip(uids(&self.destination))
    }
}

/// Failure causes during the IMAP COPY flow.
#[derive(Clone, Debug)]
pub enum ImapMessageCopyError {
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

impl fmt::Display for ImapMessageCopyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP COPY failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP COPY failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP COPY failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP COPY failed: server did not return a tagged response")
            }
            Self::Send(_) => f.write_str("IMAP COPY failed"),
        }
    }
}

impl Error for ImapMessageCopyError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMessageCopyError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMessageCopyError);

/// Options for [`imap_message_copy`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMessageCopyOptions {
    /// When `true`, send `UID COPY` and treat `sequence_set` as UIDs.
    pub uid: bool,
}

/// Copies the `sequence_set` messages to `mailbox`, returning the
/// COPYUID code of the completion when present.
pub async fn imap_message_copy<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sequence_set: SequenceSet,
    mut mailbox: Mailbox<'_>,
    opts: ImapMessageCopyOptions,
) -> Result<Option<ImapCopyUid>, ImapMessageCopyError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Copy {
        sequence_set,
        mailbox,
        uid: opts.uid,
    };

    trace!("send IMAP command {body:?}");

    let out = imap_send(io, handle, body).await?;
    let completion = out.completed::<ImapMessageCopyError>()?;

    Ok(copyuid_from_code(completion.code.clone()))
}

/// Extracts the COPYUID from a response code, whether it rode a tagged
/// or an untagged OK; shared with MOVE.
///
/// A COPYUID the strict grammar rejects reaches here as [`Code::Other`]
/// and is read again by [`copyuid_from_other`], so a known server
/// deviation keeps its UID mapping. Any other code gives `None`.
pub(crate) fn copyuid_from_code(code: Option<Code<'_>>) -> Option<ImapCopyUid> {
    match code? {
        Code::CopyUid {
            uid_validity,
            source,
            destination,
        } => ImapCopyUid::from_sets(uid_validity.get(), source, destination),
        Code::Other(other) => copyuid_from_other(other.inner()),
        _ => None,
    }
}

/// Reads a COPYUID whose UIDVALIDITY is `0`.
///
/// RFC 4315 §3 defines the code as `"COPYUID" SP nz-number SP uid-set
/// SP uid-set`, but some servers, such as Mailo, send a UIDVALIDITY of
/// `0`, so imap-codec leaves the whole code unparsed. This accepts
/// exactly that deviation: the UIDVALIDITY may be the single digit
/// `0`, everything else follows the grammar (no leading zero, no `*`,
/// no UID `0`, a single space between the fields, nothing after the
/// destination set). Anything else stays unreadable and gives `None`.
fn copyuid_from_other(bytes: &[u8]) -> Option<ImapCopyUid> {
    let mut fields = bytes.split(|b| *b == b' ');

    if !fields.next()?.eq_ignore_ascii_case(b"COPYUID") {
        return None;
    }

    let uid_validity = match fields.next()? {
        b"0" => 0,
        field => nz_number(field)?.get(),
    };
    let source = uid_set(fields.next()?)?;
    let destination = uid_set(fields.next()?)?;

    if fields.next().is_some() {
        return None;
    }

    debug!("read COPYUID with UIDVALIDITY {uid_validity}, rejected by the strict grammar");

    ImapCopyUid::from_sets(uid_validity, source, destination)
}

/// `uid-set = (uniqueid / uid-range) *("," uid-set)` (RFC 4315 §4).
fn uid_set(bytes: &[u8]) -> Option<UidSet> {
    let mut elements = Vec::new();

    for element in bytes.split(|b| *b == b',') {
        let element = match element.iter().position(|b| *b == b':') {
            Some(colon) => UidElement::Range(
                nz_number(&element[..colon])?,
                nz_number(&element[colon + 1..])?,
            ),
            None => UidElement::Single(nz_number(element)?),
        };
        elements.push(element);
    }

    Some(UidSet(Vec1::try_from(elements).ok()?))
}

/// `nz-number = digit-nz *DIGIT` (RFC 3501 §9), within a `u32`.
fn nz_number(bytes: &[u8]) -> Option<NonZeroU32> {
    let (first, _) = bytes.split_first()?;

    if !matches!(first, b'1'..=b'9') || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }

    core::str::from_utf8(bytes).ok()?.parse().ok()
}

/// Reads a `uid-set` as ranges in wire order, never expanded; a range
/// is ascending whichever way it is written (RFC 4315 §4).
fn uid_ranges(uid_set: UidSet) -> Vec<RangeInclusive<NonZeroU32>> {
    let ranges = uid_set.0.into_iter().map(|element| match element {
        UidElement::Single(uid) => uid..=uid,
        UidElement::Range(a, b) => a.min(b)..=a.max(b),
    });

    ranges.collect()
}

/// Number of UIDs the ranges hold.
fn uid_count(ranges: &[RangeInclusive<NonZeroU32>]) -> u64 {
    let counts = ranges
        .iter()
        .map(|range| u64::from(range.end().get() - range.start().get()) + 1);

    counts.sum()
}

/// Iterates lazily over the UIDs the ranges hold.
fn uids(ranges: &[RangeInclusive<NonZeroU32>]) -> impl Iterator<Item = NonZeroU32> + '_ {
    ranges
        .iter()
        .flat_map(|range| range.start().get()..=range.end().get())
        .filter_map(NonZeroU32::new)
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
        rfc3501::copy::*,
    };

    fn copy(
        sequence_set: &str,
        uid: bool,
        steps: &[Step<'_>],
    ) -> Result<Option<ImapCopyUid>, ImapMessageCopyError> {
        let sequence_set = sequence_set.try_into().expect("valid sequence set");
        let mailbox = "Archive".try_into().expect("valid mailbox");
        let opts = ImapMessageCopyOptions { uid };
        let copy = imap_message_copy(Io::<Imap>::new(), HANDLE, sequence_set, mailbox, opts);
        script(copy, steps)
    }

    #[test]
    fn success_with_copyuid_returns_uids() {
        let steps = [
            Write(b"A1 COPY 1:3 Archive\r\n"),
            Read(b"A1 OK [COPYUID 1700 1:3 10:12] COPY completed\r\n"),
        ];
        let copyuid = copy("1:3", false, &steps)
            .unwrap()
            .expect("server returned COPYUID");

        assert_eq!(1700, copyuid.uid_validity);
        assert_eq!(vec![(1, 10), (2, 11), (3, 12)], pairs(&copyuid));
    }

    /// Mailo's answer (pimalaya/himalaya#781): RFC 4315 forbids the
    /// UIDVALIDITY 0, so imap-codec leaves the code unparsed.
    #[test]
    fn success_with_uidvalidity_zero_returns_uids() {
        let steps = [
            Write(b"A1 UID COPY 1582 Archive\r\n"),
            Read(b"A1 OK [COPYUID 0 1582 22704] UID COPY done\r\n"),
        ];
        let copyuid = copy("1582", true, &steps)
            .unwrap()
            .expect("UIDVALIDITY 0 COPYUID read");

        assert_eq!(0, copyuid.uid_validity);
        assert_eq!(vec![(1582, 22704)], pairs(&copyuid));
    }

    #[test]
    fn success_with_garbage_copyuid_returns_none() {
        let steps = [
            Write(b"A1 UID COPY 1 Archive\r\n"),
            Read(b"A1 OK [COPYUID 0 0 22704] UID COPY done\r\n"),
        ];
        assert!(copy("1", true, &steps).unwrap().is_none());
    }

    #[test]
    fn lenient_copyuid_takes_only_uidvalidity_zero() {
        let read = |code: &str| {
            let copyuid = copyuid_from_other(code.as_bytes())?;
            Some((copyuid.uid_validity, pairs(&copyuid)))
        };

        assert_eq!(Some((0, vec![(1582, 22704)])), read("COPYUID 0 1582 22704"));
        assert_eq!(
            Some((0, vec![(1, 10), (2, 11), (3, 12), (7, 13)])),
            read("copyuid 0 1:3,7 10:13"),
        );
        assert_eq!(Some((0, vec![(2, 5), (3, 6)])), read("COPYUID 0 3:2 6:5"));

        for garbage in [
            "",
            "COPYUID",
            "COPYUID 0",
            "COPYUID 0 1582",
            "COPYUID 0 1582 22704 extra",
            "COPYUID 0 1582 22704 ",
            "COPYUID  0 1582 22704",
            "COPYUID 00 1582 22704",
            "COPYUID -0 1582 22704",
            "COPYUID +1 1582 22704",
            "COPYUID 4294967296 1582 22704",
            "COPYUID x 1582 22704",
            "COPYUID 0 0 22704",
            "COPYUID 0 01582 22704",
            "COPYUID 0 1582 *",
            "COPYUID 0 1582: 22704",
            "COPYUID 0 1:2:3 22704",
            "COPYUID 0 1582, 22704",
            "COPYUID 0 ,1582 22704",
            "COPYUIDX 0 1582 22704",
            "APPENDUID 0 1582",
            "UIDVALIDITY 0",
        ] {
            assert_eq!(None, read(garbage), "{garbage:?} read as COPYUID");
        }
    }

    #[test]
    fn copyuid_ranges_stay_unexpanded() {
        let steps = [
            Write(b"A1 COPY 1 Archive\r\n"),
            Read(b"A1 OK [COPYUID 1 1:4294967295 4294967295:1] done\r\n"),
        ];
        let copyuid = copy("1", false, &steps).unwrap().expect("COPYUID");

        let whole = NonZeroU32::MIN..=NonZeroU32::MAX;
        assert_eq!(vec![whole.clone()], copyuid.source);
        assert_eq!(vec![whole], copyuid.destination);
        assert_eq!(4294967295, copyuid.count());
    }

    #[test]
    fn copyuid_pairs_follow_wire_order() {
        let steps = [
            Write(b"A1 UID COPY 3,5 Archive\r\n"),
            Read(b"A1 OK [COPYUID 7 5,3 10:11] done\r\n"),
        ];
        let copyuid = copy("5,3", true, &steps).unwrap().expect("COPYUID");

        assert_eq!(vec![(5, 10), (3, 11)], pairs(&copyuid));
    }

    #[test]
    fn copyuid_sets_of_different_lengths_give_none() {
        let steps = [
            Write(b"A1 UID COPY 1:3 Archive\r\n"),
            Read(b"A1 OK [COPYUID 7 1:3 10:11] done\r\n"),
        ];
        assert_eq!(None, copy("1:3", true, &steps).unwrap());
        assert_eq!(None, copyuid_from_other(b"COPYUID 0 1:3 10:11"));
    }

    #[test]
    fn uid_variant_sends_uid_copy() {
        let steps = [
            Write(b"A1 UID COPY 42 Archive\r\n"),
            Read(b"A1 OK COPY completed\r\n"),
        ];
        assert!(copy("42", true, &steps).unwrap().is_none());
    }

    #[test]
    fn success_without_copyuid_returns_none() {
        let steps = [
            Write(b"A1 COPY 1 Archive\r\n"),
            Read(b"A1 OK COPY completed\r\n"),
        ];
        assert!(copy("1", false, &steps).unwrap().is_none());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 COPY 1 Archive\r\n"),
            Read(b"A1 NO destination mailbox does not exist\r\n"),
        ];
        let err = copy("1", false, &steps).unwrap_err();

        let ImapMessageCopyError::No(text) = err else {
            panic!("expected ImapMessageCopyError::No, got {err:?}");
        };
        assert_eq!(text.text, "destination mailbox does not exist");
    }

    #[test]
    fn bye_returns_bye_error() {
        let steps = [
            Write(b"A1 COPY 1 Archive\r\n"),
            Read(b"* BYE going down\r\n"),
        ];
        let err = copy("1", false, &steps).unwrap_err();

        let ImapMessageCopyError::Bye(text) = err else {
            panic!("expected ImapMessageCopyError::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    fn pairs(copyuid: &ImapCopyUid) -> Vec<(u32, u32)> {
        let pairs = copyuid.pairs();
        pairs.map(|(src, dst)| (src.get(), dst.get())).collect()
    }
}
