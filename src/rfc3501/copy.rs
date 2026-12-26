//! # COPY
//!
//! IMAP COPY coroutine surfacing the optional COPYUID code.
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
//!     rfc3501::copy::{ImapMessageCopyOptions, imap_message_copy},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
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
//!                 "COPY only asks random octets, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap());
//! ```

use core::{num::NonZeroU32, ops::RangeInclusive};

use alloc::vec::Vec;

use imap_codec::imap_types::{
    command::CommandBody,
    core::Vec1,
    extensions::uidplus::{UidElement, UidSet},
    mailbox::Mailbox,
    response::Code,
    sequence::SequenceSet,
};
use io_free::{buffer::Handle, io::Io};
use log::{debug, trace};

use crate::{
    coroutine::ImapIo,
    rfc3501::mailbox::encode_inplace,
    send::{ImapCommandError, imap_send_ok},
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
) -> Result<Option<ImapCopyUid>, ImapCommandError> {
    encode_inplace(&mut mailbox);

    let body = CommandBody::Copy {
        sequence_set,
        mailbox,
        uid: opts.uid,
    };

    trace!("send IMAP command {body:?}");

    let out = imap_send_ok(io, handle, body).await?;

    Ok(copyuid_from_code(out.code().cloned()))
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
    use alloc::{vec, vec::Vec};

    use crate::rfc3501::copy::*;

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

    fn pairs(copyuid: &ImapCopyUid) -> Vec<(u32, u32)> {
        let pairs = copyuid.pairs();
        pairs.map(|(src, dst)| (src.get(), dst.get())).collect()
    }

    /// The lenient reading of a COPYUID whose sets differ in length.
    #[test]
    fn lenient_copyuid_sets_of_different_lengths_give_none() {
        assert_eq!(None, copyuid_from_other(b"COPYUID 0 1:3 10:11"));
    }
}
