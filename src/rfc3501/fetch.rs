//! # FETCH
//!
//! IMAP FETCH coroutines: range ([`imap_message_fetch`]) and
//! single-message ([`imap_message_fetch_first`]) variants.
//!
//! # Examples
//!
//! Every coroutine runs the same way: a pump over the [`Imap`]
//! vocabulary, its host answering random octets, reads and writes.
//!
//! [`Imap`]: crate::coroutine::Imap
//!
//! Range variant over an arbitrary `SequenceSet`:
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
//!     rfc3501::fetch::{ImapMessageFetchOptions, imap_message_fetch},
//!     types::fetch::{Macro, MacroOrMessageDataItemNames},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let sequence_set = "1:*".try_into().unwrap();
//! let items = MacroOrMessageDataItemNames::Macro(Macro::Full);
//! let opts = ImapMessageFetchOptions::default();
//! let io = Io::<Imap>::new();
//! let coroutine =
//!     pin!(imap_message_fetch(io, Handle(0), sequence_set, items, opts));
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
//!                 "FETCH only asks random octets, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{} message(s) fetched", output.unwrap().data.len());
//! ```
//!
//! Single-message variant:
//!
//! ```rust,no_run
//! use core::num::NonZeroU32;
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
//!     rfc3501::fetch::{
//!         ImapMessageFetchOptions, imap_message_fetch_first,
//!     },
//!     types::fetch::{Macro, MacroOrMessageDataItemNames},
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//!
//! let id = NonZeroU32::new(42).unwrap();
//! let items = MacroOrMessageDataItemNames::Macro(Macro::Full);
//! let opts = ImapMessageFetchOptions::default();
//! let io = Io::<Imap>::new();
//! let coroutine =
//!     pin!(imap_message_fetch_first(io, Handle(0), id, items, opts));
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
//!                 "FETCH only asks random octets, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap());
//! ```

use core::{error::Error, fmt, mem, num::NonZeroU32, ops::RangeInclusive};

use alloc::{
    boxed::Box,
    collections::{BTreeMap, btree_map::Entry},
    vec::Vec,
};

use imap_codec::{
    ResponseCodec,
    encode::Encoder,
    imap_types::{
        command::{CommandBody, FetchModifier},
        core::Vec1,
        fetch::{MacroOrMessageDataItemNames, MessageDataItem},
        response::{Data, Response},
        secret::Secret,
        sequence::{SeqOrUid, SequenceSet},
    },
};
use io_free::{buffer::Handle, io::Io};
use log::trace;

use crate::{
    coroutine::ImapIo,
    rfc3501::select::uid_ranges,
    send::{ImapCommandError, ImapCommandOutput, ImapSendOutput, ImapStatusError, imap_send_ok},
};

/// Failure causes during the IMAP FETCH flow.
#[derive(Clone, Debug)]
pub enum ImapMessageFetchError {
    /// The command failed.
    Command(ImapCommandError),
    /// The server answered OK but returned no FETCH data for the
    /// requested message, or a line of it whose items decoded only in
    /// part.
    MissingData,
}

impl ImapMessageFetchError {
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

impl fmt::Display for ImapMessageFetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::MissingData => f.write_str("IMAP FETCH failed: server did not return any data"),
        }
    }
}

impl Error for ImapMessageFetchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::MissingData => None,
        }
    }
}

impl From<ImapCommandError> for ImapMessageFetchError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

/// Options for the IMAP FETCH coroutines.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMessageFetchOptions {
    /// When `true`, send `UID FETCH` and treat ids as UIDs.
    pub uid: bool,
    /// FETCH modifiers (RFC 4466): CONDSTORE `CHANGEDSINCE`, QRESYNC
    /// `VANISHED`, ...
    pub modifiers: Vec<FetchModifier>,
}

/// The messages a FETCH read, by sequence number.
type Fetched = BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>;

/// Fetches `items` for every message in `sequence_set`, grouped by
/// sequence number.
///
/// A message answered in several FETCH lines, the rare case and the only
/// one to rebuild its items, gets them in one entry, in the order read.
///
/// The numbers are those of the mailbox once the reply ended. An
/// EXPUNGE, or a VANISHED without `EARLIER`, read between FETCH lines
/// (which RFC 3501 §7.4.1 allows during a `UID FETCH`) drops the message
/// it removes and moves the messages read before it down, so a later
/// line joins the message it names. A VANISHED moves a message by the
/// vanished UIDs below its own, UIDs growing with sequence numbers (RFC
/// 3501 §2.3.1.1). The sequence number of a line recovered in part, in
/// `partial`, stays the one the line carried.
///
/// What the reply does not let the FETCH place goes to `skipped`, re-
/// encoded, so the result says it may miss data: a line whose `UID`
/// items disagree, a line naming another UID than the message already
/// under its number, a line without `UID` read before a VANISHED, and
/// the EXPUNGE and VANISHED responses themselves when they do not fit
/// together (a VANISHED naming more UIDs below a message than messages
/// before it, an EXPUNGE moving a number past `u32::MAX`, or a reply
/// holding both). A message whose number they would have moved keeps
/// the number its line carried.
pub async fn imap_message_fetch<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sequence_set: SequenceSet,
    items: MacroOrMessageDataItemNames<'_>,
    opts: ImapMessageFetchOptions,
) -> Result<ImapCommandOutput<Fetched>, ImapMessageFetchError> {
    let mut out = fetch(io, handle, sequence_set, items, opts).await?;
    let responses = mem::take(&mut out.data);
    let placing = Placing::of(&responses);
    let mut data = Fetched::new();

    for (response, place) in responses.into_iter().zip(placing.places) {
        match (response, place) {
            (Data::Fetch { seq, items }, Place::At(at)) => {
                if let Err(items) = merge(&mut data, at, items) {
                    out.skipped.push(encode(Data::Fetch { seq, items }));
                }
            }
            (Data::Fetch { seq, items }, Place::Unplaced) => {
                out.skipped.push(encode(Data::Fetch { seq, items }));
            }
            (response @ (Data::Expunge(_) | Data::Vanished { earlier: false, .. }), _)
                if !placing.consistent =>
            {
                out.skipped.push(encode(response));
            }
            _ => {}
        }
    }

    Ok(out.output(data))
}

/// Where a response of a FETCH reply goes once the reply ended.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Place {
    /// A FETCH line, under this sequence number.
    At(NonZeroU32),
    /// A FETCH line whose message a later EXPUNGE or VANISHED removed.
    Removed,
    /// A FETCH line that cannot be placed.
    Unplaced,
    /// Not a FETCH line.
    Other,
}

/// The places of the responses of a FETCH reply, and whether its EXPUNGE
/// and VANISHED responses fit together.
struct Placing {
    places: Vec<Place>,
    consistent: bool,
}

impl Placing {
    /// Places every FETCH line of `responses` by walking them backwards,
    /// carrying what the later responses remove: the expunged numbers,
    /// in the numbering of the response at hand, and the vanished UIDs.
    ///
    /// Each EXPUNGE costs the expunged numbers carried, each VANISHED a
    /// binary search per range it names plus the ranges carried, each
    /// FETCH line two binary searches: a reply of `n` lines, `e` EXPUNGE
    /// and `v` VANISHED responses, carrying at most `r` ranges, costs
    /// O(e² + v·r + n log(e + r)).
    ///
    /// A line whose `UID` items disagree has no message to go under and
    /// is not placed. An expunged number that would pass `u32::MAX`, as
    /// no server's can, counts as responses that do not fit.
    fn of(responses: &[Data<'static>]) -> Self {
        let expunges = responses
            .iter()
            .any(|response| matches!(response, Data::Expunge(_)));
        let vanishes = responses
            .iter()
            .any(|response| matches!(response, Data::Vanished { earlier: false, .. }));

        let mut places = Vec::with_capacity(responses.len());
        let mut consistent = !(expunges && vanishes);
        let mut expunged: Vec<u32> = Vec::new();
        let mut vanished = Vanished::default();

        for response in responses.iter().rev() {
            let place = match response {
                Data::Fetch { seq, items } => {
                    let uid = match named_uid(items) {
                        NamedUid::None => None,
                        NamedUid::One(uid) => Some(uid),
                        NamedUid::Several => {
                            places.push(Place::Unplaced);
                            continue;
                        }
                    };

                    let (place, fits) = place(*seq, uid, &expunged, &vanished);
                    consistent &= fits;
                    place
                }
                Data::Expunge(seq) => {
                    let seq = seq.get();

                    for later in expunged.iter_mut().filter(|later| **later >= seq) {
                        match later.checked_add(1) {
                            Some(next) => *later = next,
                            None => consistent = false,
                        }
                    }

                    let at = expunged.partition_point(|expunged| *expunged < seq);
                    expunged.insert(at, seq);
                    Place::Other
                }
                Data::Vanished {
                    earlier: false,
                    known_uids,
                } => {
                    vanished.extend(uid_ranges(known_uids));
                    Place::Other
                }
                _ => Place::Other,
            };

            places.push(place);
        }

        places.reverse();

        if !consistent {
            for (place, response) in places.iter_mut().zip(responses) {
                if let (Place::At(_) | Place::Removed, Data::Fetch { seq, .. }) = (*place, response)
                {
                    *place = Place::At(*seq);
                }
            }
        }

        Self { places, consistent }
    }
}

/// Where the FETCH line `seq`, naming `uid`, goes once the responses
/// after it removed `expunged` and `vanished`, and whether they fit.
fn place(
    seq: NonZeroU32,
    uid: Option<NonZeroU32>,
    expunged: &[u32],
    vanished: &Vanished,
) -> (Place, bool) {
    if expunged.binary_search(&seq.get()).is_ok() {
        return (Place::Removed, true);
    }

    let below_expunged = expunged.partition_point(|expunged| *expunged < seq.get());

    let below_vanished = match uid {
        _ if vanished.is_empty() => 0,
        None => return (Place::Unplaced, true),
        Some(uid) if vanished.contains(uid) => return (Place::Removed, true),
        Some(uid) => vanished.below(uid),
    };

    let below = u64::try_from(below_expunged).unwrap_or(u64::MAX) + below_vanished;

    let renumbered = u64::from(seq.get())
        .checked_sub(below)
        .and_then(|seq| u32::try_from(seq).ok())
        .and_then(NonZeroU32::new);

    match renumbered {
        Some(seq) => (Place::At(seq), true),
        None => (Place::At(seq), false),
    }
}

/// The UIDs later VANISHED responses named, as sorted disjoint ranges
/// beside the count of UIDs before each, so a UID named twice counts
/// once.
#[derive(Default)]
struct Vanished {
    ranges: Vec<(u64, u64)>,
    before: Vec<u64>,
}

impl Vanished {
    fn is_empty(&self) -> bool {
        self.ranges.is_empty()
    }

    /// Adds `ranges`, each merged into the ranges it touches.
    fn extend(&mut self, ranges: impl Iterator<Item = RangeInclusive<NonZeroU32>>) {
        for range in ranges {
            let start = u64::from(range.start().get());
            let end = u64::from(range.end().get());
            let from = self.ranges.partition_point(|(_, last)| *last + 1 < start);
            let to = self.ranges.partition_point(|(first, _)| *first <= end + 1);
            let merged = self.ranges[from..to]
                .iter()
                .fold((start, end), |(start, end), (first, last)| {
                    (start.min(*first), end.max(*last))
                });
            self.ranges.splice(from..to, [merged]);
        }

        self.before.clear();
        let mut count = 0;

        for (start, end) in &self.ranges {
            self.before.push(count);
            count += end - start + 1;
        }
    }

    fn contains(&self, uid: NonZeroU32) -> bool {
        let uid = u64::from(uid.get());
        let at = self.ranges.partition_point(|(_, end)| *end < uid);
        self.ranges.get(at).is_some_and(|(start, _)| *start <= uid)
    }

    /// How many vanished UIDs are below `uid`.
    fn below(&self, uid: NonZeroU32) -> u64 {
        let uid = u64::from(uid.get());
        let at = self.ranges.partition_point(|(start, _)| *start < uid);

        match at.checked_sub(1) {
            Some(last) => {
                let (start, end) = self.ranges[last];
                self.before[last] + end.min(uid - 1) - start + 1
            }
            None => 0,
        }
    }
}

/// Adds `items` to the message `seq` of `data`, or hands them back when
/// they name another UID than the message there.
fn merge(
    data: &mut Fetched,
    seq: NonZeroU32,
    items: Vec1<MessageDataItem<'static>>,
) -> Result<(), Vec1<MessageDataItem<'static>>> {
    match data.entry(seq) {
        Entry::Vacant(entry) => {
            entry.insert(items);
            Ok(())
        }
        Entry::Occupied(entry) => {
            match (named_uid(entry.get()), named_uid(&items)) {
                (NamedUid::Several, _) | (_, NamedUid::Several) => return Err(items),
                (NamedUid::One(known), NamedUid::One(read)) if known != read => {
                    return Err(items);
                }
                _ => {}
            }

            let (seq, known) = entry.remove_entry();
            let mut known = known.into_inner();
            known.extend(items);
            data.insert(seq, Vec1::unvalidated(known));
            Ok(())
        }
    }
}

/// The bytes of `data` as a server would send it, for `skipped`.
fn encode(data: Data<'static>) -> Secret<Box<[u8]>> {
    let bytes = ResponseCodec::new().encode(&Response::Data(data)).dump();
    Secret::new(bytes.into_boxed_slice())
}

/// What the `UID` items of a FETCH line or message name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum NamedUid {
    /// No `UID` item.
    None,
    /// One UID, however many items name it.
    One(NonZeroU32),
    /// Two different UIDs: no message to place the items under.
    Several,
}

/// What the `UID` items of `items` name.
fn named_uid(items: &Vec1<MessageDataItem<'static>>) -> NamedUid {
    let mut named = NamedUid::None;

    for item in items.as_ref() {
        if let MessageDataItem::Uid(uid) = item {
            named = match named {
                NamedUid::None => NamedUid::One(*uid),
                NamedUid::One(known) if known == *uid => named,
                _ => return NamedUid::Several,
            };
        }
    }

    named
}

/// The UID the items name, `None` when they name none or two different
/// ones.
pub(crate) fn uid_of(items: &Vec1<MessageDataItem<'static>>) -> Option<NonZeroU32> {
    match named_uid(items) {
        NamedUid::One(uid) => Some(uid),
        NamedUid::None | NamedUid::Several => None,
    }
}

/// Fetches `items` for the single message `id`.
///
/// A server may add the FETCH of any other message (RFC 3501 §7.4.2), so
/// only the requested one is taken: by sequence number, or by its `UID`
/// item in UID mode. A line of the requested message recovered in part
/// misses items asked for, as a line skipped whole does: both fail with
/// [`ImapMessageFetchError::MissingData`].
pub async fn imap_message_fetch_first<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    id: NonZeroU32,
    items: MacroOrMessageDataItemNames<'_>,
    opts: ImapMessageFetchOptions,
) -> Result<Vec1<MessageDataItem<'static>>, ImapMessageFetchError> {
    let uid = opts.uid;
    let sequence_set = SequenceSet::from(SeqOrUid::from(id));
    let out = fetch(io, handle, sequence_set, items, opts).await?;

    let requested = |seq: NonZeroU32, found: Option<NonZeroU32>| {
        if uid { found == Some(id) } else { seq == id }
    };

    let incomplete = out
        .partial
        .iter()
        .any(|partial| requested(partial.seq, partial.uid));

    if incomplete {
        return Err(ImapMessageFetchError::MissingData);
    }

    let mut output = Vec::new();

    for data in out.data {
        let Data::Fetch { seq, items } = data else {
            continue;
        };

        let found = items.as_ref().iter().find_map(|item| match item {
            MessageDataItem::Uid(uid) if *uid == id => Some(*uid),
            _ => None,
        });

        if requested(seq, found) {
            output.extend(items);
        }
    }

    Vec1::try_from(output).map_err(|_| ImapMessageFetchError::MissingData)
}

/// Sends the FETCH of `items` for `sequence_set` and checks its
/// completion.
async fn fetch<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sequence_set: SequenceSet,
    items: MacroOrMessageDataItemNames<'_>,
    opts: ImapMessageFetchOptions,
) -> Result<ImapSendOutput, ImapCommandError> {
    let body = CommandBody::Fetch {
        modifiers: opts.modifiers,
        sequence_set,
        macro_or_item_names: items,
        uid: opts.uid,
    };

    trace!("send IMAP command {body:?}");

    imap_send_ok(io, handle, body).await
}
