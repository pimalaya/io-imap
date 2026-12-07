//! IMAP FETCH coroutines: range ([`imap_message_fetch`]) and
//! single-message ([`imap_message_fetch_first`]) variants.
//!
//! # Examples
//!
//! Every coroutine runs the same way: a pump over the [`Imap`]
//! vocabulary, its host answering tags, reads and writes.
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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::fetch::{ImapMessageFetchOptions, imap_message_fetch},
//!     types::{
//!         core::TagGenerator,
//!         fetch::{Macro, MacroOrMessageDataItemNames},
//!     },
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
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
//!             _ => unreachable!("FETCH only asks tags, reads and writes"),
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
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::fetch::{
//!         ImapMessageFetchOptions, imap_message_fetch_first,
//!     },
//!     types::{
//!         core::TagGenerator,
//!         fetch::{Macro, MacroOrMessageDataItemNames},
//!     },
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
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
//!             _ => unreachable!("FETCH only asks tags, reads and writes"),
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
use io_free::{io::Io, net::Handle};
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

#[cfg(test)]
mod tests {
    use alloc::{borrow::ToOwned, format, string::String};

    use imap_codec::imap_types::fetch::{Macro, MessageDataItemName};
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::fetch::*,
        send::ImapCommandFailure,
    };

    type FetchOutput = ImapCommandOutput<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>>;

    fn fetch_with(
        sequence_set: &str,
        items: Macro,
        opts: ImapMessageFetchOptions,
        steps: &[Step<'_>],
    ) -> Result<FetchOutput, ImapMessageFetchError> {
        let sequence_set = sequence_set.try_into().expect("valid sequence set");
        let items = MacroOrMessageDataItemNames::Macro(items);
        let fetch = imap_message_fetch(Io::<Imap>::new(), HANDLE, sequence_set, items, opts);
        script(fetch, steps)
    }

    /// Runs a FETCH of `1:*` tagged `A1` over `reply`.
    fn fetch_reply(reply: &[u8]) -> FetchOutput {
        let steps = [Write(b"A1 FETCH 1:* FULL\r\n"), Read(reply)];
        fetch_with("1:*", Macro::Full, Default::default(), &steps).unwrap()
    }

    /// The FETCH of message 42, by UID when `uid` holds, asking for its
    /// UID, flags and envelope, over `reply`.
    fn first_with(
        uid: bool,
        names: Option<Vec<MessageDataItemName<'static>>>,
        reply: &[u8],
    ) -> Result<Vec1<MessageDataItem<'static>>, ImapMessageFetchError> {
        let (items, command): (_, &[u8]) = match (names, uid) {
            (Some(names), false) => (
                MacroOrMessageDataItemNames::MessageDataItemNames(names),
                b"A1 FETCH 42 (UID FLAGS ENVELOPE)\r\n",
            ),
            (Some(names), true) => (
                MacroOrMessageDataItemNames::MessageDataItemNames(names),
                b"A1 UID FETCH 42 (UID FLAGS ENVELOPE)\r\n",
            ),
            (None, false) => (
                MacroOrMessageDataItemNames::Macro(Macro::All),
                b"A1 FETCH 42 ALL\r\n",
            ),
            (None, true) => (
                MacroOrMessageDataItemNames::Macro(Macro::All),
                b"A1 UID FETCH 42 ALL\r\n",
            ),
        };
        let opts = ImapMessageFetchOptions {
            uid,
            ..Default::default()
        };
        let id = NonZeroU32::new(42).expect("non-zero");
        let fetch = imap_message_fetch_first(Io::<Imap>::new(), HANDLE, id, items, opts);
        script(fetch, &[Write(command), Read(reply)])
    }

    fn names() -> Option<Vec<MessageDataItemName<'static>>> {
        Some(Vec::from([
            MessageDataItemName::Uid,
            MessageDataItemName::Flags,
            MessageDataItemName::Envelope,
        ]))
    }

    #[test]
    fn fetch_success_groups_by_seq() {
        let steps = [
            Write(b"A1 FETCH 1:3 ALL\r\n"),
            Read(b"* 1 FETCH (UID 100)\r\n* 2 FETCH (UID 101)\r\nA1 OK FETCH completed\r\n"),
        ];
        let out = fetch_with("1:3", Macro::All, Default::default(), &steps).unwrap();
        assert_eq!(2, out.data.len());
    }

    /// Mail.ru sends an empty quoted display name and a `NIL` body
    /// parameter value (`("boundary" NIL)`), see pimalaya/himalaya#649.
    #[test]
    fn fetch_keeps_bodystructure_with_nil_param_value() {
        let reply = b"* 2010 FETCH (UID 154395 FLAGS (\\Seen) ENVELOPE (\"Fri, 17 Apr 2026 14:15:28 +0000\" \"subject\" ((\"name\" NIL \"local\" \"example.org\")) NIL NIL ((\"\" NIL \"local\" \"example.org\")) NIL NIL NIL \"<id@example.org>\") BODYSTRUCTURE ((\"text\" \"plain\" (\"charset\" \"US-ASCII\") NIL NIL \"8bit\" 7078 0 NIL NIL NIL NIL)(\"text\" \"html\" (\"charset\" \"utf-8\") NIL NIL \"quoted-printable\" 37865 0 NIL NIL NIL NIL) \"alternative\" (\"boundary\" NIL)))\r\nA1 OK FETCH completed\r\n";
        let steps = [Write(b"A1 FETCH 2010 ALL\r\n"), Read(reply)];
        let out = fetch_with("2010", Macro::All, Default::default(), &steps).unwrap();

        let id = NonZeroU32::new(2010).expect("non-zero");
        let items = out.data.get(&id).expect("fetched message");
        assert_eq!(4, items.as_ref().len());
    }

    #[test]
    fn fetch_returns_partial_lines_and_alerts() {
        let reply = b"* 1 FETCH (FLAGS (\\Seen))\r\n\
            * 2 FETCH (FLAGS (OIB-Seen-[Gmail]/All Mail))\r\n\
            * OK [ALERT] quota almost reached\r\n\
            A1 OK FETCH completed\r\n";
        let out = fetch_reply(reply);

        assert_eq!(1, out.data.len());
        assert!(out.skipped.is_empty());
        assert_eq!(1, out.partial.len());
        assert_eq!(2, out.partial[0].seq.get());
        assert_eq!(None, out.partial[0].uid);
        assert_eq!(1, out.partial[0].failed.len());
        assert_eq!("FLAGS", out.partial[0].failed[0].name);
        assert_eq!(
            b"FLAGS (OIB-Seen-[Gmail]/All Mail)",
            &**out.partial[0].failed[0].raw.declassify()
        );
        assert_eq!(["quota almost reached"], *out.alerts);
    }

    /// pimalaya/himalaya#801: imap-codec parses no more than six nested
    /// multiparts.
    #[test]
    fn fetch_keeps_items_beside_a_bodystructure_nested_too_deep() {
        let reply = format!(
            "* 7 FETCH (UID 34 FLAGS (\\Seen) ENVELOPE ({ENVELOPE}) BODYSTRUCTURE {})\r\n\
             A1 OK FETCH completed\r\n",
            nested_bodystructure(7),
        );
        let out = fetch_reply(reply.as_bytes());

        let id = NonZeroU32::new(7).expect("non-zero");
        let items = out.data.get(&id).expect("fetched message").as_ref();
        assert!(matches!(
            items,
            [
                MessageDataItem::Uid(uid),
                MessageDataItem::Flags(_),
                MessageDataItem::Envelope(_),
            ] if uid.get() == 34
        ));

        assert_eq!(1, out.partial.len());
        assert_eq!(7, out.partial[0].seq.get());
        assert_eq!(Some(34), out.partial[0].uid.map(NonZeroU32::get));
        assert_eq!(1, out.partial[0].failed.len());
        assert_eq!("BODYSTRUCTURE", out.partial[0].failed[0].name);
    }

    #[test]
    fn fetch_keeps_items_beside_a_literal() {
        let reply = b"* 3 FETCH (UID 9 BODY[HEADER] {14}\r\nSubject: hey\r\n \
            FLAGS (OIB-Seen-[Gmail]/All Mail))\r\n\
            A1 OK FETCH completed\r\n";
        let out = fetch_reply(reply);

        let id = NonZeroU32::new(3).expect("non-zero");
        let items = out.data.get(&id).expect("fetched message").as_ref();
        let [
            MessageDataItem::Uid(uid),
            MessageDataItem::BodyExt { data, .. },
        ] = items
        else {
            panic!("expected UID and BODY[HEADER], got {items:?}");
        };
        assert_eq!(9, uid.get());
        let header: &[u8] = data.0.as_ref().expect("header").as_ref();
        assert_eq!(b"Subject: hey\r\n", header);

        assert_eq!(1, out.partial.len());
        assert_eq!("FLAGS", out.partial[0].failed[0].name);
    }

    /// The line arrives in three reads, cut inside its literal: the
    /// literal is framed whole and the completion behind it is read.
    #[test]
    fn fetch_reads_a_literal_split_across_reads() {
        let steps = [
            Write(b"A1 FETCH 1:* FULL\r\n"),
            Read(b"* 3 FETCH (UID 9 BODY[HEADER] {14}\r\nSubj"),
            Read(b"ect: hey\r\n)\r\nA1 OK"),
            Read(b" FETCH completed\r\n"),
        ];
        let out = fetch_with("1:*", Macro::Full, Default::default(), &steps).unwrap();

        let id = NonZeroU32::new(3).expect("non-zero");
        let items = out.data.get(&id).expect("fetched message").as_ref();
        assert!(matches!(
            items,
            [MessageDataItem::Uid(_), MessageDataItem::BodyExt { .. }]
        ));
    }

    #[test]
    fn fetch_skips_a_line_that_does_not_scan() {
        let line = b"* 2 FETCH (UID 5 FLAGS (\\Seen)\r\n";
        let reply = [line.as_slice(), b"A1 OK FETCH completed\r\n"].concat();
        let out = fetch_reply(&reply);

        assert!(out.data.is_empty());
        assert!(out.partial.is_empty());
        assert_eq!(1, out.skipped.len());
        assert_eq!(line, &**out.skipped[0].declassify());
    }

    #[test]
    fn fetch_merges_a_line_recovered_in_part_with_another() {
        let reply = format!(
            "* 4 FETCH (UID 8)\r\n\
             * 4 FETCH (FLAGS (\\Seen) BODYSTRUCTURE {})\r\n\
             A1 OK FETCH completed\r\n",
            nested_bodystructure(7),
        );
        let out = fetch_reply(reply.as_bytes());

        let id = NonZeroU32::new(4).expect("non-zero");
        let items = out.data.get(&id).expect("fetched message").as_ref();
        assert!(matches!(
            items,
            [MessageDataItem::Uid(_), MessageDataItem::Flags(_)]
        ));

        assert_eq!(1, out.partial.len());
        assert_eq!(4, out.partial[0].seq.get());
        assert_eq!(None, out.partial[0].uid);
    }

    #[test]
    fn uid_variant_sends_uid_fetch() {
        let opts = ImapMessageFetchOptions {
            uid: true,
            ..Default::default()
        };
        let steps = [
            Write(b"A1 UID FETCH 42 ALL\r\n"),
            Read(b"A1 OK FETCH completed\r\n"),
        ];
        let out = fetch_with("42", Macro::All, opts, &steps).unwrap();
        assert!(out.data.is_empty());
    }

    /// Runs a `UID FETCH 1:*` tagged `A1` over `reply`.
    fn uid_fetch_reply(reply: &[u8]) -> FetchOutput {
        let opts = ImapMessageFetchOptions {
            uid: true,
            ..Default::default()
        };
        let steps = [Write(b"A1 UID FETCH 1:* ALL\r\n"), Read(reply)];
        fetch_with("1:*", Macro::All, opts, &steps).unwrap()
    }

    /// The UIDs the entry of each sequence number names, in order.
    fn uids_by_seq(out: &FetchOutput) -> Vec<(u32, Vec<u32>)> {
        out.data
            .iter()
            .map(|(seq, items)| {
                let uids = items.as_ref().iter().filter_map(|item| match item {
                    MessageDataItem::Uid(uid) => Some(uid.get()),
                    _ => None,
                });
                (seq.get(), uids.collect())
            })
            .collect()
    }

    #[test]
    fn an_expunge_between_lines_renumbers_the_messages_read() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              * 1 EXPUNGE\r\n\
              * 2 FETCH (UID 7 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([6])), (2, Vec::from([7]))]);
        assert_eq!(expected, uids_by_seq(&out));
    }

    #[test]
    fn a_vanished_between_lines_renumbers_the_messages_read() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              * VANISHED 5\r\n\
              * 2 FETCH (UID 7 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([6])), (2, Vec::from([7]))]);
        assert_eq!(expected, uids_by_seq(&out));
    }

    #[test]
    fn a_message_read_in_two_lines_across_an_expunge_stays_one() {
        let out = uid_fetch_reply(
            b"* 3 FETCH (UID 9)\r\n\
              * 1 EXPUNGE\r\n\
              * 2 FETCH (FLAGS (\\Seen))\r\n\
              A1 OK FETCH completed\r\n",
        );

        let id = NonZeroU32::new(2).expect("non-zero");
        let items = out.data.get(&id).expect("fetched message").as_ref();
        assert!(matches!(
            items,
            [MessageDataItem::Uid(_), MessageDataItem::Flags(_)]
        ));
        assert_eq!(1, out.data.len());
    }

    #[test]
    fn a_vanished_earlier_renumbers_nothing() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              * VANISHED (EARLIER) 1:4\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([5])), (2, Vec::from([6]))]);
        assert_eq!(expected, uids_by_seq(&out));
    }

    #[test]
    fn a_vanished_range_below_a_message_moves_it_by_its_length() {
        let out = uid_fetch_reply(
            b"* 4 FETCH (UID 10 FLAGS ())\r\n\
              * VANISHED 2:4,20\r\n\
              * 2 FETCH (UID 11 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([10])), (2, Vec::from([11]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert!(out.skipped.is_empty());
    }

    #[test]
    fn a_uid_vanished_twice_moves_a_message_once() {
        let out = uid_fetch_reply(
            b"* 6 FETCH (UID 10 FLAGS ())\r\n\
              * VANISHED 2:4,3,5,5\r\n\
              * 3 FETCH (UID 11 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(2, Vec::from([10])), (3, Vec::from([11]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert!(out.skipped.is_empty());
    }

    #[test]
    fn a_vanished_naming_a_uid_not_held_keeps_every_number_and_is_skipped() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * VANISHED 3\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              * 3 FETCH (UID 7 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([
            (1, Vec::from([5])),
            (2, Vec::from([6])),
            (3, Vec::from([7])),
        ]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(1, out.skipped.len());
    }

    #[test]
    fn a_line_without_uid_before_a_vanished_is_skipped() {
        let out = uid_fetch_reply(
            b"* 2 FETCH (FLAGS (\\Seen))\r\n\
              * VANISHED 1\r\n\
              * 1 FETCH (UID 6 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([6]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(1, out.skipped.len());
    }

    #[test]
    fn several_expunges_in_a_row_renumber_in_turn() {
        let out = uid_fetch_reply(
            b"* 2 FETCH (UID 6 FLAGS ())\r\n\
              * 3 FETCH (UID 7 FLAGS ())\r\n\
              * 4 FETCH (UID 8 FLAGS ())\r\n\
              * 1 EXPUNGE\r\n\
              * 2 EXPUNGE\r\n\
              * 2 FETCH (UID 8 FLAGS (\\Seen))\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([6])), (2, Vec::from([8, 8]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert!(out.skipped.is_empty());
    }

    #[test]
    fn an_expunge_above_every_message_read_moves_none() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              * 9 EXPUNGE\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([5])), (2, Vec::from([6]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert!(out.skipped.is_empty());
    }

    #[test]
    fn a_line_naming_two_uids_is_skipped() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS () UID 7)\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(2, Vec::from([6]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(1, out.skipped.len());
    }

    #[test]
    fn a_line_adding_another_uid_to_its_message_is_skipped() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 1 FETCH (UID 5 UID 7)\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([5]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(1, out.skipped.len());
    }

    #[test]
    fn an_expunge_moving_a_number_past_the_last_renumbers_nothing_and_is_skipped() {
        let out = uid_fetch_reply(
            b"* 5 FETCH (UID 50 FLAGS ())\r\n\
              * 1 EXPUNGE\r\n\
              * 4294967295 EXPUNGE\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(5, Vec::from([50]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(2, out.skipped.len());
    }

    #[test]
    fn a_reply_holding_expunge_and_vanished_renumbers_nothing_and_is_skipped() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              * 1 EXPUNGE\r\n\
              * VANISHED 6\r\n\
              * 3 FETCH (UID 9 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([
            (1, Vec::from([5])),
            (2, Vec::from([6])),
            (3, Vec::from([9])),
        ]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(2, out.skipped.len());
    }

    #[test]
    fn a_line_naming_another_uid_than_its_number_holds_is_skipped() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 1 FETCH (UID 6 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([5]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(1, out.skipped.len());
    }

    #[test]
    fn fetch_tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 FETCH 1 ALL\r\n"),
            Read(b"A1 NO no mailbox selected\r\n"),
        ];
        let err = fetch_with("1", Macro::All, Default::default(), &steps).unwrap_err();

        let ImapMessageFetchError::Command(ImapCommandError {
            command: "FETCH",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn fetch_bye_returns_bye_error() {
        let steps = [Write(b"A1 FETCH 1 ALL\r\n"), Read(b"* BYE going down\r\n")];
        let err = fetch_with("1", Macro::All, Default::default(), &steps).unwrap_err();

        let ImapMessageFetchError::Command(ImapCommandError {
            command: "FETCH",
            failure: ImapCommandFailure::Bye(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    #[test]
    fn first_success_returns_items() {
        let reply = b"* 42 FETCH (UID 100)\r\nA1 OK FETCH completed\r\n";
        let items = first_with(false, None, reply).unwrap();
        assert_eq!(1, items.as_ref().len());
    }

    #[test]
    fn first_skips_fetch_of_another_message() {
        let unsolicited = "* 9 FETCH (FLAGS (\\Seen))\r\n";

        for (uid, requested) in [
            (false, "* 42 FETCH (UID 100)\r\n"),
            (true, "* 7 FETCH (UID 42)\r\n"),
        ] {
            let reply = format!("{requested}{unsolicited}A1 OK FETCH completed\r\n");
            let items = first_with(uid, None, reply.as_bytes()).unwrap();
            assert!(
                matches!(items.as_ref(), [MessageDataItem::Uid(_)]),
                "{items:?}"
            );
        }
    }

    #[test]
    fn first_with_only_another_message_returns_missing_data_error() {
        let reply = b"* 9 FETCH (FLAGS (\\Seen))\r\nA1 OK FETCH completed\r\n";
        let err = first_with(true, None, reply).unwrap_err();
        assert!(matches!(err, ImapMessageFetchError::MissingData));
    }

    #[test]
    fn first_with_an_item_that_does_not_decode_returns_missing_data_error() {
        for (uid, line) in [
            (
                false,
                "* 42 FETCH (UID 100 FLAGS (\\Seen) ENVELOPE (NIL))\r\n",
            ),
            (true, "* 7 FETCH (UID 42 FLAGS (\\Seen) ENVELOPE (NIL))\r\n"),
        ] {
            let reply = format!("{line}A1 OK FETCH completed\r\n");
            let err = first_with(uid, names(), reply.as_bytes()).unwrap_err();
            assert!(matches!(err, ImapMessageFetchError::MissingData), "{err:?}");
        }
    }

    #[test]
    fn first_ignores_another_message_recovered_in_part() {
        let unsolicited = "* 9 FETCH (FLAGS (\\Seen) ENVELOPE (NIL))\r\n";

        for (uid, requested) in [
            (false, "* 42 FETCH (UID 100)\r\n"),
            (true, "* 7 FETCH (UID 42)\r\n"),
        ] {
            let reply = format!("{requested}{unsolicited}A1 OK FETCH completed\r\n");
            let items = first_with(uid, names(), reply.as_bytes()).unwrap();
            assert!(
                matches!(items.as_ref(), [MessageDataItem::Uid(_)]),
                "{items:?}"
            );
        }
    }

    #[test]
    fn first_missing_data_returns_missing_data_error() {
        let err = first_with(false, None, b"A1 OK FETCH completed\r\n").unwrap_err();
        assert!(matches!(err, ImapMessageFetchError::MissingData));
    }

    const ENVELOPE: &str = "\"Fri, 17 Apr 2026 14:15:28 +0000\" \"subject\" \
        NIL NIL NIL NIL NIL NIL NIL \"<id@example.org>\"";

    /// A BODYSTRUCTURE of `levels` multiparts nested around a text part.
    fn nested_bodystructure(levels: usize) -> String {
        let text = "(\"text\" \"plain\" (\"charset\" \"us-ascii\") NIL NIL \"7bit\" 2 1)";
        let mut body = text.to_owned();

        for _ in 0..levels {
            body = format!("({body} \"mixed\")");
        }

        body
    }
}
