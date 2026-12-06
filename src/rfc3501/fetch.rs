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

use core::{error::Error, fmt, num::NonZeroU32};

use alloc::{
    collections::{BTreeMap, btree_map::Entry},
    string::String,
    vec::Vec,
};

use imap_codec::imap_types::{
    command::{CommandBody, FetchModifier},
    core::Vec1,
    fetch::{MacroOrMessageDataItemNames, MessageDataItem},
    response::Data,
    sequence::{SeqOrUid, SequenceSet},
};
use io_free::{io::Io, net::Handle};
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{
        ImapCommandOutput, ImapSendError, ImapSendOutput, ImapStatusError, imap_command_error,
        imap_send,
    },
};

/// Failure causes during the IMAP FETCH flow.
#[derive(Clone, Debug)]
pub enum ImapMessageFetchError {
    /// The server rejected the command with a NO response.
    No(ImapStatusError),
    /// The server rejected the command with a BAD response.
    Bad(ImapStatusError),
    /// The server closed the session with an untagged BYE.
    Bye(String),
    /// The exchange ended without a tagged response from the server.
    MissingTagged,
    /// The server answered OK but returned no FETCH data for the
    /// requested message, or a line of it whose items decoded only in
    /// part.
    MissingData,
    /// The underlying send/receive exchange failed (EOF, decode, framing).
    Send(ImapSendError),
}

impl fmt::Display for ImapMessageFetchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::No(status) => write!(f, "IMAP FETCH failed: NO {status}"),
            Self::Bad(status) => write!(f, "IMAP FETCH failed: BAD {status}"),
            Self::Bye(text) => write!(f, "IMAP FETCH failed: BYE {text}"),
            Self::MissingTagged => {
                f.write_str("IMAP FETCH failed: server did not return a tagged response")
            }
            Self::MissingData => f.write_str("IMAP FETCH failed: server did not return any data"),
            Self::Send(_) => f.write_str("IMAP FETCH failed"),
        }
    }
}

impl Error for ImapMessageFetchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Send(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapSendError> for ImapMessageFetchError {
    fn from(err: ImapSendError) -> Self {
        Self::Send(err)
    }
}

imap_command_error!(ImapMessageFetchError);

/// Options for the IMAP FETCH coroutines.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMessageFetchOptions {
    /// When `true`, send `UID FETCH` and treat ids as UIDs.
    pub uid: bool,
    /// FETCH modifiers (RFC 4466): CONDSTORE `CHANGEDSINCE`, QRESYNC
    /// `VANISHED`, ...
    pub modifiers: Vec<FetchModifier>,
}

/// Fetches `items` for every message in `sequence_set`, grouped by
/// sequence number.
///
/// A message answered in several FETCH lines, the rare case and the only
/// one to rebuild its items, gets them in one entry, in the order read.
pub async fn imap_message_fetch<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    sequence_set: SequenceSet,
    items: MacroOrMessageDataItemNames<'_>,
    opts: ImapMessageFetchOptions,
) -> Result<
    ImapCommandOutput<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>>,
    ImapMessageFetchError,
> {
    let mut out = fetch(io, handle, sequence_set, items, opts).await?;
    let mut data: BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>> = BTreeMap::new();

    for response in out.data.drain(..) {
        let Data::Fetch { seq, items } = response else {
            continue;
        };

        match data.entry(seq) {
            Entry::Vacant(entry) => {
                entry.insert(items);
            }
            Entry::Occupied(entry) => {
                let (seq, known) = entry.remove_entry();
                let mut known = known.into_inner();
                known.extend(items);
                data.insert(seq, Vec1::unvalidated(known));
            }
        }
    }

    Ok(out.output(data))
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
) -> Result<ImapSendOutput, ImapMessageFetchError> {
    let body = CommandBody::Fetch {
        modifiers: opts.modifiers,
        sequence_set,
        macro_or_item_names: items,
        uid: opts.uid,
    };

    trace!("send IMAP command {body:?}");

    let out = imap_send(io, handle, body).await?;
    out.completed::<ImapMessageFetchError>()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use alloc::{borrow::ToOwned, format};

    use imap_codec::imap_types::fetch::{Macro, MessageDataItemName};
    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::fetch::*,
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

    #[test]
    fn fetch_tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 FETCH 1 ALL\r\n"),
            Read(b"A1 NO no mailbox selected\r\n"),
        ];
        let err = fetch_with("1", Macro::All, Default::default(), &steps).unwrap_err();

        let ImapMessageFetchError::No(text) = err else {
            panic!("expected ImapMessageFetchError::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn fetch_bye_returns_bye_error() {
        let steps = [Write(b"A1 FETCH 1 ALL\r\n"), Read(b"* BYE going down\r\n")];
        let err = fetch_with("1", Macro::All, Default::default(), &steps).unwrap_err();

        let ImapMessageFetchError::Bye(text) = err else {
            panic!("expected ImapMessageFetchError::Bye, got {err:?}");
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
