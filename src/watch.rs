//! IMAP single-mailbox watcher: IDLE (RFC 2177) for the wake signal,
//! EXAMINE (QRESYNC) (RFC 7162) for UID-keyed deltas, with a client-side
//! fallback for servers that do not advertise or enable QRESYNC.
//!
//! The mailbox is opened with EXAMINE, not SELECT, so the session is
//! **read-only**: the watcher never writes (no flag changes, no expunge),
//! and it avoids SELECT's `\Recent` reset on every re-open.
//!
//! QRESYNC: <https://www.rfc-editor.org/rfc/rfc7162>
//!
//! ```text
//! EXAMINE (CONDSTORE) → UID FETCH 1:* (UID FLAGS) [seed shadow]
//!     → IDLE → EXAMINE (QRESYNC) → emit deltas → IDLE → ...
//! ```
//!
//! Without QRESYNC the server cannot report what changed, so each wake
//! re-reads the whole mailbox and the deltas are diffed locally against
//! the same shadow. The emitted events are identical; only the cost
//! differs, and it scales with the mailbox rather than with the change.
//!
//! ```text
//! EXAMINE → UID FETCH 1:* (UID FLAGS) [seed shadow]
//!     → IDLE → EXAMINE → UID FETCH 1:* (UID FLAGS) → diff
//!     → emit deltas → IDLE → ...
//! ```
//!
//! A mailbox with QRESYNC but no resync point yet (`HIGHESTMODSEQ 0` on a
//! mailbox never written, or `NOMODSEQ`) is re-read the same way, with
//! EXAMINE (CONDSTORE), until the server names a HIGHESTMODSEQ after a
//! complete re-read; the watch then resyncs from it with QRESYNC.
//!
//! Both paths re-EXAMINE before resyncing, so a UIDVALIDITY change ends
//! the watch rather than keying deltas on UIDs that now mean something
//! else. The caller reconnects and rebaselines.
//!
//! What the watch knows of its mailbox lives with the caller, lent to
//! [`imap_mailbox_watch`] and kept up to date as each event is handed
//! over, so it outlives the watch however it ends (an error, a lost
//! connection, the coroutine dropped). A new watch lent it resumes from
//! there: it starts at the resync, so what changed meanwhile is emitted.
//!
//! Beside the reads, writes and tags of every command, the watch asks the
//! host's clock ([`TimeNow`](io_free::time::TimeNow) for the IDLE refresh,
//! [`TimeSleep`] between two re-reads of a polling watch), hands each
//! change over with [`ImapMailboxWatchEmit`], and tells once with
//! [`ImapMailboxWatchOpen`] that its mailbox is open, which tells an
//! established watch from one its EXAMINE is about to end.
//!
//! The connection is dedicated, and the watch owns no stop flag: the host
//! ends it by interrupting the pending read or sleep. Waiting, the watch
//! returns at once, the IDLE still running, for the caller to end with
//! [`imap_idle_done`] or to close the stream; in the middle of a command,
//! it fails, the stream to close.
//!
//! # Example
//!
//! On a ready stream (connected, TLS-negotiated, authenticated), the host
//! answers the clock with its own, prints the changes, and interrupts the
//! pending read or sleep once `STOP` is set (by a signal handler, say),
//! once only, so that the IDLE comes back running and DONE reads its
//! completion.
//!
//! ```rust,no_run
//! use std::{
//!     io::{ErrorKind, Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//!     sync::atomic::{AtomicBool, Ordering},
//!     thread,
//!     time::Instant,
//! };
//!
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetError, NetRead, NetWrite},
//!     pump::{Pump, PumpState},
//!     time::{TimeInterrupted, TimeNow, TimeSleep},
//!     vocab,
//! };
//! use io_imap::{
//!     coroutine::ImapTagNext,
//!     rfc2177::idle::imap_idle_done,
//!     types::{core::TagGenerator, response::Capability},
//!     watch::{
//!         ImapMailboxWatchEmit, ImapMailboxWatchOpen, imap_mailbox_watch,
//!     },
//! };
//!
//! vocab! {
//!     App, AppYield, AppOutput {
//!         Read(NetRead),
//!         Write(NetWrite),
//!         Tag(ImapTagNext),
//!         Now(TimeNow),
//!         Sleep(TimeSleep),
//!         Emit(ImapMailboxWatchEmit),
//!         Open(ImapMailboxWatchOpen),
//!     }
//! }
//!
//! static STOP: AtomicBool = AtomicBool::new(false);
//!
//! fn main() {
//!     let mut stream = TcpStream::connect("localhost:143").unwrap();
//!     let mut tags = TagGenerator::new();
//!     let start = Instant::now();
//!
//!     // The server's advertised capabilities select the path: QRESYNC
//!     // here, the whole-mailbox fallback when it is absent.
//!     let capability = [Capability::QResync];
//!     let io = Io::<App>::new();
//!     let handle = Handle(0);
//!     let coroutine = pin!(async move {
//!         let mut state = None;
//!         let mailbox = "INBOX".try_into().unwrap();
//!         let opts = Default::default();
//!         let caps = &capability;
//!         let watch = imap_mailbox_watch(
//!             io, handle, caps, mailbox, &mut state, opts,
//!         );
//!
//!         if let Some(idling) = watch.await? {
//!             imap_idle_done(io, handle, idling).await?;
//!         }
//!
//!         Ok::<_, Box<dyn std::error::Error>>(state)
//!     });
//!     let buffer = ReadBuffer::new(4096, 1024 * 1024);
//!     let mut pump = Pump::<App, _, _>::new(coroutine, buffer);
//!
//!     let output = loop {
//!         let (request, mut answer) = match pump.resume() {
//!             PumpState::Yielded { request, answer } => (request, answer),
//!             PumpState::Complete(output) => break output,
//!         };
//!
//!         match request {
//!             AppYield::Tag(()) => {
//!                 answer.reply(AppOutput::Tag(tags.generate()));
//!             }
//!             AppYield::Write((_, bytes)) => {
//!                 stream.write_all(&bytes).unwrap();
//!                 answer.reply(AppOutput::Write(Ok(())));
//!             }
//!             AppYield::Read(_) if STOP.swap(false, Ordering::SeqCst) => {
//!                 answer.fail::<NetRead>(NetError::Interrupted);
//!             }
//!             AppYield::Read((handle, timeout)) => {
//!                 stream.set_read_timeout(timeout).unwrap();
//!
//!                 match stream.read(answer.spare(handle).unwrap()) {
//!                     Ok(n) => answer.filled(handle, n),
//!                     Err(err) if err.kind() == ErrorKind::WouldBlock => {
//!                         answer.fail::<NetRead>(NetError::TimedOut);
//!                     }
//!                     Err(err) => {
//!                         answer.fail::<NetRead>(NetError::failed(err));
//!                     }
//!                 }
//!             }
//!             AppYield::Now(()) => {
//!                 answer.reply(AppOutput::Now(start.elapsed()));
//!             }
//!             AppYield::Sleep(_)
//!                 if STOP.swap(false, Ordering::SeqCst) =>
//!             {
//!                 answer.reply(AppOutput::Sleep(Err(TimeInterrupted)));
//!             }
//!             AppYield::Sleep(duration) => {
//!                 thread::sleep(duration);
//!                 answer.reply(AppOutput::Sleep(Ok(())));
//!             }
//!             AppYield::Emit(event) => {
//!                 println!("{event:?}");
//!                 answer.reply(AppOutput::Emit(()));
//!             }
//!             AppYield::Open(()) => {
//!                 println!("mailbox open");
//!                 answer.reply(AppOutput::Open(()));
//!             }
//!         }
//!     };
//!
//!     println!("resume from {:?}", output.unwrap());
//! }
//! ```

use core::{
    error::Error,
    fmt,
    future::Future,
    num::{NonZeroU32, NonZeroU64},
    time::Duration,
};

use alloc::{
    collections::{BTreeMap, BTreeSet},
    string::ToString,
    vec,
    vec::Vec,
};

use imap_codec::imap_types::{
    command::SelectParameter,
    core::{Atom, Vec1},
    extensions::enable::CapabilityEnable,
    fetch::{MacroOrMessageDataItemNames, MessageDataItem, MessageDataItemName},
    flag::{Flag, FlagFetch},
    mailbox::Mailbox,
    response::Capability,
    sequence::{Sequence, SequenceSet},
};
use io_free::{
    buffer::HostBuffers,
    forward::{self, Forward},
    io::Io,
    net::Handle,
    pump::Answer,
    time::TimeSleep,
    vocab::{Request, Yields},
};
use log::{debug, trace};

use crate::{
    rfc2177::idle::{
        IMAP_IDLE_DEFAULT_TIMEOUT, ImapIdleError, ImapIdleIo, ImapIdleWake, ImapIdling,
        imap_idle_done, imap_idle_start, imap_idle_wait,
    },
    rfc3501::{
        examine::{ImapMailboxExamineOptions, imap_mailbox_examine},
        fetch::{ImapMessageFetchError, ImapMessageFetchOptions, imap_message_fetch},
        select::ImapMailboxSelectData,
    },
    rfc5161::enable::imap_extension_enable,
    send::{ImapCommandError, ImapCommandOutput, ImapFetchPartial, ImapStatusError},
};

/// Hands a mailbox change to the host; the watch goes on.
pub enum ImapMailboxWatchEmit {}

impl Request for ImapMailboxWatchEmit {
    type Params = ImapMailboxWatchEvent;
    type Output<'a> = ();
}

/// An event goes up as is: a layer passes the request one level down.
impl Forward for ImapMailboxWatchEmit {
    fn forward<V, W, B>(
        io: Io<V>,
        ask: ImapMailboxWatchEvent,
        answer: Answer<'_, W, B>,
    ) -> impl Future<Output = ()>
    where
        V: Yields<Self>,
        W: Yields<Self>,
        B: HostBuffers,
    {
        forward::owned::<Self, _, _, _, _>(io, ask, answer)
    }
}

/// Tells the host, once, that the watch opened its mailbox: its first
/// EXAMINE succeeded and passed the watch's checks.
pub enum ImapMailboxWatchOpen {}

impl Request for ImapMailboxWatchOpen {
    type Params = ();
    type Output<'a> = ();
}

/// The opening goes up as is: a layer passes the request one level down.
impl Forward for ImapMailboxWatchOpen {
    fn forward<V, W, B>(io: Io<V>, ask: (), answer: Answer<'_, W, B>) -> impl Future<Output = ()>
    where
        V: Yields<Self>,
        W: Yields<Self>,
        B: HostBuffers,
    {
        forward::owned::<Self, _, _, _, _>(io, ask, answer)
    }
}

/// What a watch asks: an IDLE's, a sleep for polling, its events and its
/// opening.
pub trait ImapMailboxWatchIo:
    ImapIdleIo + Yields<TimeSleep> + Yields<ImapMailboxWatchEmit> + Yields<ImapMailboxWatchOpen>
{
}

impl<V> ImapMailboxWatchIo for V where
    V: ImapIdleIo + Yields<TimeSleep> + Yields<ImapMailboxWatchEmit> + Yields<ImapMailboxWatchOpen>
{
}

/// UID-keyed mailbox change emitted by the watcher.
///
/// `FlagsAdded`/`FlagsRemoved` are pre-diffed against the internal
/// shadow; each `flags` vector lists only the changed flags.
#[derive(Clone, Debug)]
pub enum ImapMailboxWatchEvent {
    /// A message appeared in the mailbox.
    EnvelopeAdded {
        /// The UID of the new message.
        uid: NonZeroU32,
        /// The FETCH items announcing the message.
        items: Vec<MessageDataItem<'static>>,
    },
    /// Flags were set on an existing message.
    FlagsAdded {
        /// The UID of the changed message.
        uid: NonZeroU32,
        /// The flags that were added.
        flags: Vec<Flag<'static>>,
    },
    /// Flags were cleared on an existing message.
    FlagsRemoved {
        /// The UID of the changed message.
        uid: NonZeroU32,
        /// The flags that were removed.
        flags: Vec<Flag<'static>>,
    },
    /// A message left the mailbox (expunged or moved away).
    EnvelopeRemoved {
        /// The UID of the removed message.
        uid: NonZeroU32,
    },
}

/// Failure causes during the mailbox watch flow.
#[derive(Debug)]
pub enum ImapMailboxWatchError {
    /// The EXAMINE response carried no UIDVALIDITY, so deltas cannot be
    /// keyed safely.
    MissingUidValidity,
    /// The mailbox was recreated under the same name, so every known UID
    /// now means something else and the watch cannot continue.
    UidValidityChanged {
        /// The UIDVALIDITY the shadow was keyed on.
        known: NonZeroU32,
        /// The UIDVALIDITY the server reports now.
        seen: NonZeroU32,
    },
    /// The initial or QRESYNC EXAMINE failed.
    Examine(ImapCommandError),
    /// The baseline FETCH failed.
    Fetch(ImapMessageFetchError),
    /// The IDLE wake-loop failed.
    Idle(ImapIdleError),
    /// The ENABLE QRESYNC round failed.
    Enable(ImapCommandError),
}

impl fmt::Display for ImapMailboxWatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingUidValidity => {
                f.write_str("IMAP server did not return UIDVALIDITY in EXAMINE response")
            }
            Self::UidValidityChanged { known, seen } => {
                write!(f, "IMAP mailbox UIDVALIDITY changed from {known} to {seen}")
            }
            Self::Examine(_) => f.write_str("IMAP EXAMINE error"),
            Self::Fetch(_) => f.write_str("IMAP FETCH error"),
            Self::Idle(_) => f.write_str("IMAP IDLE error"),
            Self::Enable(_) => f.write_str("IMAP ENABLE error"),
        }
    }
}

impl Error for ImapMailboxWatchError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Examine(err) => Some(err),
            Self::Fetch(err) => Some(err),
            Self::Idle(err) => Some(err),
            Self::Enable(err) => Some(err),
            _ => None,
        }
    }
}

impl From<ImapMessageFetchError> for ImapMailboxWatchError {
    fn from(err: ImapMessageFetchError) -> Self {
        Self::Fetch(err)
    }
}

impl From<ImapIdleError> for ImapMailboxWatchError {
    fn from(err: ImapIdleError) -> Self {
        Self::Idle(err)
    }
}

impl ImapMailboxWatchError {
    /// The status of the NO or BAD that refused a command of the watch.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Examine(err) => err.status(),
            Self::Fetch(err) => err.status(),
            Self::Idle(err) => err.status(),
            Self::Enable(err) => err.status(),
            Self::MissingUidValidity | Self::UidValidityChanged { .. } => None,
        }
    }

    /// Whether the server closed the session with BYE, or the stream
    /// ended while idling.
    pub(crate) fn ends_session(&self) -> bool {
        match self {
            Self::Examine(err) => err.is_bye(),
            Self::Fetch(err) => err.is_bye(),
            Self::Idle(err) => err.ends_session(),
            Self::Enable(err) => err.is_bye(),
            Self::MissingUidValidity | Self::UidValidityChanged { .. } => false,
        }
    }
}

/// What a watch knows of its mailbox, enough to resume it on another
/// connection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImapMailboxWatchState {
    /// The UIDVALIDITY the UIDs are keyed on.
    pub uid_validity: NonZeroU32,
    /// The QRESYNC resync point, `0` while there is none: on the
    /// whole-mailbox fallback, or until the server names one.
    pub highest_mod_seq: u64,
    /// The flags of every known message, by UID.
    pub flags: BTreeMap<NonZeroU32, Vec<Flag<'static>>>,
}

/// Options of [`imap_mailbox_watch`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapMailboxWatchOptions {
    /// How long an IDLE is held before it is re-issued.
    ///
    /// `None` takes [`IMAP_IDLE_DEFAULT_TIMEOUT`], which re-issues often
    /// enough to survive a NAT middle-box that drops a quiet connection. A
    /// server known to hold one open is asked less often, up to the 29
    /// minutes RFC 2177 §3 allows. Ignored by a polling watch, which holds
    /// no IDLE.
    pub idle_timeout: Option<Duration>,
    /// Sleep this long between two re-reads instead of holding IDLE.
    ///
    /// A polling watch asks the host for a [`TimeSleep`] of this duration,
    /// and re-reads once it is over. `None`, the default, holds IDLE: a
    /// server that offers it is better asked to speak first. A value is
    /// for a server whose IDLE cannot be trusted.
    pub poll: Option<Duration>,
}

/// Watches `mailbox` until the host interrupts its wait, handing every
/// change over with [`ImapMailboxWatchEmit`].
///
/// The path follows `capability`: QRESYNC when the server advertises it
/// and its ENABLED lists it, the whole-mailbox fallback otherwise.
///
/// `state` is what the watch knows of its mailbox. Given `None`, the watch
/// takes a baseline and sets it; given the state a previous watch of the
/// same mailbox left, it starts at the resync instead and emits what
/// changed since, or ends with [`ImapMailboxWatchError::UidValidityChanged`]
/// when the mailbox was recreated meanwhile. Each change is applied to it
/// once the host took it, so however the watch ends, `state` accounts for
/// every event handed over, ready to resume from.
///
/// Returns the IDLE still running when the host interrupted it, nothing
/// when it interrupted the sleep of a polling watch.
pub async fn imap_mailbox_watch<V: ImapMailboxWatchIo>(
    io: Io<V>,
    handle: Handle,
    capability: &[Capability<'_>],
    mailbox: Mailbox<'_>,
    state: &mut Option<ImapMailboxWatchState>,
    opts: ImapMailboxWatchOptions,
) -> Result<Option<ImapIdling>, ImapMailboxWatchError> {
    let qresync = match capability.contains(&Capability::QResync) {
        true => enable_qresync(io, handle).await?,
        false => {
            debug!("qresync unsupported, watching the whole mailbox");
            false
        }
    };

    let mut watch = Watch {
        handle,
        mailbox,
        qresync,
        opened: false,
    };

    let known = match state {
        Some(known) => {
            debug!("resuming from a previous watch");
            watch.resync(io, known).await?;
            known
        }
        None => state.insert(watch.baseline(io).await?),
    };

    let idle_timeout = opts.idle_timeout.unwrap_or(IMAP_IDLE_DEFAULT_TIMEOUT);

    loop {
        match opts.poll {
            Some(every) => {
                if io.sleep(every).await.is_err() {
                    debug!("polling sleep interrupted, watch ended");
                    return Ok(None);
                }
            }
            None => match idle(io, handle, idle_timeout).await? {
                IdleEnd::Changed => {}
                IdleEnd::Quiet => {
                    debug!("idle timed out with no data, restarting");
                    continue;
                }
                IdleEnd::Interrupted(idling) => {
                    debug!("idle interrupted, watch ended");
                    return Ok(Some(idling));
                }
            },
        }

        watch.resync(io, known).await?;
    }
}

/// Enables CONDSTORE and QRESYNC in one ENABLE (RFC 7162 §3.2.3), telling
/// whether QRESYNC is enabled: only what ENABLED lists is, a bare OK
/// listing nothing (RFC 5161 §3.2).
async fn enable_qresync<V: ImapMailboxWatchIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<bool, ImapMailboxWatchError> {
    let atom = Atom::try_from("QRESYNC").expect("`QRESYNC` is a syntactically valid IMAP atom");
    let capabilities = vec![CapabilityEnable::CondStore, CapabilityEnable::from(atom)];
    let capabilities = Vec1::try_from(capabilities).expect("two capabilities is non-empty");
    let enabled = imap_extension_enable(io, handle, capabilities).await;
    let enabled = enabled.map_err(ImapMailboxWatchError::Enable)?;

    let qresync = enabled
        .iter()
        .flatten()
        .any(|capability| capability.to_string().eq_ignore_ascii_case("QRESYNC"));

    match qresync {
        true => debug!("enabled qresync"),
        false => debug!("qresync not enabled, watching the whole mailbox"),
    }

    trace!("{enabled:?}");

    Ok(qresync)
}

/// The mailbox a watch reads, and how.
struct Watch<'m> {
    handle: Handle,
    mailbox: Mailbox<'m>,
    qresync: bool,
    opened: bool,
}

impl Watch<'_> {
    /// Examines the mailbox and reads every UID and flags.
    async fn baseline<V: ImapMailboxWatchIo>(
        &mut self,
        io: Io<V>,
    ) -> Result<ImapMailboxWatchState, ImapMailboxWatchError> {
        let parameters = match self.qresync {
            true => vec![SelectParameter::CondStore],
            false => Vec::new(),
        };

        let data = self.examine(io, parameters).await?.data;

        let Some(uid_validity) = data.uid_validity else {
            return Err(ImapMailboxWatchError::MissingUidValidity);
        };

        trace!("uid_validity: {uid_validity}");

        let highest_mod_seq = match (self.qresync, data.highest_mod_seq) {
            (true, Some(highest_mod_seq)) => {
                debug!("examined mailbox with condstore");
                trace!("highest_mod_seq: {highest_mod_seq}");
                highest_mod_seq
            }
            (true, None) => {
                debug!("examined mailbox with no resync point yet");
                0
            }
            (false, _) => {
                debug!("examined mailbox");
                0
            }
        };

        self.open(io).await;

        let fetched = fetch_uid_flags(io, self.handle).await?;
        let unreadable = Unreadable::of(&fetched.partial);
        let mut flags = BTreeMap::new();

        for (seq, items) in fetched.data {
            if let (Some(uid), message_flags) = extract_uid_flags(items.as_ref())
                && !unreadable.holds(seq, uid)
            {
                flags.insert(uid, message_flags);
            }
        }

        debug!("seeded baseline shadow");
        trace!("uids: {}", flags.len());

        Ok(ImapMailboxWatchState {
            uid_validity,
            highest_mod_seq,
            flags,
        })
    }

    /// Re-reads what changed since `known` and hands it over: QRESYNC when
    /// the server can name what changed since a resync point, a whole
    /// re-read when not.
    async fn resync<V: ImapMailboxWatchIo>(
        &mut self,
        io: Io<V>,
        known: &mut ImapMailboxWatchState,
    ) -> Result<(), ImapMailboxWatchError> {
        let point = match self.qresync {
            true => NonZeroU64::new(known.highest_mod_seq),
            false => None,
        };

        let Some(point) = point else {
            return self.reread(io, known).await;
        };

        let parameters = vec![SelectParameter::QResync {
            uid_validity: known.uid_validity,
            mod_sequence_value: point,
            known_uids: None,
            seq_match_data: None,
        }];

        let examined = self.examine(io, parameters).await?;
        check_uid_validity(known.uid_validity, &examined.data)?;
        self.open(io).await;

        if examined.data.no_mod_seq {
            debug!("mailbox keeps no modseq any more, dropping the resync point");
            known.highest_mod_seq = 0;
            return self.read_whole(io, known, None).await;
        }

        let unreadable = unreadable(&examined.partial);
        let complete = examined.skipped.is_empty() && unreadable.is_empty();
        let mut data = examined.data;
        data.changed
            .retain(|fetch| !unreadable.contains(&fetch.seq));
        let highest_mod_seq = data.highest_mod_seq;

        let deltas = qresync_deltas(&known.flags, data);
        hand_over(io, known, deltas).await;

        match highest_mod_seq {
            Some(modseq) if complete => known.highest_mod_seq = modseq,
            Some(_) => debug!("incomplete resync, keeping the resync point"),
            None => {}
        }

        Ok(())
    }

    /// Re-reads the whole mailbox and hands over what differs from `known`.
    ///
    /// On the QRESYNC path, the mailbox has no resync point yet: it is
    /// examined with CONDSTORE, and the HIGHESTMODSEQ it announces becomes
    /// the resync point once the re-read is complete. Taken before the
    /// re-read, that value covers every change the re-read saw, so the
    /// first QRESYNC loses none, and one it reports again agrees with the
    /// known flags.
    async fn reread<V: ImapMailboxWatchIo>(
        &mut self,
        io: Io<V>,
        known: &mut ImapMailboxWatchState,
    ) -> Result<(), ImapMailboxWatchError> {
        let parameters = match self.qresync {
            true => vec![SelectParameter::CondStore],
            false => Vec::new(),
        };

        let examined = self.examine(io, parameters).await?;
        check_uid_validity(known.uid_validity, &examined.data)?;
        self.open(io).await;

        self.read_whole(io, known, examined.data.highest_mod_seq)
            .await
    }

    /// Reads every UID and flags of the examined mailbox and hands over
    /// what differs from `known`, taking `named` as the resync point on the
    /// QRESYNC path once the read was complete.
    ///
    /// The FETCH places the lines of a reply carrying an EXPUNGE or a
    /// VANISHED by the numbers once the reply ended; a line it cannot
    /// place comes back skipped, and the read then counts as incomplete.
    async fn read_whole<V: ImapMailboxWatchIo>(
        &mut self,
        io: Io<V>,
        known: &mut ImapMailboxWatchState,
        named: Option<u64>,
    ) -> Result<(), ImapMailboxWatchError> {
        let fetched = fetch_uid_flags(io, self.handle).await?;
        let unreadable = Unreadable::of(&fetched.partial);
        let mut snapshot = BTreeMap::new();

        for (seq, items) in fetched.data {
            let items = items.into_inner();

            if let (Some(uid), _) = extract_uid_flags(&items)
                && !unreadable.holds(seq, uid)
            {
                snapshot.insert(uid, items);
            }
        }

        debug!("re-read the whole mailbox");
        trace!("uids: {}", snapshot.len());

        let complete = fetched.skipped.is_empty() && unreadable.is_empty();
        let deltas = snapshot_deltas(&known.flags, snapshot, complete);
        hand_over(io, known, deltas).await;

        match (self.qresync, named) {
            (true, Some(modseq)) if complete => {
                debug!("adopted the resync point the server named");
                trace!("highest_mod_seq: {modseq}");
                known.highest_mod_seq = modseq;
            }
            (true, Some(_)) => debug!("incomplete re-read, no resync point yet"),
            _ => {}
        }

        Ok(())
    }

    /// Examines the mailbox with `parameters`.
    async fn examine<V: ImapMailboxWatchIo>(
        &self,
        io: Io<V>,
        parameters: Vec<SelectParameter>,
    ) -> Result<ImapCommandOutput<ImapMailboxSelectData>, ImapMailboxWatchError> {
        let opts = ImapMailboxExamineOptions { parameters };
        let examined = imap_mailbox_examine(io, self.handle, self.mailbox.clone(), opts).await;

        examined.map_err(ImapMailboxWatchError::Examine)
    }

    /// Tells the host the mailbox is open, the first time.
    async fn open<V: ImapMailboxWatchIo>(&mut self, io: Io<V>) {
        if !self.opened {
            self.opened = true;
            io.r#yield::<ImapMailboxWatchOpen, _, _>((), |()| ()).await;
        }
    }
}

/// How an IDLE of the watch ended.
enum IdleEnd {
    /// The server spoke of the mailbox.
    Changed,
    /// The timeout passed in silence, or keepalives alone.
    Quiet,
    /// The host interrupted the wait: the IDLE still runs.
    Interrupted(ImapIdling),
}

/// Idles until mailbox data arrives, the timeout passes or the host
/// interrupts the wait, then ends the IDLE unless interrupted.
///
/// Data read while DONE completes counts as much as data read idling.
async fn idle<V: ImapMailboxWatchIo>(
    io: Io<V>,
    handle: Handle,
    timeout: Duration,
) -> Result<IdleEnd, ImapIdleError> {
    let (idling, event) = imap_idle_start(io, handle).await?;
    let mut changed = event.changed();
    let deadline = io.now().await.saturating_add(timeout);

    while !changed {
        match imap_idle_wait(io, handle, Some(deadline)).await? {
            ImapIdleWake::Event(event) => changed = event.changed(),
            ImapIdleWake::TimedOut => break,
            ImapIdleWake::Interrupted => return Ok(IdleEnd::Interrupted(idling)),
        }
    }

    if changed {
        debug!("idle saw mailbox data");
    }

    let event = imap_idle_done(io, handle, idling).await?;

    match changed || event.changed() {
        true => Ok(IdleEnd::Changed),
        false => Ok(IdleEnd::Quiet),
    }
}

/// Sends the `UID FETCH 1:* (UID FLAGS)` that seeds the shadow and, on
/// the fallback path, re-reads it on every wake.
///
/// By UID, since `*` as a sequence number is an error on an empty
/// mailbox (RFC 3501 §9).
async fn fetch_uid_flags<V: ImapMailboxWatchIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<
    ImapCommandOutput<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>>,
    ImapMessageFetchError,
> {
    let sequence_set = SequenceSet::from(Sequence::from(..));
    let items = MacroOrMessageDataItemNames::MessageDataItemNames(vec![
        MessageDataItemName::Uid,
        MessageDataItemName::Flags,
    ]);
    let opts = ImapMessageFetchOptions {
        uid: true,
        ..Default::default()
    };

    imap_message_fetch(io, handle, sequence_set, items, opts).await
}

/// An event, and the flags its message has once the event is handed over,
/// `None` when it left the mailbox.
struct Delta {
    uid: NonZeroU32,
    event: ImapMailboxWatchEvent,
    flags: Option<Vec<Flag<'static>>>,
}

impl Delta {
    fn added(
        uid: NonZeroU32,
        items: Vec<MessageDataItem<'static>>,
        flags: Vec<Flag<'static>>,
    ) -> Self {
        Self {
            uid,
            event: ImapMailboxWatchEvent::EnvelopeAdded { uid, items },
            flags: Some(flags),
        }
    }

    fn removed(uid: NonZeroU32) -> Self {
        Self {
            uid,
            event: ImapMailboxWatchEvent::EnvelopeRemoved { uid },
            flags: None,
        }
    }
}

/// Hands every event over, each applied to `known` once the host took it,
/// so the state accounts for exactly what was handed over.
async fn hand_over<V: ImapMailboxWatchIo>(
    io: Io<V>,
    known: &mut ImapMailboxWatchState,
    deltas: Vec<Delta>,
) {
    for Delta { uid, event, flags } in deltas {
        io.r#yield::<ImapMailboxWatchEmit, _, _>(event, |()| ())
            .await;

        match flags {
            Some(flags) => known.flags.insert(uid, flags),
            None => known.flags.remove(&uid),
        };
    }
}

/// Refuses a resync keyed on UIDs the server no longer means.
fn check_uid_validity(
    known: NonZeroU32,
    data: &ImapMailboxSelectData,
) -> Result<(), ImapMailboxWatchError> {
    match data.uid_validity {
        Some(seen) if seen != known => {
            Err(ImapMailboxWatchError::UidValidityChanged { known, seen })
        }
        _ => Ok(()),
    }
}

/// Pushes the flag events between two states of one message, and nothing
/// when they agree.
fn flag_deltas(
    deltas: &mut Vec<Delta>,
    uid: NonZeroU32,
    old: &[Flag<'static>],
    new: Vec<Flag<'static>>,
) {
    let added: Vec<_> = new.iter().filter(|f| !old.contains(f)).cloned().collect();
    let removed: Vec<_> = old.iter().filter(|f| !new.contains(f)).cloned().collect();

    if !added.is_empty() {
        let flags = match removed.is_empty() {
            true => new.clone(),
            false => old.iter().chain(&added).cloned().collect(),
        };

        deltas.push(Delta {
            uid,
            event: ImapMailboxWatchEvent::FlagsAdded { uid, flags: added },
            flags: Some(flags),
        });
    }

    if !removed.is_empty() {
        deltas.push(Delta {
            uid,
            event: ImapMailboxWatchEvent::FlagsRemoved {
                uid,
                flags: removed,
            },
            flags: Some(new),
        });
    }
}

/// Diffs a whole-mailbox snapshot against the known flags, the fallback
/// counterpart of [`qresync_deltas`]: absence is what reports a vanished
/// message, since no untagged VANISHED arrives.
///
/// A snapshot that is not `complete` skipped lines or items it reads, so
/// absence reports nothing and the state keeps the messages it misses.
fn snapshot_deltas(
    known: &BTreeMap<NonZeroU32, Vec<Flag<'static>>>,
    snapshot: BTreeMap<NonZeroU32, Vec<MessageDataItem<'static>>>,
    complete: bool,
) -> Vec<Delta> {
    let mut deltas = Vec::new();

    match complete {
        true => {
            let missing = known.keys().filter(|uid| !snapshot.contains_key(uid));
            deltas.extend(missing.map(|uid| Delta::removed(*uid)));
        }
        false => debug!("incomplete snapshot, removing nothing"),
    }

    for (uid, items) in snapshot {
        let (_, new) = extract_uid_flags(&items);

        match known.get(&uid) {
            None => deltas.push(Delta::added(uid, items, new)),
            Some(old) => flag_deltas(&mut deltas, uid, old, new),
        }
    }

    deltas
}

/// The events a QRESYNC reply reports against the known flags.
///
/// Walks the known UIDs within each vanished range rather than the range
/// itself, whose span the server chose. A message the reply names twice is
/// diffed against what the reply said of it first.
fn qresync_deltas(
    known: &BTreeMap<NonZeroU32, Vec<Flag<'static>>>,
    data: ImapMailboxSelectData,
) -> Vec<Delta> {
    let mut deltas = Vec::new();
    let mut seen: BTreeMap<NonZeroU32, Option<Vec<Flag<'static>>>> = BTreeMap::new();

    for range in data.vanished_earlier {
        for uid in known.range(range).map(|(uid, _)| *uid) {
            if seen.insert(uid, None).is_none() {
                deltas.push(Delta::removed(uid));
            }
        }
    }

    for fetch in data.changed {
        let items = fetch.items.into_inner();

        let (Some(uid), new) = extract_uid_flags(&items) else {
            continue;
        };

        let old = match seen.insert(uid, Some(new.clone())) {
            Some(old) => old,
            None => known.get(&uid).cloned(),
        };

        match old {
            None => deltas.push(Delta::added(uid, items, new)),
            Some(old) => flag_deltas(&mut deltas, uid, &old, new),
        }
    }

    deltas
}

/// Whether a line recovered in part failed on an item the shadow reads:
/// `UID`, `FLAGS` or `MODSEQ`.
fn misses_watched(partial: &ImapFetchPartial) -> bool {
    partial.failed.iter().any(|item| {
        ["UID", "FLAGS", "MODSEQ"]
            .iter()
            .any(|watched| item.name.eq_ignore_ascii_case(watched))
    })
}

/// The sequence numbers of the messages whose `UID`, `FLAGS` or `MODSEQ`
/// did not decode in an EXAMINE, which the shadow does not take.
fn unreadable(partial: &[ImapFetchPartial]) -> BTreeSet<NonZeroU32> {
    partial
        .iter()
        .filter(|partial| misses_watched(partial))
        .map(|partial| partial.seq)
        .collect()
}

/// The messages of a FETCH whose `UID`, `FLAGS` or `MODSEQ` did not
/// decode, which the shadow does not take.
///
/// The FETCH renumbers its messages across an EXPUNGE or a VANISHED,
/// while a line recovered in part keeps the number it carried: such a
/// message is known by its UID when the UID decoded, by that number
/// otherwise.
#[derive(Default)]
struct Unreadable {
    uids: BTreeSet<NonZeroU32>,
    seqs: BTreeSet<NonZeroU32>,
}

impl Unreadable {
    fn of(partial: &[ImapFetchPartial]) -> Self {
        let mut unreadable = Self::default();

        for partial in partial.iter().filter(|partial| misses_watched(partial)) {
            match partial.uid {
                Some(uid) => unreadable.uids.insert(uid),
                None => unreadable.seqs.insert(partial.seq),
            };
        }

        unreadable
    }

    fn is_empty(&self) -> bool {
        self.uids.is_empty() && self.seqs.is_empty()
    }

    fn holds(&self, seq: NonZeroU32, uid: NonZeroU32) -> bool {
        self.seqs.contains(&seq) || self.uids.contains(&uid)
    }
}

/// Extract the UID and flag list from a single FETCH; preserves wire
/// order, drops non-`Flag` variants of [`FlagFetch`].
fn extract_uid_flags(
    items: &[MessageDataItem<'static>],
) -> (Option<NonZeroU32>, Vec<Flag<'static>>) {
    let mut uid = None;
    let mut flags = Vec::new();
    for item in items {
        match item {
            MessageDataItem::Uid(u) => uid = Some(*u),
            MessageDataItem::Flags(fs) => {
                flags = fs
                    .iter()
                    .filter_map(|f| match f {
                        FlagFetch::Flag(flag) => Some(flag.clone()),
                        _ => None,
                    })
                    .collect();
            }
            _ => {}
        }
    }
    (uid, flags)
}

#[cfg(test)]
mod tests {
    use core::{future::Future, pin::pin};

    use alloc::{format, string::String, vec::Vec};

    use imap_codec::imap_types::{core::Tag, response::StatusKind};
    use io_free::{
        buffer::ReadBuffer,
        net::{NetError, NetRead, NetWrite},
        pump::{Pump, PumpState},
        time::{TimeInterrupted, TimeNow},
        vocab,
    };

    use crate::{
        client::ImapClientError,
        coroutine::{ImapTagNext, script::HANDLE},
        send::{ImapCommandFailure, ImapSendError},
        watch::*,
    };

    vocab! {
        WatchTest, WatchTestYield, WatchTestOutput {
            Read(NetRead),
            Write(NetWrite),
            Tag(ImapTagNext),
            Now(TimeNow),
            Sleep(TimeSleep),
            Emit(ImapMailboxWatchEmit),
            Open(ImapMailboxWatchOpen),
        }
    }

    const IO: Io<WatchTest> = Io::new();

    const UID_VALIDITY: u32 = 1700;

    /// One request the watch must ask, and how the host answers it. Tags,
    /// the clock (always at zero), the events and the opening need no
    /// step: the host answers tags `A1`, `A2` and so on, and keeps the
    /// events and the opening in the [`Run`].
    #[derive(Clone, Debug)]
    enum Step<'a> {
        /// The watch writes exactly these bytes in one request.
        Write(&'a str),
        /// The watch reads; the host hands these bytes, none meaning EOF.
        Read(&'a str),
        /// The watch reads; the host fails the read with this error.
        Fail(NetError),
        /// The watch sleeps these seconds; the host lets it.
        Sleep(u64),
        /// The watch sleeps these seconds; the host interrupts it.
        Woken(u64),
    }

    use Step::*;

    /// What a scripted run gave.
    struct Run<T> {
        /// The output, `None` when the script ended first.
        output: Option<T>,
        /// The events the host took.
        events: Vec<ImapMailboxWatchEvent>,
        /// Whether the watch told its mailbox open.
        opened: bool,
        /// The request past the last step, which ended the run.
        next: Option<String>,
    }

    /// Runs `coroutine` against `steps`, dropping it at the first request
    /// past them, or unanswered at its `until`-th event.
    fn run<F: Future>(coroutine: F, steps: &[Step<'_>], until: usize) -> Run<F::Output> {
        let coroutine = pin!(coroutine);
        let buffer = ReadBuffer::new(64 * 1024, 1024 * 1024);
        let mut pump = Pump::<WatchTest, _, _>::new(coroutine, buffer);
        let mut steps = steps.iter();
        let mut tags = 0;
        let mut run = Run {
            output: None,
            events: Vec::new(),
            opened: false,
            next: None,
        };

        loop {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => {
                    run.output = Some(output);
                    break;
                }
            };

            match request {
                WatchTestYield::Tag(()) => {
                    tags += 1;
                    let tag = Tag::try_from(format!("A{tags}")).unwrap();
                    answer.reply(WatchTestOutput::Tag(tag));
                }
                WatchTestYield::Now(()) => {
                    answer.reply(WatchTestOutput::Now(Duration::ZERO));
                }
                WatchTestYield::Emit(event) => {
                    run.events.push(event);

                    if run.events.len() == until {
                        return run;
                    }

                    answer.reply(WatchTestOutput::Emit(()));
                }
                WatchTestYield::Open(()) => {
                    assert!(!run.opened, "opened twice");
                    run.opened = true;
                    answer.reply(WatchTestOutput::Open(()));
                }
                request => {
                    let Some(step) = steps.next() else {
                        run.next = Some(describe(&request));
                        return run;
                    };

                    match (request, step.clone()) {
                        (WatchTestYield::Write((_, bytes)), Write(expected)) => {
                            assert_eq!(escape(&bytes), expected, "unexpected write");
                            answer.reply(WatchTestOutput::Write(Ok(())));
                        }
                        (WatchTestYield::Read((handle, _)), Read(bytes)) => {
                            let spare = answer.spare(handle).expect("read buffer full");
                            spare[..bytes.len()].copy_from_slice(bytes.as_bytes());
                            answer.filled(handle, bytes.len());
                        }
                        (WatchTestYield::Read(_), Fail(err)) => {
                            answer.fail::<NetRead>(err);
                        }
                        (WatchTestYield::Sleep(duration), Sleep(secs)) => {
                            assert_eq!(Duration::from_secs(secs), duration);
                            answer.reply(WatchTestOutput::Sleep(Ok(())));
                        }
                        (WatchTestYield::Sleep(duration), Woken(secs)) => {
                            assert_eq!(Duration::from_secs(secs), duration);
                            answer.reply(WatchTestOutput::Sleep(Err(TimeInterrupted)));
                        }
                        (request, step) => panic!("expected {step:?}, got {}", describe(&request)),
                    }
                }
            }
        }

        drop(pump);

        let left: Vec<_> = steps.collect();
        assert!(left.is_empty(), "steps never asked: {left:?}");

        run
    }

    fn describe(request: &WatchTestYield) -> String {
        match request {
            WatchTestYield::Write((_, bytes)) => escape(bytes),
            WatchTestYield::Read(_) => String::from("Read"),
            WatchTestYield::Tag(()) => String::from("Tag"),
            WatchTestYield::Now(()) => String::from("Now"),
            WatchTestYield::Sleep(duration) => format!("Sleep({})", duration.as_secs()),
            WatchTestYield::Emit(event) => format!("Emit({event:?})"),
            WatchTestYield::Open(()) => String::from("Open"),
        }
    }

    fn escape(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    type Output = Result<Option<ImapIdling>, ImapMailboxWatchError>;

    /// Runs a watch of INBOX against `steps`, from `state`.
    fn watch(
        capability: &[Capability<'static>],
        state: &mut Option<ImapMailboxWatchState>,
        opts: ImapMailboxWatchOptions,
        steps: &[Step<'_>],
    ) -> Run<Output> {
        let watch = imap_mailbox_watch(IO, HANDLE, capability, Mailbox::Inbox, state, opts);
        run(watch, steps, usize::MAX)
    }

    fn uid(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).expect("non-zero")
    }

    /// The EXAMINE reply of a mailbox that has never been recreated.
    fn examined(tag: &str, uid_validity: u32) -> String {
        format!(
            "* 2 EXISTS\r\n\
             * OK [UIDVALIDITY {uid_validity}] uid validity\r\n\
             {tag} OK [READ-ONLY] EXAMINE completed\r\n",
        )
    }

    /// The EXAMINE (CONDSTORE) or (QRESYNC) reply of a mailbox that has
    /// never been recreated.
    fn examined_qresync(tag: &str) -> String {
        format!(
            "* 2 EXISTS\r\n\
             * OK [UIDVALIDITY {UID_VALIDITY}] uid validity\r\n\
             * OK [HIGHESTMODSEQ 50] modseq\r\n\
             {tag} OK [READ-ONLY] EXAMINE completed\r\n",
        )
    }

    /// A `FETCH 1:* (UID FLAGS)` reply, one message per UID and flags
    /// pair.
    fn fetched(tag: &str, messages: &[(u32, &str)]) -> String {
        let mut reply = String::new();

        for (seq, (uid, flags)) in messages.iter().enumerate() {
            reply.push_str(&format!(
                "* {} FETCH (UID {uid} FLAGS ({flags}))\r\n",
                seq + 1
            ));
        }

        reply.push_str(&format!("{tag} OK FETCH completed\r\n"));
        reply
    }

    fn known(
        highest_mod_seq: u64,
        flags: &[(u32, Vec<Flag<'static>>)],
    ) -> Option<ImapMailboxWatchState> {
        let flags = flags.iter().cloned();
        let flags = flags.map(|(n, flags)| (uid(n), flags));

        Some(ImapMailboxWatchState {
            uid_validity: uid(UID_VALIDITY),
            highest_mod_seq,
            flags: flags.collect(),
        })
    }

    fn uids(events: &[ImapMailboxWatchEvent]) -> Vec<(&'static str, u32)> {
        let uids = events.iter().map(|event| match event {
            ImapMailboxWatchEvent::EnvelopeAdded { uid, .. } => ("added", uid.get()),
            ImapMailboxWatchEvent::FlagsAdded { uid, .. } => ("flagged", uid.get()),
            ImapMailboxWatchEvent::FlagsRemoved { uid, .. } => ("unflagged", uid.get()),
            ImapMailboxWatchEvent::EnvelopeRemoved { uid } => ("removed", uid.get()),
        });

        uids.collect()
    }

    const ENABLE: Step = Write("A1 ENABLE CONDSTORE QRESYNC\r\n");

    const ENABLED: Step = Read("* ENABLED QRESYNC\r\nA1 OK enabled\r\n");

    const QRESYNC: &[Capability<'static>] = &[Capability::QResync];

    #[test]
    fn vanished_range_removes_only_shadowed_uids() {
        let known = [2, 5, 9].map(|n| (uid(n), Vec::new())).into();
        let data = ImapMailboxSelectData {
            vanished_earlier: core::iter::once(uid(1)..=NonZeroU32::MAX).collect(),
            ..Default::default()
        };
        let deltas = qresync_deltas(&known, data);

        assert!(deltas.iter().all(|delta| delta.flags.is_none()));

        let events: Vec<_> = deltas.into_iter().map(|delta| delta.event).collect();
        assert_eq!(
            uids(&events),
            [("removed", 2), ("removed", 5), ("removed", 9)]
        );
    }

    #[test]
    fn qresync_capability_enables_it_first() {
        let run = watch(QRESYNC, &mut None, Default::default(), &[]);

        assert_eq!(Some("A1 ENABLE CONDSTORE QRESYNC\r\n"), run.next.as_deref());
    }

    #[test]
    fn missing_qresync_examines_straight_away() {
        let run = watch(&[], &mut None, Default::default(), &[]);

        assert_eq!(Some("A1 EXAMINE INBOX\r\n"), run.next.as_deref());
    }

    #[test]
    fn fallback_diffs_the_whole_mailbox_on_every_wake() {
        let mut state = None;
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(1, ""), (2, "")])),
            Write("A3 IDLE\r\n"),
            Read("+ idling\r\n"),
            Read("* 3 EXISTS\r\n"),
            Write("DONE\r\n"),
            Read("A3 OK IDLE terminated\r\n"),
            Write("A4 EXAMINE INBOX\r\n"),
            Read(&examined("A4", UID_VALIDITY)),
            Write("A5 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A5", &[(2, "\\Seen"), (3, "")])),
        ];
        let run = watch(&[], &mut state, Default::default(), &steps);

        assert_eq!(Some("A6 IDLE\r\n"), run.next.as_deref());

        assert_eq!(
            uids(&run.events),
            [("removed", 1), ("flagged", 2), ("added", 3)]
        );

        let ImapMailboxWatchEvent::FlagsAdded { flags, .. } = &run.events[1] else {
            panic!("expected FlagsAdded, got {:?}", run.events[1]);
        };
        assert_eq!(&vec![Flag::Seen], flags);

        assert_eq!(known(0, &[(2, vec![Flag::Seen]), (3, Vec::new())]), state);
    }

    #[test]
    fn fallback_reports_nothing_when_the_mailbox_is_unchanged() {
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(1, "\\Seen")])),
            Write("A3 IDLE\r\n"),
            Read("+ idling\r\n"),
            Read("* 1 EXISTS\r\n"),
            Write("DONE\r\n"),
            Read("A3 OK IDLE terminated\r\n"),
            Write("A4 EXAMINE INBOX\r\n"),
            Read(&examined("A4", UID_VALIDITY)),
            Write("A5 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A5", &[(1, "\\Seen")])),
        ];
        let run = watch(&[], &mut None, Default::default(), &steps);

        assert_eq!(Some("A6 IDLE\r\n"), run.next.as_deref());
        assert!(run.events.is_empty(), "got {:?}", run.events);
    }

    /// A polling watch never sends IDLE: it asks the host to sleep and
    /// re-reads once it is over, which is what lets a caller watch a server
    /// whose IDLE cannot be trusted.
    #[test]
    fn a_polling_watch_re_reads_instead_of_idling() {
        let opts = ImapMailboxWatchOptions {
            poll: Some(Duration::from_secs(60)),
            ..Default::default()
        };
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(1, "")])),
            Sleep(60),
            Write("A3 EXAMINE INBOX\r\n"),
            Read(&examined("A3", UID_VALIDITY)),
            Write("A4 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A4", &[(1, "\\Seen")])),
        ];
        let run = watch(&[], &mut None, opts, &steps);

        assert_eq!(Some("Sleep(60)"), run.next.as_deref());
        assert_eq!(uids(&run.events), [("flagged", 1)]);

        let ImapMailboxWatchEvent::FlagsAdded { flags, .. } = &run.events[0] else {
            panic!("expected FlagsAdded, got {:?}", run.events[0]);
        };
        assert_eq!(&vec![Flag::Seen], flags);
    }

    #[test]
    fn the_baseline_is_fetched_by_uid() {
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[])),
        ];
        let run = watch(&[], &mut None, Default::default(), &steps);

        assert_eq!(Some("A3 IDLE\r\n"), run.next.as_deref());
        assert!(run.events.is_empty(), "got {:?}", run.events);
    }

    #[test]
    fn the_state_follows_the_baseline() {
        let mut state = None;
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
        ];
        watch(&[], &mut state, Default::default(), &steps);
        assert_eq!(None, state);

        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(1, "\\Seen")])),
        ];
        watch(&[], &mut state, Default::default(), &steps);
        assert_eq!(known(0, &[(1, vec![Flag::Seen])]), state);
    }

    #[test]
    fn a_resumed_fallback_watch_emits_what_changed_meanwhile() {
        let mut state = known(0, &[(1, Vec::new()), (2, Vec::new())]);
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(2, "\\Seen"), (3, "")])),
        ];
        let run = watch(&[], &mut state, Default::default(), &steps);

        assert_eq!(Some("A3 IDLE\r\n"), run.next.as_deref());
        assert_eq!(
            uids(&run.events),
            [("removed", 1), ("flagged", 2), ("added", 3)]
        );
        assert_eq!(known(0, &[(2, vec![Flag::Seen]), (3, Vec::new())]), state);
    }

    #[test]
    fn a_listing_that_skipped_a_line_removes_nothing() {
        let mut state = known(0, &[(1, Vec::new()), (2, Vec::new())]);
        let resynced = "* 1 FETCH (UID 1 FLAGS (\\Seen)\r\n\
            * 2 FETCH (UID 2 FLAGS (\\Seen))\r\n\
            A2 OK FETCH completed\r\n";
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(resynced),
        ];
        let run = watch(&[], &mut state, Default::default(), &steps);

        assert_eq!(uids(&run.events), [("flagged", 2)]);
        assert_eq!(known(0, &[(1, Vec::new()), (2, vec![Flag::Seen])]), state);
    }

    #[test]
    fn a_qresync_reply_that_skipped_a_line_keeps_the_resync_point() {
        let mut state = known(42, &[(1, Vec::new())]);
        let resynced = format!(
            "* 1 EXISTS\r\n\
             * OK [UIDVALIDITY {UID_VALIDITY}] uid validity\r\n\
             * OK [HIGHESTMODSEQ 50] modseq\r\n\
             * 1 FETCH (UID 1 FLAGS (\\Seen) MODSEQ (50)\r\n\
             A2 OK [READ-ONLY] EXAMINE completed\r\n",
        );
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (QRESYNC (1700 42))\r\n"),
            Read(&resynced),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(Some("A3 IDLE\r\n"), run.next.as_deref());
        assert!(run.events.is_empty(), "got {:?}", run.events);
        assert_eq!(known(42, &[(1, Vec::new())]), state);
    }

    #[test]
    fn a_listing_missing_flags_keeps_the_known_ones() {
        let mut state = known(0, &[(1, Vec::new()), (2, vec![Flag::Seen])]);
        let resynced = "* 1 FETCH (UID 1 FLAGS (\\Seen))\r\n\
            * 2 FETCH (UID 2 FLAGS (OIB-Seen-[Gmail]/All Mail))\r\n\
            A2 OK FETCH completed\r\n";
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(resynced),
        ];
        let run = watch(&[], &mut state, Default::default(), &steps);

        assert_eq!(uids(&run.events), [("flagged", 1)]);

        let flags = [(1, vec![Flag::Seen]), (2, vec![Flag::Seen])];
        assert_eq!(known(0, &flags), state);
    }

    #[test]
    fn a_qresync_reply_missing_flags_keeps_the_resync_point() {
        let mut state = known(42, &[(1, vec![Flag::Seen])]);
        let resynced = format!(
            "* 1 EXISTS\r\n\
             * OK [UIDVALIDITY {UID_VALIDITY}] uid validity\r\n\
             * OK [HIGHESTMODSEQ 50] modseq\r\n\
             * 1 FETCH (UID 1 FLAGS (OIB-Seen-[Gmail]/All Mail) MODSEQ (50))\r\n\
             A2 OK [READ-ONLY] EXAMINE completed\r\n",
        );
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (QRESYNC (1700 42))\r\n"),
            Read(&resynced),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert!(run.events.is_empty(), "got {:?}", run.events);
        assert_eq!(known(42, &[(1, vec![Flag::Seen])]), state);
    }

    #[test]
    fn a_resumed_qresync_watch_starts_at_the_resync() {
        let mut state = known(42, &[(1, Vec::new()), (2, Vec::new())]);
        let resynced = format!(
            "* 2 EXISTS\r\n\
             * OK [UIDVALIDITY {UID_VALIDITY}] uid validity\r\n\
             * OK [HIGHESTMODSEQ 50] modseq\r\n\
             * VANISHED (EARLIER) 1\r\n\
             * 2 FETCH (UID 3 FLAGS () MODSEQ (50))\r\n\
             A2 OK [READ-ONLY] EXAMINE completed\r\n",
        );
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (QRESYNC (1700 42))\r\n"),
            Read(&resynced),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(Some("A3 IDLE\r\n"), run.next.as_deref());
        assert_eq!(uids(&run.events), [("removed", 1), ("added", 3)]);
        assert_eq!(known(50, &[(2, Vec::new()), (3, Vec::new())]), state);
    }

    #[test]
    fn data_read_while_an_idle_is_refreshed_wakes_the_watch() {
        let opts = ImapMailboxWatchOptions {
            idle_timeout: Some(Duration::ZERO),
            ..Default::default()
        };
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(1, "")])),
            Write("A3 IDLE\r\n"),
            Read("+ idling\r\n"),
            Write("DONE\r\n"),
            Read("* 2 EXISTS\r\nA3 OK IDLE terminated\r\n"),
            Write("A4 EXAMINE INBOX\r\n"),
            Read(&examined("A4", UID_VALIDITY)),
            Write("A5 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A5", &[(1, ""), (2, "")])),
        ];
        let run = watch(&[], &mut None, opts, &steps);

        assert_eq!(uids(&run.events), [("added", 2)]);
    }

    #[test]
    fn a_keepalive_does_not_wake_the_watch() {
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(1, "")])),
            Write("A3 IDLE\r\n"),
            Read("+ idling\r\n"),
            Read("* OK Still here\r\n"),
        ];
        let run = watch(&[], &mut None, Default::default(), &steps);

        assert_eq!(Some("Read"), run.next.as_deref());
    }

    #[test]
    fn a_recreated_mailbox_ends_the_watch() {
        let mut state = None;
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(1, "")])),
            Write("A3 IDLE\r\n"),
            Read("+ idling\r\n"),
            Read("* 1 EXPUNGE\r\n"),
            Write("DONE\r\n"),
            Read("A3 OK IDLE terminated\r\n"),
            Write("A4 EXAMINE INBOX\r\n"),
            Read(&examined("A4", UID_VALIDITY + 1)),
        ];
        let run = watch(&[], &mut state, Default::default(), &steps);

        let err = run.output.unwrap().unwrap_err();
        let ImapMailboxWatchError::UidValidityChanged { known: was, seen } = err else {
            panic!("expected UidValidityChanged, got {err:?}");
        };
        assert_eq!(UID_VALIDITY, was.get());
        assert_eq!(UID_VALIDITY + 1, seen.get());
        assert_eq!(known(0, &[(1, Vec::new())]), state);
    }

    #[test]
    fn the_watch_opens_once_its_examine_succeeds() {
        let run = watch(&[], &mut None, Default::default(), &[]);
        assert!(!run.opened);

        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
        ];
        let run = watch(&[], &mut None, Default::default(), &steps);

        assert_eq!(
            Some("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            run.next.as_deref()
        );
        assert!(run.opened);
    }

    #[test]
    fn a_qresync_watch_opens_on_its_examine_not_its_enable() {
        let run = watch(QRESYNC, &mut None, Default::default(), &[ENABLE, ENABLED]);
        assert!(!run.opened);

        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_qresync("A2")),
        ];
        let run = watch(QRESYNC, &mut None, Default::default(), &steps);
        assert!(run.opened);
    }

    #[test]
    fn a_resumed_watch_opens_once_its_resync_examine_succeeds() {
        let mut state = known(0, &[(1, Vec::new())]);
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
        ];
        let run = watch(&[], &mut state, Default::default(), &steps);
        assert!(run.opened);

        let mut state = known(42, &[(1, Vec::new())]);
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (QRESYNC (1700 42))\r\n"),
            Read(&examined_qresync("A2")),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);
        assert!(run.opened);
    }

    /// The refusal also reports its response code.
    #[test]
    fn a_refused_examine_never_opens_the_watch() {
        let refused = |tag| format!("{tag} NO [NONEXISTENT] no such mailbox\r\n");
        let (a1, a2) = (refused("A1"), refused("A2"));
        let fallback = [Write("A1 EXAMINE INBOX\r\n"), Read(&a1)];
        let fresh = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&a2),
        ];
        let resumed = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (QRESYNC (1700 42))\r\n"),
            Read(&a2),
        ];

        for (capability, mut state, steps) in [
            (&[][..], None, &fallback[..]),
            (&[][..], known(42, &[(1, Vec::new())]), &fallback[..]),
            (QRESYNC, None, &fresh[..]),
            (QRESYNC, known(42, &[(1, Vec::new())]), &resumed[..]),
        ] {
            let run = watch(capability, &mut state, Default::default(), steps);
            let err = run.output.unwrap().unwrap_err();

            let ImapMailboxWatchError::Examine(ImapCommandError {
                command: "EXAMINE",
                failure: ImapCommandFailure::No(status),
            }) = err
            else {
                panic!("expected Examine(No), got {err:?}");
            };
            assert_eq!(Some(b"NONEXISTENT".to_vec()), status.code_bytes());
            assert!(!run.opened);
        }
    }

    /// The watch fails at its ENABLE step, not at an EXAMINE it never
    /// sent, and the refusal gives its status.
    #[test]
    fn a_refused_enable_fails_the_watch_at_its_enable_step() {
        let steps = [ENABLE, Read("A1 NO [CANNOT] not now\r\n")];
        let run = watch(QRESYNC, &mut None, Default::default(), &steps);
        let err = run.output.unwrap().unwrap_err();

        assert!(matches!(err, ImapMailboxWatchError::Enable(_)), "{err:?}");
        assert_eq!("IMAP ENABLE error", err.to_string());

        let refusal = err.source().expect("the ENABLE error");
        assert_eq!("IMAP ENABLE failed: NO not now", refusal.to_string());
        assert!(!run.opened);

        let err = ImapClientError::from(err);
        assert_eq!(Some(StatusKind::No), err.status().map(|status| status.kind));
        assert!(!err.is_connection_lost(), "{err:?}");
    }

    #[test]
    fn a_recreated_mailbox_never_opens_a_resumed_watch() {
        let mut state = known(0, &[(1, Vec::new())]);
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY + 1)),
        ];
        let run = watch(&[], &mut state, Default::default(), &steps);

        let err = run.output.unwrap().unwrap_err();
        assert!(
            matches!(err, ImapMailboxWatchError::UidValidityChanged { .. }),
            "{err:?}"
        );
        assert!(!run.opened);
    }

    #[test]
    fn an_enable_not_listing_qresync_falls_back_to_the_whole_mailbox() {
        for enabled in [
            "A1 OK ENABLE completed\r\n",
            "* ENABLED CONDSTORE\r\nA1 OK ENABLE completed\r\n",
        ] {
            let steps = [
                ENABLE,
                Read(enabled),
                Write("A2 EXAMINE INBOX\r\n"),
                Read(&examined_qresync("A2")),
                Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
                Read(&fetched("A3", &[(1, "")])),
                Write("A4 IDLE\r\n"),
                Read("+ idling\r\n"),
                Read("* 2 EXISTS\r\n"),
                Write("DONE\r\n"),
                Read("A4 OK IDLE terminated\r\n"),
                Write("A5 EXAMINE INBOX\r\n"),
                Read(&examined_qresync("A5")),
                Write("A6 UID FETCH 1:* (UID FLAGS)\r\n"),
                Read(&fetched("A6", &[(1, ""), (2, "")])),
            ];
            let run = watch(QRESYNC, &mut None, Default::default(), &steps);

            assert_eq!(uids(&run.events), [("added", 2)]);
        }
    }

    #[test]
    fn a_resumed_watch_whose_enable_omits_qresync_re_reads_the_whole_mailbox() {
        let mut state = known(225, &[(1, Vec::new())]);
        let steps = [
            ENABLE,
            Read("A1 OK ENABLE completed\r\n"),
            Write("A2 EXAMINE INBOX\r\n"),
            Read(&examined_qresync("A2")),
            Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A3", &[(1, ""), (12, "")])),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(uids(&run.events), [("added", 12)]);
    }

    /// The host interrupting the wait ends the watch at once, the IDLE
    /// still running and the state kept.
    #[test]
    fn an_interruption_while_idling_ends_the_watch() {
        let mut state = None;
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(1, "")])),
            Write("A3 IDLE\r\n"),
            Read("+ idling\r\n"),
            Fail(NetError::Interrupted),
        ];
        let run = watch(&[], &mut state, Default::default(), &steps);

        let idling = run.output.unwrap().unwrap().expect("idle running");
        assert_eq!("A3", idling.tag.as_ref());
        assert_eq!(known(0, &[(1, Vec::new())]), state);
    }

    /// An interruption in the middle of a command fails the watch, the
    /// stream to close.
    #[test]
    fn an_interruption_mid_command_fails_the_watch() {
        let mut state = None;
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Fail(NetError::Interrupted),
        ];
        let run = watch(&[], &mut state, Default::default(), &steps);

        let err = run.output.unwrap().unwrap_err();
        assert!(
            matches!(
                err,
                ImapMailboxWatchError::Fetch(ImapMessageFetchError::Command(ImapCommandError {
                    command: "FETCH",
                    failure: ImapCommandFailure::Send(ImapSendError::Net(NetError::Interrupted))
                }))
            ),
            "{err:?}"
        );
        assert!(run.opened);
        assert_eq!(None, state);
    }

    /// The host interrupting the sleep of a polling watch ends it.
    #[test]
    fn an_interrupted_polling_sleep_ends_the_watch() {
        let opts = ImapMailboxWatchOptions {
            poll: Some(Duration::from_secs(60)),
            ..Default::default()
        };
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(1, "")])),
            Woken(60),
        ];
        let run = watch(&[], &mut None, opts, &steps);

        assert!(run.output.unwrap().unwrap().is_none());
    }

    /// A timeout with nothing said re-issues the IDLE.
    #[test]
    fn a_quiet_timeout_idles_again() {
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[])),
            Write("A3 IDLE\r\n"),
            Read("+ idling\r\n"),
            Fail(NetError::TimedOut),
            Write("DONE\r\n"),
            Read("A3 OK IDLE terminated\r\n"),
        ];
        let run = watch(&[], &mut None, Default::default(), &steps);

        assert_eq!(Some("A4 IDLE\r\n"), run.next.as_deref());
        assert!(run.events.is_empty(), "got {:?}", run.events);
    }

    /// Data riding with the continuation request of IDLE wakes the watch
    /// at once: the server has nothing more to send until DONE, so the
    /// watch must not ask for another read first.
    #[test]
    fn data_with_the_continuation_request_wakes_at_once() {
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(1, "")])),
            Write("A3 IDLE\r\n"),
            Read("+ idling\r\n* 2 EXISTS\r\n"),
        ];
        let run = watch(&[], &mut None, Default::default(), &steps);

        assert_eq!(Some("DONE\r\n"), run.next.as_deref());
    }

    /// The same through a layer whose buffer starts smaller than the read:
    /// the watch must take the EXISTS without a read the server would never
    /// answer.
    #[test]
    fn data_with_the_continuation_request_wakes_at_once_through_a_layer() {
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(1, "")])),
            Write("A3 IDLE\r\n"),
            Read("+ idling\r\n* 2 EXISTS\r\n"),
        ];
        let mut state = None;
        let opts = ImapMailboxWatchOptions::default();
        let watch = imap_mailbox_watch(IO, HANDLE, &[], Mailbox::Inbox, &mut state, opts);
        let run = run(relay(watch, 16), &steps, usize::MAX);

        assert_eq!(Some("DONE\r\n"), run.next.as_deref());
    }

    /// A layer passing every request of `inner` down, over a buffer of its
    /// own starting at `capacity`.
    async fn relay<F: Future>(inner: F, capacity: usize) -> F::Output {
        let inner = pin!(inner);
        let buffer = ReadBuffer::new(capacity, 1024 * 1024);
        let mut pump = Pump::<WatchTest, _, _>::new(inner, buffer);

        loop {
            match pump.resume() {
                PumpState::Yielded { request, answer } => request.forward(IO, answer).await,
                PumpState::Complete(output) => break output,
            }
        }
    }

    /// The state accounts for exactly the events handed over: a watch
    /// dropped before the host took its second event emits it again once
    /// resumed.
    #[test]
    fn a_dropped_watch_keeps_what_it_handed_over() {
        let mut state = known(0, &[(1, Vec::new())]);
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(1, "\\Seen"), (2, "")])),
        ];
        let opts = ImapMailboxWatchOptions::default();
        let coroutine = imap_mailbox_watch(IO, HANDLE, &[], Mailbox::Inbox, &mut state, opts);
        let run = run(coroutine, &steps, 2);

        assert_eq!(uids(&run.events), [("flagged", 1), ("added", 2)]);
        assert_eq!(known(0, &[(1, vec![Flag::Seen])]), state);

        let run = watch(&[], &mut state, Default::default(), &steps);
        assert_eq!(uids(&run.events), [("added", 2)]);
    }

    /// A message whose flags changed both ways keeps the first change when
    /// the watch is dropped between the two, and ends with the flags read.
    #[test]
    fn a_watch_dropped_between_two_flag_changes_keeps_the_first() {
        let mut state = known(0, &[(1, vec![Flag::Seen])]);
        let steps = [
            Write("A1 EXAMINE INBOX\r\n"),
            Read(&examined("A1", UID_VALIDITY)),
            Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A2", &[(1, "\\Flagged \\Draft")])),
        ];
        let opts = ImapMailboxWatchOptions::default();
        let coroutine = imap_mailbox_watch(IO, HANDLE, &[], Mailbox::Inbox, &mut state, opts);
        let run = run(coroutine, &steps, 2);

        assert_eq!(uids(&run.events), [("flagged", 1), ("unflagged", 1)]);

        let flags = vec![Flag::Seen, Flag::Flagged, Flag::Draft];
        assert_eq!(known(0, &[(1, flags)]), state);

        let run = watch(&[], &mut state, Default::default(), &steps);
        assert_eq!(uids(&run.events), [("unflagged", 1)]);

        let flags = vec![Flag::Flagged, Flag::Draft];
        assert_eq!(known(0, &[(1, flags)]), state);
    }

    /// The EXAMINE (CONDSTORE) reply of a mailbox announcing `code`.
    fn examined_with(tag: &str, code: &str) -> String {
        format!(
            "* 1 EXISTS\r\n\
             * OK [UIDVALIDITY {UID_VALIDITY}] uid validity\r\n\
             * OK [{code}] modseq\r\n\
             {tag} OK [READ-ONLY] EXAMINE completed\r\n",
        )
    }

    /// A mailbox never written answers `HIGHESTMODSEQ 0`: the watch reads
    /// the whole mailbox until the server names a resync point, then
    /// resyncs from it.
    #[test]
    fn a_mailbox_at_modseq_zero_is_re_read_until_it_names_a_resync_point() {
        let mut state = None;
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_with("A2", "HIGHESTMODSEQ 0")),
            Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A3", &[])),
            Write("A4 IDLE\r\n"),
            Read("+ idling\r\n"),
            Read("* 1 EXISTS\r\n"),
            Write("DONE\r\n"),
            Read("A4 OK IDLE terminated\r\n"),
            Write("A5 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_with("A5", "HIGHESTMODSEQ 7")),
            Write("A6 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A6", &[(1, "")])),
            Write("A7 IDLE\r\n"),
            Read("+ idling\r\n"),
            Read("* 2 EXISTS\r\n"),
            Write("DONE\r\n"),
            Read("A7 OK IDLE terminated\r\n"),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(
            Some("A8 EXAMINE INBOX (QRESYNC (1700 7))\r\n"),
            run.next.as_deref()
        );
        assert_eq!(uids(&run.events), [("added", 1)]);
        assert_eq!(known(7, &[(1, Vec::new())]), state);
    }

    /// The first QRESYNC after the resync point was adopted may report
    /// again a change the re-read already saw: it agrees with the known
    /// flags, so nothing is emitted twice.
    #[test]
    fn a_change_the_re_read_saw_is_not_emitted_again_by_the_first_qresync() {
        let mut state = None;
        let resynced = format!(
            "* 1 EXISTS\r\n\
             * OK [UIDVALIDITY {UID_VALIDITY}] uid validity\r\n\
             * OK [HIGHESTMODSEQ 8] modseq\r\n\
             * 1 FETCH (UID 1 FLAGS () MODSEQ (8))\r\n\
             A8 OK [READ-ONLY] EXAMINE completed\r\n",
        );
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_with("A2", "HIGHESTMODSEQ 0")),
            Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A3", &[])),
            Write("A4 IDLE\r\n"),
            Read("+ idling\r\n"),
            Read("* 1 EXISTS\r\n"),
            Write("DONE\r\n"),
            Read("A4 OK IDLE terminated\r\n"),
            Write("A5 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_with("A5", "HIGHESTMODSEQ 7")),
            Write("A6 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A6", &[(1, "")])),
            Write("A7 IDLE\r\n"),
            Read("+ idling\r\n"),
            Read("* 1 FETCH (FLAGS ())\r\n"),
            Write("DONE\r\n"),
            Read("A7 OK IDLE terminated\r\n"),
            Write("A8 EXAMINE INBOX (QRESYNC (1700 7))\r\n"),
            Read(&resynced),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(Some("A9 IDLE\r\n"), run.next.as_deref());
        assert_eq!(uids(&run.events), [("added", 1)]);
        assert_eq!(known(8, &[(1, Vec::new())]), state);
    }

    /// A server renumbering its messages inside the reply of the whole
    /// re-read without sending the EXPUNGE or VANISHED that would say so
    /// puts two messages under one number: the re-read removes nothing
    /// and adopts no resync point.
    #[test]
    fn a_re_read_merging_two_messages_under_one_number_adopts_nothing() {
        let mut state = known(0, &[(5, Vec::new()), (6, Vec::new())]);
        let reread = "* 1 FETCH (UID 5 FLAGS ())\r\n\
            * 2 FETCH (UID 6 FLAGS ())\r\n\
            * 2 FETCH (UID 7 FLAGS ())\r\n\
            A3 OK FETCH completed\r\n";
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_with("A2", "HIGHESTMODSEQ 9")),
            Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(reread),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(Some("A4 IDLE\r\n"), run.next.as_deref());
        assert!(run.events.is_empty(), "got {:?}", run.events);
        assert_eq!(known(0, &[(5, Vec::new()), (6, Vec::new())]), state);
    }

    /// A VANISHED the server sends inside the reply of the whole re-read
    /// renumbers the messages read before it: the re-read reports the
    /// message gone and the one arrived, and adopts its resync point.
    #[test]
    fn a_re_read_across_a_vanished_reports_each_message_once() {
        let mut state = known(0, &[(5, Vec::new()), (6, Vec::new())]);
        let reread = "* 1 FETCH (UID 5 FLAGS ())\r\n\
            * 2 FETCH (UID 6 FLAGS ())\r\n\
            * VANISHED 5\r\n\
            * 2 FETCH (UID 7 FLAGS ())\r\n\
            A3 OK FETCH completed\r\n";
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_with("A2", "HIGHESTMODSEQ 9")),
            Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(reread),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(Some("A4 IDLE\r\n"), run.next.as_deref());
        let mut events = uids(&run.events);
        events.sort();
        assert_eq!(events, [("added", 7), ("removed", 5)]);
        assert_eq!(known(9, &[(6, Vec::new()), (7, Vec::new())]), state);
    }

    /// A VANISHED naming a UID the mailbox did not hold leaves the FETCH
    /// unable to place its lines: the re-read removes nothing and adopts
    /// no resync point.
    #[test]
    fn a_re_read_across_a_vanished_of_a_uid_not_held_adopts_nothing() {
        let mut state = known(0, &[(5, Vec::new()), (6, Vec::new())]);
        let reread = "* 1 FETCH (UID 5 FLAGS ())\r\n\
            * VANISHED 3\r\n\
            * 2 FETCH (UID 6 FLAGS ())\r\n\
            * 3 FETCH (UID 7 FLAGS ())\r\n\
            A3 OK FETCH completed\r\n";
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_with("A2", "HIGHESTMODSEQ 9")),
            Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(reread),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(Some("A4 IDLE\r\n"), run.next.as_deref());
        assert_eq!(uids(&run.events), [("added", 7)]);
        assert_eq!(
            known(0, &[(5, Vec::new()), (6, Vec::new()), (7, Vec::new())]),
            state
        );
    }

    /// A line naming two UIDs has no message to go under: the re-read
    /// leaves it out, removes nothing and adopts no resync point.
    #[test]
    fn a_re_read_with_a_line_naming_two_uids_adopts_nothing() {
        let mut state = known(0, &[(5, Vec::new()), (6, Vec::new())]);
        let reread = "* 1 FETCH (UID 5 FLAGS () UID 7)\r\n\
            * 2 FETCH (UID 6 FLAGS ())\r\n\
            A3 OK FETCH completed\r\n";
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_with("A2", "HIGHESTMODSEQ 9")),
            Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(reread),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(Some("A4 IDLE\r\n"), run.next.as_deref());
        assert!(run.events.is_empty(), "got {:?}", run.events);
        assert_eq!(known(0, &[(5, Vec::new()), (6, Vec::new())]), state);
    }

    /// A line recovered in part keeps the number it carried while a
    /// VANISHED renumbers the others: the re-read leaves out the message
    /// of that line by its UID, never the one now under its number.
    #[test]
    fn an_unreadable_line_before_a_vanished_leaves_out_its_own_message() {
        let mut state = known(0, &[(5, Vec::new()), (6, Vec::new())]);
        let reread = "* 1 FETCH (UID 5 FLAGS ())\r\n\
            * 2 FETCH (UID 6 FLAGS (OIB-Seen-[Gmail]/All Mail))\r\n\
            * VANISHED 5\r\n\
            * 2 FETCH (UID 7 FLAGS ())\r\n\
            A3 OK FETCH completed\r\n";
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_with("A2", "HIGHESTMODSEQ 9")),
            Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(reread),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(Some("A4 IDLE\r\n"), run.next.as_deref());
        assert_eq!(uids(&run.events), [("added", 7)]);
        assert_eq!(
            known(0, &[(5, Vec::new()), (6, Vec::new()), (7, Vec::new())]),
            state
        );
    }

    /// A server that named a resync point and then answers a QRESYNC with
    /// `NOMODSEQ` keeps none any more: the watch drops its point and
    /// re-reads the mailbox it just examined.
    #[test]
    fn a_qresync_answered_nomodseq_drops_the_resync_point() {
        let mut state = known(7, &[(1, Vec::new())]);
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (QRESYNC (1700 7))\r\n"),
            Read(&examined_with("A2", "NOMODSEQ")),
            Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A3", &[(1, ""), (2, "")])),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(Some("A4 IDLE\r\n"), run.next.as_deref());
        assert_eq!(uids(&run.events), [("added", 2)]);
        assert_eq!(known(0, &[(1, Vec::new()), (2, Vec::new())]), state);
    }

    /// A mailbox keeping no modification sequences answers `NOMODSEQ`:
    /// the watch reads the whole mailbox on every wake.
    #[test]
    fn a_mailbox_without_modseq_is_re_read_on_every_wake() {
        let mut state = None;
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_with("A2", "NOMODSEQ")),
            Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A3", &[(1, "")])),
            Write("A4 IDLE\r\n"),
            Read("+ idling\r\n"),
            Read("* 2 EXISTS\r\n"),
            Write("DONE\r\n"),
            Read("A4 OK IDLE terminated\r\n"),
            Write("A5 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_with("A5", "NOMODSEQ")),
            Write("A6 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A6", &[(1, ""), (2, "")])),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(Some("A7 IDLE\r\n"), run.next.as_deref());
        assert_eq!(uids(&run.events), [("added", 2)]);
        assert_eq!(known(0, &[(1, Vec::new()), (2, Vec::new())]), state);
    }

    /// A state with no resync point resumed on a QRESYNC session re-reads
    /// the whole mailbox: QRESYNC has no point to start from.
    #[test]
    fn a_resumed_state_without_a_resync_point_re_reads_the_whole_mailbox() {
        let mut state = known(0, &[(1, Vec::new())]);
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_with("A2", "HIGHESTMODSEQ 9")),
            Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(&fetched("A3", &[(2, "")])),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(Some("A4 IDLE\r\n"), run.next.as_deref());
        assert_eq!(uids(&run.events), [("removed", 1), ("added", 2)]);
        assert_eq!(known(9, &[(2, Vec::new())]), state);
    }

    /// A whole re-read that skipped a line adopts no resync point, so the
    /// next resync reads the whole mailbox again.
    #[test]
    fn an_incomplete_re_read_adopts_no_resync_point() {
        let mut state = known(0, &[(1, Vec::new())]);
        let reread = "* 1 FETCH (UID 1 FLAGS (\\Seen))\r\n\
            * 2 FETCH (UID 2 FLAGS (OIB-Seen-[Gmail]/All Mail))\r\n\
            A3 OK FETCH completed\r\n";
        let steps = [
            ENABLE,
            ENABLED,
            Write("A2 EXAMINE INBOX (CONDSTORE)\r\n"),
            Read(&examined_with("A2", "HIGHESTMODSEQ 9")),
            Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
            Read(reread),
        ];
        let run = watch(QRESYNC, &mut state, Default::default(), &steps);

        assert_eq!(Some("A4 IDLE\r\n"), run.next.as_deref());
        assert_eq!(uids(&run.events), [("flagged", 1)]);
        assert_eq!(known(0, &[(1, vec![Flag::Seen])]), state);
    }
}
