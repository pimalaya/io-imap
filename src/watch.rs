//! # Mailbox watch
//!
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
//! Both paths re-EXAMINE before resyncing. A mailbox recreated meanwhile
//! (its UIDVALIDITY changed) is read again whole: every known message is
//! handed over as removed, every message read as added, and the watch
//! goes on keyed on the new UIDVALIDITY.
//!
//! What the watch knows of its mailbox lives with the caller, lent to
//! [`imap_mailbox_watch`] and kept up to date as each batch is handed
//! over, so it outlives the watch however it ends (an error, a lost
//! connection, the coroutine dropped). A new watch lent it resumes from
//! there: it starts at the resync, so what changed meanwhile is emitted.
//!
//! Beside the reads, writes and tags of every command, the watch asks the
//! host's clock ([`TimeNow`](io_time::TimeNow) for the IDLE refresh,
//! [`TimeSleep`] between two re-reads of a polling watch). It emits io-free
//! events, never suspended by them: once that its mailbox is open
//! ([`ImapMailboxWatchEvent::Opened`]), which tells an established watch
//! from one its EXAMINE is about to end, then each batch of changes
//! ([`ImapMailboxWatchEvent::Changes`]). The caller maps each to the event
//! it emits, so that an application running a watch of a higher level
//! (io-pim's) declares that level's events only.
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
//!     convert,
//!     io::{ErrorKind, Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//!     sync::atomic::{AtomicBool, Ordering},
//!     thread,
//!     time::Instant,
//! };
//!
//! use io_free::{
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//!     vocab,
//! };
//! use io_imap::{
//!     rfc2177::idle::imap_idle_done,
//!     types::response::Capability,
//!     watch::{ImapMailboxWatchEvent, imap_mailbox_watch},
//! };
//! use io_net::{
//!     NetAnswer, NetError, NetRead, NetReadParams, NetWrite, NetWriteParams,
//! };
//! use io_time::{TimeInterrupted, TimeNow, TimeSleep};
//!
//! vocab! {
//!     App, AppYield, AppOutput {
//!         Read(NetRead),
//!         Write(NetWrite),
//!         Random(io_random::RandomBytes),
//!         Now(TimeNow),
//!         Sleep(TimeSleep),
//!     }
//!     events: ImapMailboxWatchEvent
//! }
//!
//! static STOP: AtomicBool = AtomicBool::new(false);
//!
//! fn main() {
//!     let mut stream = TcpStream::connect("localhost:143").unwrap();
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
//!         let emit = convert::identity;
//!         let watch = imap_mailbox_watch(
//!             io, handle, caps, mailbox, &mut state, opts, emit,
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
//!         let printed = |event| println!("{event:?}");
//!         let (request, mut answer) = match pump.resume_with(printed) {
//!             PumpState::Yielded { request, answer } => (request, answer),
//!             PumpState::Complete(output) => break output,
//!         };
//!
//!         match request {
//!             AppYield::Random(len) => {
//!                 let mut bytes = vec![0; len];
//!                 getrandom::fill(&mut bytes).unwrap();
//!                 answer.reply(AppOutput::Random(Ok(bytes)));
//!             }
//!             AppYield::Write(NetWriteParams { bytes, .. }) => {
//!                 stream.write_all(&bytes).unwrap();
//!                 answer.reply(AppOutput::Write(Ok(())));
//!             }
//!             AppYield::Read(_) if STOP.swap(false, Ordering::SeqCst) => {
//!                 answer.fail::<NetRead>(NetError::Interrupted);
//!             }
//!             AppYield::Read(NetReadParams { handle, timeout }) => {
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
//!         }
//!     };
//!
//!     println!("resume from {:?}", output.unwrap());
//! }
//! ```

use core::{
    error::Error,
    fmt,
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
    buffer::Handle,
    io::Io,
    vocab::{Emits, Yields},
};
use io_time::{TimeAsk, TimeSleep};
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

/// Failure causes during the mailbox watch flow.
#[derive(Debug)]
pub enum ImapMailboxWatchError {
    /// The EXAMINE response carried no UIDVALIDITY, so deltas cannot be
    /// keyed safely.
    MissingUidValidity,
    /// The initial or QRESYNC EXAMINE failed.
    Examine(ImapCommandError),
    /// The baseline FETCH failed.
    Fetch(ImapMessageFetchError),
    /// The IDLE wake-loop failed.
    Idle(ImapIdleError),
    /// The ENABLE QRESYNC round failed.
    Enable(ImapCommandError),
}

impl ImapMailboxWatchError {
    /// The status of the NO or BAD that refused a command of the watch.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Examine(err) => err.status(),
            Self::Fetch(err) => err.status(),
            Self::Idle(err) => err.status(),
            Self::Enable(err) => err.status(),
            Self::MissingUidValidity => None,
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
            Self::MissingUidValidity => false,
        }
    }
}

impl fmt::Display for ImapMailboxWatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingUidValidity => {
                f.write_str("IMAP server did not return UIDVALIDITY in EXAMINE response")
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
            Self::MissingUidValidity => None,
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

/// What a watch asks: an IDLE's, and a sleep for polling.
pub trait ImapMailboxWatchIo: ImapIdleIo + Yields<TimeSleep> {}

impl<V> ImapMailboxWatchIo for V where V: ImapIdleIo + Yields<TimeSleep> {}

/// What a watch emitting its own events asks: the vocabulary of
/// [`ImapWatchRun`](crate::client::ImapWatchRun), whose app declares an
/// events module taking [`ImapMailboxWatchEvent`].
pub trait ImapMailboxWatchEmitIo: ImapMailboxWatchIo + Emits<ImapMailboxWatchEvent> {}

impl<V> ImapMailboxWatchEmitIo for V where V: ImapMailboxWatchIo + Emits<ImapMailboxWatchEvent> {}

/// What a watch hands over, mapped by its caller to the event it emits.
#[derive(Clone, Debug)]
pub enum ImapMailboxWatchEvent {
    /// The watch opened its mailbox: its first EXAMINE succeeded and
    /// passed the watch's checks. Emitted once.
    Opened,
    /// What one resync found, in order, applied to the state once emitted.
    Changes(Vec<ImapMailboxWatchChange>),
}

/// UID-keyed mailbox change found by the watcher.
///
/// `FlagsAdded`/`FlagsRemoved` are pre-diffed against the internal
/// shadow; each `flags` vector lists only the changed flags.
#[derive(Clone, Debug)]
pub enum ImapMailboxWatchChange {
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

/// Watches `mailbox` until the host interrupts its wait, emitting what
/// `emit` makes of each [`ImapMailboxWatchEvent`].
///
/// The path follows `capability`: QRESYNC when the server advertises it
/// and its ENABLED lists it, the whole-mailbox fallback otherwise.
///
/// `state` is what the watch knows of its mailbox. Given `None`, the watch
/// takes a baseline and sets it, emitting no change; given the state a
/// previous watch of the same mailbox left, it starts at the resync
/// instead and emits what changed since, the whole mailbox read again
/// when it was recreated meanwhile. Each batch is applied to it once
/// emitted, with no suspension between the two, so however the watch
/// ends, `state` accounts for every change handed over, ready to resume
/// from.
///
/// Returns the IDLE still running when the host interrupted it, nothing
/// when it interrupted the sleep of a polling watch.
pub async fn imap_mailbox_watch<V, E>(
    io: Io<V>,
    handle: Handle,
    capability: &[Capability<'_>],
    mailbox: Mailbox<'_>,
    state: &mut Option<ImapMailboxWatchState>,
    opts: ImapMailboxWatchOptions,
    emit: fn(ImapMailboxWatchEvent) -> E,
) -> Result<Option<ImapIdling>, ImapMailboxWatchError>
where
    V: ImapMailboxWatchIo + Emits<E>,
{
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
        emit,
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
struct Watch<'m, E> {
    handle: Handle,
    mailbox: Mailbox<'m>,
    qresync: bool,
    opened: bool,
    emit: fn(ImapMailboxWatchEvent) -> E,
}

impl<E> Watch<'_, E> {
    /// Examines the mailbox and reads every UID and flags.
    async fn baseline<V: ImapMailboxWatchIo + Emits<E>>(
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
    async fn resync<V: ImapMailboxWatchIo + Emits<E>>(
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
        self.open(io).await;

        if let Some(seen) = recreated(known, &examined.data) {
            let named = examined.data.highest_mod_seq;
            return self.rebase(io, known, seen, named).await;
        }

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
        self.hand_over(io, known, deltas).await;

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
    async fn reread<V: ImapMailboxWatchIo + Emits<E>>(
        &mut self,
        io: Io<V>,
        known: &mut ImapMailboxWatchState,
    ) -> Result<(), ImapMailboxWatchError> {
        let parameters = match self.qresync {
            true => vec![SelectParameter::CondStore],
            false => Vec::new(),
        };

        let examined = self.examine(io, parameters).await?;
        self.open(io).await;

        let named = examined.data.highest_mod_seq;

        match recreated(known, &examined.data) {
            Some(seen) => self.rebase(io, known, seen, named).await,
            None => self.read_whole(io, known, named).await,
        }
    }

    /// Reads a mailbox recreated since `known` was taken: every known
    /// message is handed over as removed and every message read as added,
    /// in one batch, after which `known` is keyed on `uid_validity`.
    async fn rebase<V: ImapMailboxWatchIo + Emits<E>>(
        &mut self,
        io: Io<V>,
        known: &mut ImapMailboxWatchState,
        uid_validity: NonZeroU32,
        named: Option<u64>,
    ) -> Result<(), ImapMailboxWatchError> {
        debug!("mailbox recreated, reading it again");
        trace!("uid_validity: {} → {uid_validity}", known.uid_validity);

        let (snapshot, complete) = self.snapshot(io).await?;
        let mut deltas: Vec<_> = known.flags.keys().map(|uid| Delta::removed(*uid)).collect();
        deltas.extend(snapshot_deltas(&BTreeMap::new(), snapshot, complete));
        self.hand_over(io, known, deltas).await;

        known.uid_validity = uid_validity;
        known.highest_mod_seq = 0;
        self.adopt(known, named, complete);

        Ok(())
    }

    /// Reads every UID and flags of the examined mailbox and hands over
    /// what differs from `known`, taking `named` as the resync point on the
    /// QRESYNC path once the read was complete.
    async fn read_whole<V: ImapMailboxWatchIo + Emits<E>>(
        &mut self,
        io: Io<V>,
        known: &mut ImapMailboxWatchState,
        named: Option<u64>,
    ) -> Result<(), ImapMailboxWatchError> {
        let (snapshot, complete) = self.snapshot(io).await?;
        let deltas = snapshot_deltas(&known.flags, snapshot, complete);
        self.hand_over(io, known, deltas).await;
        self.adopt(known, named, complete);

        Ok(())
    }

    /// Reads every UID and flags of the examined mailbox, and whether the
    /// read was complete.
    ///
    /// The FETCH places the lines of a reply carrying an EXPUNGE or a
    /// VANISHED by the numbers once the reply ended; a line it cannot
    /// place comes back skipped, and the read then counts as incomplete.
    async fn snapshot<V: ImapMailboxWatchIo + Emits<E>>(
        &self,
        io: Io<V>,
    ) -> Result<(Snapshot, bool), ImapMailboxWatchError> {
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
        Ok((snapshot, complete))
    }

    /// Takes `named` as the resync point on the QRESYNC path, once a
    /// re-read was complete.
    fn adopt(&self, known: &mut ImapMailboxWatchState, named: Option<u64>, complete: bool) {
        match (self.qresync, named) {
            (true, Some(modseq)) if complete => {
                debug!("adopted the resync point the server named");
                trace!("highest_mod_seq: {modseq}");
                known.highest_mod_seq = modseq;
            }
            (true, Some(_)) => debug!("incomplete re-read, no resync point yet"),
            _ => {}
        }
    }

    /// Emits every change in one batch, then applies it to `known`, with
    /// no suspension between the two: the state accounts for exactly what
    /// was handed over.
    async fn hand_over<V: ImapMailboxWatchIo + Emits<E>>(
        &self,
        io: Io<V>,
        known: &mut ImapMailboxWatchState,
        deltas: Vec<Delta>,
    ) {
        if deltas.is_empty() {
            return;
        }

        let changes = deltas.iter().map(|delta| delta.event.clone()).collect();
        io.emit((self.emit)(ImapMailboxWatchEvent::Changes(changes)))
            .await;

        for Delta { uid, flags, .. } in deltas {
            match flags {
                Some(flags) => known.flags.insert(uid, flags),
                None => known.flags.remove(&uid),
            };
        }
    }

    /// Examines the mailbox with `parameters`.
    async fn examine<V: ImapMailboxWatchIo + Emits<E>>(
        &self,
        io: Io<V>,
        parameters: Vec<SelectParameter>,
    ) -> Result<ImapCommandOutput<ImapMailboxSelectData>, ImapMailboxWatchError> {
        let opts = ImapMailboxExamineOptions { parameters };
        let examined = imap_mailbox_examine(io, self.handle, self.mailbox.clone(), opts).await;

        examined.map_err(ImapMailboxWatchError::Examine)
    }

    /// Tells the host the mailbox is open, the first time.
    async fn open<V: ImapMailboxWatchIo + Emits<E>>(&mut self, io: Io<V>) {
        if !self.opened {
            self.opened = true;
            io.emit((self.emit)(ImapMailboxWatchEvent::Opened)).await;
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

/// Every message read by a whole re-read, by UID.
type Snapshot = BTreeMap<NonZeroU32, Vec<MessageDataItem<'static>>>;

/// A change, and the flags its message has once the event is handed over,
/// `None` when it left the mailbox.
struct Delta {
    uid: NonZeroU32,
    event: ImapMailboxWatchChange,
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
            event: ImapMailboxWatchChange::EnvelopeAdded { uid, items },
            flags: Some(flags),
        }
    }

    fn removed(uid: NonZeroU32) -> Self {
        Self {
            uid,
            event: ImapMailboxWatchChange::EnvelopeRemoved { uid },
            flags: None,
        }
    }
}

/// The UIDVALIDITY the server announced when it differs from the one
/// `known` is keyed on: the mailbox was recreated meanwhile.
fn recreated(known: &ImapMailboxWatchState, data: &ImapMailboxSelectData) -> Option<NonZeroU32> {
    data.uid_validity.filter(|seen| *seen != known.uid_validity)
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
            event: ImapMailboxWatchChange::FlagsAdded { uid, flags: added },
            flags: Some(flags),
        });
    }

    if !removed.is_empty() {
        deltas.push(Delta {
            uid,
            event: ImapMailboxWatchChange::FlagsRemoved {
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
    use core::num::NonZeroU32;

    use alloc::vec::Vec;

    use crate::{rfc3501::select::ImapMailboxSelectData, watch::*};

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

    fn uid(n: u32) -> NonZeroU32 {
        NonZeroU32::new(n).expect("non-zero")
    }

    fn uids(events: &[ImapMailboxWatchChange]) -> Vec<(&'static str, u32)> {
        let uids = events.iter().map(|event| match event {
            ImapMailboxWatchChange::EnvelopeAdded { uid, .. } => ("added", uid.get()),
            ImapMailboxWatchChange::FlagsAdded { uid, .. } => ("flagged", uid.get()),
            ImapMailboxWatchChange::FlagsRemoved { uid, .. } => ("unflagged", uid.get()),
            ImapMailboxWatchChange::EnvelopeRemoved { uid } => ("removed", uid.get()),
        });

        uids.collect()
    }
}
