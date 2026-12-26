//! # Mailbox watch
//!
//! The watcher selects, resyncs, idles or polls on a scripted host of its
//! own and emits what changed. No network connection is made.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

use core::{convert, error::Error, future::Future, num::NonZeroU32, pin::pin, time::Duration};

use alloc::{
    format,
    string::{String, ToString},
    vec,
    vec::Vec,
};

use io_free::{
    buffer::ReadBuffer,
    io::Io,
    pump::{Pump, PumpState},
    vocab,
};
use io_imap::{
    client::error::ImapClientError,
    coroutine::IMAP_TAG_LEN,
    rfc2177::idle::ImapIdling,
    rfc3501::fetch::ImapMessageFetchError,
    send::{ImapCommandError, ImapCommandFailure, ImapSendError},
    types::{
        flag::Flag,
        mailbox::Mailbox,
        response::{Capability, StatusKind},
    },
    watch::*,
};
use io_net::{NetAnswer, NetError, NetRead, NetReadParams, NetWrite, NetWriteParams};
use io_random::RandomBytes;
use io_time::{TimeInterrupted, TimeNow, TimeSleep};

use crate::scripted::HANDLE;

const IO: Io<WatchTest> = Io::new();

const UID_VALIDITY: u32 = 1700;

const ENABLE: Step = Write("A1 ENABLE CONDSTORE QRESYNC\r\n");

const ENABLED: Step = Read("* ENABLED QRESYNC\r\nA1 OK enabled\r\n");

const QRESYNC: &[Capability<'static>] = &[Capability::QResync];

const INBOX: Mailbox<'static> = Mailbox::Inbox;

/// The watch emitting its own events.
const SAME: fn(ImapMailboxWatchEvent) -> ImapMailboxWatchEvent = convert::identity;

vocab! {
    WatchTest, WatchTestYield, WatchTestOutput {
        Read(NetRead),
        Write(NetWrite),
        Random(RandomBytes),
        Now(TimeNow),
        Sleep(TimeSleep),
    }
    events: ImapMailboxWatchEvent
}

/// One request the watch must ask, and how the host answers it. Tags and
/// the clock (always at zero) need no step: the host draws tags `A1`,
/// `A2` and so on. The events are kept in the [`Run`].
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
    /// The changes the host was handed, batches flattened.
    events: Vec<ImapMailboxWatchChange>,
    /// How many batches of changes the host was handed.
    batches: usize,
    /// Whether the watch told its mailbox open.
    opened: bool,
    /// The request past the last step, which ended the run.
    next: Option<String>,
}

impl<T> Run<T> {
    fn listen(&mut self, event: ImapMailboxWatchEvent) {
        match event {
            ImapMailboxWatchEvent::Opened => {
                assert!(!self.opened, "opened twice");
                self.opened = true;
            }
            ImapMailboxWatchEvent::Changes(changes) => {
                assert!(!changes.is_empty(), "an empty batch");
                self.batches += 1;
                self.events.extend(changes);
            }
        }
    }
}

/// Runs `coroutine` against `steps`, dropping it at the first request
/// past them.
fn run<F: Future>(coroutine: F, steps: &[Step<'_>]) -> Run<F::Output> {
    let coroutine = pin!(coroutine);
    let buffer = ReadBuffer::new(64 * 1024, 1024 * 1024);
    let mut pump = Pump::<WatchTest, _, _>::new(coroutine, buffer);
    let mut steps = steps.iter();
    let mut tags = 0;
    let mut run = Run {
        output: None,
        events: Vec::new(),
        batches: 0,
        opened: false,
        next: None,
    };

    loop {
        let (request, mut answer) = match pump.resume_with(|event| run.listen(event)) {
            PumpState::Yielded { request, answer } => (request, answer),
            PumpState::Complete(output) => {
                run.output = Some(output);
                break;
            }
        };

        match request {
            WatchTestYield::Random(len) => {
                assert_eq!(len, IMAP_TAG_LEN, "the watch draws tags only");
                tags += 1u64;
                let octets = tags.to_be_bytes().to_vec();
                answer.reply(WatchTestOutput::Random(Ok(octets)));
            }
            WatchTestYield::Now(()) => {
                answer.reply(WatchTestOutput::Now(Duration::ZERO));
            }
            request => {
                let Some(step) = steps.next() else {
                    run.next = Some(describe(&request));
                    return run;
                };

                match (request, step.clone()) {
                    (WatchTestYield::Write(NetWriteParams { bytes, .. }), Write(expected)) => {
                        assert_eq!(escape(&bytes), expected, "unexpected write");
                        answer.reply(WatchTestOutput::Write(Ok(())));
                    }
                    (WatchTestYield::Read(NetReadParams { handle, .. }), Read(bytes)) => {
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
        WatchTestYield::Write(NetWriteParams { bytes, .. }) => escape(bytes),
        WatchTestYield::Read(_) => String::from("Read"),
        WatchTestYield::Random(_) => String::from("Random"),
        WatchTestYield::Now(()) => String::from("Now"),
        WatchTestYield::Sleep(duration) => format!("Sleep({})", duration.as_secs()),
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
    let watch = imap_mailbox_watch(IO, HANDLE, capability, INBOX, state, opts, SAME);
    run(watch, steps)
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

fn uids(events: &[ImapMailboxWatchChange]) -> Vec<(&'static str, u32)> {
    let uids = events.iter().map(|event| match event {
        ImapMailboxWatchChange::EnvelopeAdded { uid, .. } => ("added", uid.get()),
        ImapMailboxWatchChange::FlagsAdded { uid, .. } => ("flagged", uid.get()),
        ImapMailboxWatchChange::FlagsRemoved { uid, .. } => ("unflagged", uid.get()),
        ImapMailboxWatchChange::EnvelopeRemoved { uid } => ("removed", uid.get()),
    });

    uids.collect()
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

    let ImapMailboxWatchChange::FlagsAdded { flags, .. } = &run.events[1] else {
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

    let ImapMailboxWatchChange::FlagsAdded { flags, .. } = &run.events[0] else {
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

/// A mailbox recreated while watched is read again whole as a new
/// baseline, nothing handed over, and the watch goes on keyed on the new
/// UIDVALIDITY.
#[test]
fn a_recreated_mailbox_takes_a_new_baseline_silently() {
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
        Write("A5 UID FETCH 1:* (UID FLAGS)\r\n"),
        Read(&fetched("A5", &[(1, ""), (2, "\\Seen")])),
    ];
    let run = watch(&[], &mut state, Default::default(), &steps);

    assert_eq!(Some("A6 IDLE\r\n"), run.next.as_deref());
    assert!(run.events.is_empty(), "{:?}", uids(&run.events));
    assert_eq!(0, run.batches);

    let state = state.expect("a state");
    assert_eq!(UID_VALIDITY + 1, state.uid_validity.get());
    let flags = [(uid(1), Vec::new()), (uid(2), vec![Flag::Seen])];
    assert_eq!(state.flags, flags.into_iter().collect());
}

/// A resumed watch whose mailbox was recreated meanwhile opens, takes a
/// new baseline silently and goes on; on the QRESYNC path, the resync
/// point the server names is taken once the read is complete.
#[test]
fn a_resumed_watch_on_a_recreated_mailbox_takes_a_new_baseline() {
    let mut state = known(0, &[(1, Vec::new())]);
    let steps = [
        Write("A1 EXAMINE INBOX\r\n"),
        Read(&examined("A1", UID_VALIDITY + 1)),
        Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
        Read(&fetched("A2", &[(5, "")])),
    ];
    let run = watch(&[], &mut state, Default::default(), &steps);

    assert!(run.opened);
    assert_eq!(Some("A3 IDLE\r\n"), run.next.as_deref());
    assert!(run.events.is_empty(), "{:?}", uids(&run.events));
    let resumed = state.as_ref().unwrap();
    assert_eq!(UID_VALIDITY + 1, resumed.uid_validity.get());
    assert_eq!(vec![uid(5)], Vec::from_iter(resumed.flags.keys().copied()));

    let mut state = known(42, &[(1, Vec::new())]);
    let recreated = format!(
        "* 1 EXISTS\r\n\
         * OK [UIDVALIDITY {}] uid validity\r\n\
         * OK [HIGHESTMODSEQ 7] modseq\r\n\
         A2 OK [READ-ONLY] EXAMINE completed\r\n",
        UID_VALIDITY + 1,
    );
    let steps = [
        ENABLE,
        ENABLED,
        Write("A2 EXAMINE INBOX (QRESYNC (1700 42))\r\n"),
        Read(&recreated),
        Write("A3 UID FETCH 1:* (UID FLAGS)\r\n"),
        Read(&fetched("A3", &[(5, "")])),
    ];
    let run = watch(QRESYNC, &mut state, Default::default(), &steps);

    assert!(run.events.is_empty(), "{:?}", uids(&run.events));
    let state = state.expect("a state");
    assert_eq!(UID_VALIDITY + 1, state.uid_validity.get());
    assert_eq!(7, state.highest_mod_seq);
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
    let watch = imap_mailbox_watch(IO, HANDLE, &[], INBOX, &mut state, opts, SAME);
    let run = run(relay(watch, 16), &steps);

    assert_eq!(Some("DONE\r\n"), run.next.as_deref());
}

/// A layer passing every request of `inner` down, over a buffer of its
/// own starting at `capacity`, and every event of `inner` up.
async fn relay<F: Future>(inner: F, capacity: usize) -> F::Output {
    let inner = pin!(inner);
    let buffer = ReadBuffer::new(capacity, 1024 * 1024);
    let mut pump = Pump::<WatchTest, _, _>::new(inner, buffer);

    loop {
        let mut events = Vec::new();
        let state = pump.resume_with(|event| events.push(event));

        for event in events {
            IO.emit(event).await;
        }

        match state {
            PumpState::Yielded { request, answer } => request.forward(IO, answer).await,
            PumpState::Complete(output) => break output,
        }
    }
}

/// The state accounts for exactly the changes handed over, in one batch
/// per resync: a watch dropped after it resumes emits nothing again.
#[test]
fn a_dropped_watch_keeps_every_change_it_handed_over() {
    let mut state = known(0, &[(1, Vec::new())]);
    let steps = [
        Write("A1 EXAMINE INBOX\r\n"),
        Read(&examined("A1", UID_VALIDITY)),
        Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
        Read(&fetched("A2", &[(1, "\\Seen"), (2, "")])),
    ];
    let run = watch(&[], &mut state, Default::default(), &steps);

    assert_eq!(uids(&run.events), [("flagged", 1), ("added", 2)]);
    assert_eq!(1, run.batches);
    assert_eq!(Some("A3 IDLE\r\n"), run.next.as_deref());
    let flags = [(1, vec![Flag::Seen]), (2, Vec::new())];
    assert_eq!(known(0, &flags), state);

    let run = watch(&[], &mut state, Default::default(), &steps);
    assert!(run.events.is_empty(), "got {:?}", run.events);
}

/// A message whose flags changed both ways hands both changes over in one
/// batch, and ends with the flags read.
#[test]
fn a_message_flagged_and_unflagged_ends_with_the_flags_read() {
    let mut state = known(0, &[(1, vec![Flag::Seen])]);
    let steps = [
        Write("A1 EXAMINE INBOX\r\n"),
        Read(&examined("A1", UID_VALIDITY)),
        Write("A2 UID FETCH 1:* (UID FLAGS)\r\n"),
        Read(&fetched("A2", &[(1, "\\Flagged \\Draft")])),
    ];
    let run = watch(&[], &mut state, Default::default(), &steps);

    assert_eq!(uids(&run.events), [("flagged", 1), ("unflagged", 1)]);
    assert_eq!(1, run.batches);

    let flags = vec![Flag::Flagged, Flag::Draft];
    assert_eq!(known(0, &[(1, flags)]), state);

    let run = watch(&[], &mut state, Default::default(), &steps);
    assert!(run.events.is_empty(), "got {:?}", run.events);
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
