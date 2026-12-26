---
cairn: tasks
change: a-watch-without-a-resync-point
---

- [x] Regression tests written first, each seen failing on b33fb14: `watch::tests::a_mailbox_at_modseq_zero_is_re_read_until_it_names_a_resync_point` and `a_mailbox_without_modseq_is_re_read_on_every_wake` (the watch ended at its baseline with `Err(MissingHighestModSeq)`, read off the run's output in a lane copy: imap-codec decodes `[HIGHESTMODSEQ 0]` and does not fail the response), `a_resumed_state_without_a_resync_point_re_reads_the_whole_mailbox` (wrote `EXAMINE INBOX (QRESYNC (1700 1))`), `an_incomplete_re_read_adopts_no_resync_point` (starts from a resumed state, so on b33fb14 it wrote `EXAMINE INBOX (QRESYNC (1700 1))`)
- [x] Fix in src/watch.rs: `baseline` keeps `0` under QRESYNC when no HIGHESTMODSEQ is named, `resync` takes the new `reread` while the point is `0`, `reread` adopts the HIGHESTMODSEQ of its EXAMINE (CONDSTORE) after a complete re-read; the `NonZeroU64::MIN` fallback is gone
- [x] `ImapMailboxWatchError::MissingHighestModSeq` removed (declaration, message, the `status` and `ends_session` arms, the row of the client error table in src/client.rs)
- [x] Gate on 2026-12-07: `cargo fmt --check`; `cargo clippy --all-features --all-targets -D warnings` clean; `cargo check --no-default-features` and with `client`, `server`, `std`, `scram` alone; `cargo doc --all-features --no-deps` with broken intra-doc links denied; `cargo test --all-features` 549 passed, 0 failed, 10 ignored (the live suites)
- [x] Fresh review of 2026-12-07 (correct for RFC-abiding servers, no loss nor duplicate across the 0 to M transition), follow-ups each pinned by a test seen failing on the code before it:
  - a re-read whose reply names two UIDs under one sequence number (an EXPUNGE or VANISHED read between its lines, which `imap_message_fetch` merges by number, src/rfc3501/fetch.rs) leaves that number out and counts as incomplete, so it removes nothing and adopts no resync point: `a_re_read_merging_two_messages_under_one_number_adopts_nothing` emitted `EnvelopeRemoved { uid: 6 }` and an `EnvelopeAdded` of UID 7 holding UID 6's items before. The guard is the watch's; the clean fix keys FETCH lines by UID in UID mode, or keeps the EXPUNGE and VANISHED, inside `imap_message_fetch`, a change for its own crate-wide round. It covers the fallback's re-read too.
  - a QRESYNC EXAMINE answered with `NOMODSEQ` drops the resync point to `0` and re-reads the mailbox it examined: `a_qresync_answered_nomodseq_drops_the_resync_point` went to IDLE before
  - the anti-duplicate claim pinned: `a_change_the_re_read_saw_is_not_emitted_again_by_the_first_qresync` (on b33fb14 it ends at the baseline, as the first test above, whose steps it starts with)
  - gate rerun: fmt, clippy all features, the five feature builds, rustdoc with broken links denied, `cargo test --all-features` 552 passed, 0 failed, 10 ignored
- [x] Fold into cairn/spec/mailbox-watch.md, log, CHANGELOG `[Unreleased]` (Changed: the removal, **BREAKING**; Fixed: the watch)
- [ ] Live: the Stalwart suite against a fresh account, through CI once the owner grants the push
