---
cairn: log
change: a-watch-without-a-resync-point
landed: 2026-12-07
---

# A watch without a resync point

The QRESYNC mailbox watch no longer fails on a mailbox naming no HIGHESTMODSEQ. A mailbox never written answers `HIGHESTMODSEQ 0`, which imap-types reads as no code (its `Code::HighestModSeq` holds a `NonZeroU64`), and one keeping no modification sequences answers `NOMODSEQ`; the baseline failed with `MissingHighestModSeq`, and every retry with it, until a message was written. Found by the wave 4 plan of carillon, which watches through this coroutine; fixed on the owner's word of 2026-12-07.

The baseline keeps a resync point of `0` in that case. While the point is `0`, `resync` takes a whole re-read (the fallback's), examined with CONDSTORE, and adopts the HIGHESTMODSEQ its EXAMINE named once the re-read was complete; that value predates the re-read, so the first QRESYNC from it loses nothing the re-read missed, and a change it reports again agrees with the known flags. A state resumed with the point `0` takes the same path, where the watch sent `QRESYNC (uidvalidity 1)`. A QRESYNC EXAMINE answered with `NOMODSEQ` drops the point to `0` and re-reads the mailbox it examined, where the watch kept its point and asked QRESYNC again on every wake. `ImapMailboxWatchError::MissingHighestModSeq`, built nowhere any more, is removed (breaking, before 1.0.0).

The fresh review found that adopting a point made one older gap permanent. `imap_message_fetch` merges FETCH lines by sequence number, and an EXPUNGE or VANISHED the server sends inside the reply of `UID FETCH 1:*` (RFC 3501 section 7.4.1 allows it) shifts the numbers of the lines after it, so two messages could come under one number: the re-read reported the hidden one removed, counted as complete, adopted the point, and QRESYNC never brought it back. A re-read whose reply names two UIDs under one number now leaves that number out and counts as incomplete, removing nothing and adopting nothing; the fallback's re-read is guarded the same way. The guard is the watch's: keying FETCH lines by UID in UID mode, or keeping the EXPUNGE and VANISHED, belongs in `imap_message_fetch`.

Verified: seven regression tests in src/watch.rs, each seen failing on the code before it (on b33fb14 two ended with `Err(MissingHighestModSeq)`, two wrote `EXAMINE INBOX (QRESYNC (1700 1))`, one ended at the baseline as its first steps do; on the first fix the merged re-read emitted `EnvelopeRemoved { uid: 6 }`, and the `NOMODSEQ` answer went to IDLE); `cargo test --all-features` 552 passed, 10 ignored (the live suites, not run); clippy with all features clean; the no-default and single-feature builds; rustdoc with broken links denied.

## Capabilities moved

- [mailbox-watch](../spec/mailbox-watch.md): added *A watch with no resync point re-reads its mailbox*; *An incomplete listing removes nothing* covers two UIDs under one sequence number; *A watch tells when its mailbox is open* no longer lists HIGHESTMODSEQ among the checks.

## Left open

- The live Stalwart suite on a fresh account, through CI once the owner grants the push.
- An arrival between the EXAMINE and the `UID FETCH 1:*` whose `* N EXISTS` comes inside the FETCH reply is dropped by `imap_message_fetch`, which keeps the FETCH data alone, so the watch reports the arrival only at the next unrelated change: delayed, not lost. It was already so in the baseline and on the fallback path, and now also on the QRESYNC path while the resync point is `0`.
- `imap_message_fetch` merging lines by sequence number, for every caller reading a whole range.
