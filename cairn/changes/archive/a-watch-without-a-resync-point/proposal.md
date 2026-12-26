---
cairn: change
id: a-watch-without-a-resync-point
status: landed
created: 2026-12-07
---

# A watch without a resync point

## Why

A mailbox never written answers `* OK [HIGHESTMODSEQ 0]` (Stalwart, a fresh account), and imap-types' `Code::HighestModSeq` holds a `NonZeroU64`, so the code reads as no HIGHESTMODSEQ at all. A mailbox keeping no modification sequences answers `NOMODSEQ` and names none either. On the QRESYNC path the watch's baseline then failed with `ImapMailboxWatchError::MissingHighestModSeq`, and every retry failed the same way, so the watch never started until a message was written to the mailbox. A state resumed with a resync point of `0` (left by a whole-mailbox watch) sent `QRESYNC (uidvalidity 1)`, a point the server never named. carillon watches through this coroutine. Found by the wave 4 plan of carillon (2026-12-07); the owner asked for the fix the same day, through session pimalaya-bd.

## What

- `baseline`: under QRESYNC, a missing HIGHESTMODSEQ means no resync point yet; the state keeps `0` and the shadow is seeded as before.
- `resync`: while the resync point is `0`, the watch takes the whole re-read (the fallback's path) with `EXAMINE (CONDSTORE)`, and adopts the HIGHESTMODSEQ that EXAMINE named once the re-read was complete. The value is read before the re-read, so the first QRESYNC from it misses no change the re-read did not see, and one it reports again agrees with the known flags. A point of `0` is never sent in a QRESYNC parameter.
- `ImapMailboxWatchError::MissingHighestModSeq` is built nowhere any more and goes (breaking, before 1.0.0).
