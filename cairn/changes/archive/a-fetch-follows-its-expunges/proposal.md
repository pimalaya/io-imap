---
cairn: change
id: a-fetch-follows-its-expunges
status: landed
created: 2026-12-07
---

# A fetch follows its expunges

## Why

`imap_message_fetch` merged its FETCH lines by the sequence number each carried. RFC 3501 section 7.4.1 lets a server send EXPUNGE during a `UID FETCH`, and RFC 7162 VANISHED in its place, so a reply such as `* 2 FETCH (UID 6 ..)`, `* VANISHED 5`, `* 2 FETCH (UID 7 ..)` put two messages under one number. The fresh review of a-watch-without-a-resync-point (2026-12-07) found it; the watch then guarded against it by leaving such a number out. The owner said yes to fixing it at the source the same day.

## What

- `imap_message_fetch` places each FETCH line by the number its message has once the reply ended, walking the reply backwards and carrying what later responses remove: the expunged numbers (in the numbering of the line at hand) and the vanished UIDs as merged ranges, so a UID named twice counts once. Cost O(e² + v·r + n log(e + r)) for n lines, e EXPUNGE and v VANISHED responses carrying r UID ranges, instead of a pass over the messages read per EXPUNGE; an expunged number passing `u32::MAX` counts as not fitting.
- What the reply does not let it place goes to `skipped`, re-encoded, never dropped unsaid: a line whose `UID` items disagree, a line naming another UID than the message under its number, a line without `UID` read before a VANISHED, and the EXPUNGE and VANISHED responses when they do not fit together (a VANISHED naming more UIDs below a message than messages before it, or one reply holding both); every line then keeps the number it carried. The output keeps its type.
- `partial` keeps the number its line carried, so the watch leaves out a message recovered in part by its UID when that item decoded, by that number otherwise.
- The watch's own guard against two UIDs under one number goes: the FETCH never merges two UIDs any more and reports such a line as skipped, which the watch already counts as incomplete.
- The local SORT fallback joins its FETCH chunks by UID in UID mode, as a chunk renumbered by its reply could take another chunk's numbers, and merges a message two chunks read instead of keeping the last.
