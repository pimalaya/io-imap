---
cairn: log
change: a-fetch-follows-its-expunges
landed: 2026-12-07
---

# A fetch follows its expunges

`imap_message_fetch` no longer merges two messages under one sequence number when an EXPUNGE, or a VANISHED without `EARLIER`, comes between its FETCH lines, which RFC 3501 section 7.4.1 allows during a `UID FETCH`. It places each line by the number its message has once the reply ended, walking the reply backwards with the expunged numbers and the vanished UIDs (merged, a UID named twice counting once), in O(e² + v·r + n log(e + r)) for n lines, e EXPUNGE and v VANISHED responses carrying r UID ranges. What the reply does not let it place goes to `skipped`, re-encoded, never dropped unsaid: a line whose `UID` items disagree, a line naming another UID than the message under its number, a line without `UID` before a VANISHED, and the EXPUNGE and VANISHED responses when they do not fit together, every line then keeping its number. The output keeps its type; nothing changes for a reply without such a line.

The watch leaves a message recovered in part out by its UID, and its own check for two UIDs under one number is gone, the FETCH now reporting such a line as skipped. The local SORT fallback joins its chunks by UID in UID mode and merges a message two chunks read, where an unsolicited FETCH in a later chunk replaced the items an earlier one read.

Found by the fresh review of a-watch-without-a-resync-point, then by the fresh review of this change's first version (an over-counted or impossible VANISHED dropping a message, a line without UID merging into another message, a pass over every message per EXPUNGE, the SORT join), then by a second one (a line naming two UIDs losing a message, an expunged number overflowing, the cost of a VANISHED, the SORT join replacing items); fixed on the owner's word of 2026-12-07.

## Capabilities moved

- message-fetch: added "A FETCH groups its messages by their numbers once the reply ends".
- mailbox-watch: "An incomplete listing removes nothing" reworded, three scenarios added.

## Left open

- himalaya src/imap/backend.rs:1301-1333 `fetched_messages` joins the `partial` lines by `data.get(&line.seq)`, which no longer matches a message the FETCH renumbered: a consumer to follow at its next re-lock, not this repository.
- The output does not say what vanished or was expunged during the FETCH: a consumer cannot learn it from `imap_message_fetch`, the responses being consumed to place the lines (they reach `skipped` only when they did not fit).
- The keys trust a compliant server: a VANISHED naming a UID the mailbox did not hold is caught only when it moves a message below 1; otherwise the numbers it gives may be off by the UIDs not held, while the UIDs in the data stay right.
