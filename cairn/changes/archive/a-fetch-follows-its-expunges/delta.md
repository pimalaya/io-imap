---
cairn: delta
change: a-fetch-follows-its-expunges
---

## ADDED Requirements

### Requirement: A FETCH groups its messages by their numbers once the reply ends

In cairn/spec/message-fetch.md. `imap_message_fetch` keys each message by the sequence number it has once the reply ended: an EXPUNGE drops its message and moves the later ones down, a VANISHED without `EARLIER` drops its UIDs and moves every message down by the distinct named UIDs below its own, a VANISHED `(EARLIER)` renumbers nothing, and `partial` keeps its line's number. What it cannot place goes to `skipped`, re-encoded, every line then keeping its number. A line whose `UID` items disagree is not placed. Placing costs O(e² + v·r + n log(e + r)).

## MODIFIED Requirements

### Requirement: An incomplete listing removes nothing

In cairn/spec/mailbox-watch.md. A re-read whose FETCH skipped a line it could not place is incomplete; the watch's own check for two UIDs under one number is gone, the FETCH reporting such a line as skipped. A message recovered in part is known by its UID when that item decoded. New scenarios: a re-read across a VANISHED, across a VANISHED of a UID not held, a line recovered in part before a VANISHED.

## REMOVED Requirements

None.
