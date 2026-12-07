---
cairn: delta
change: a-watch-without-a-resync-point
---

## ADDED Requirements

### Requirement: A watch with no resync point re-reads its mailbox

On the QRESYNC path, an EXAMINE naming no HIGHESTMODSEQ (a mailbox never written answering `HIGHESTMODSEQ 0`, which reads as none, or a mailbox answering `NOMODSEQ`) SHALL leave the watch without a resync point, its state holding `0`, and SHALL NOT fail it. While its resync point is `0`, a watch SHALL resync by `EXAMINE (CONDSTORE)` and a whole re-read diffed against its shadow, and SHALL take the HIGHESTMODSEQ that EXAMINE named as its resync point once the re-read was complete. It SHALL never send a resync point of `0` in a QRESYNC parameter. A QRESYNC EXAMINE answered with `NOMODSEQ` SHALL drop the resync point to `0` and re-read the mailbox it examined.

#### Scenario: A mailbox never written

- **WHEN** a QRESYNC watch examines a mailbox answering `HIGHESTMODSEQ 0`, is woken, and its next EXAMINE (CONDSTORE) names `HIGHESTMODSEQ 7` before a complete re-read finding a new message
- **THEN** it emits the message, its state holds the resync point 7, and its next resync writes `EXAMINE INBOX (QRESYNC (1700 7))`

#### Scenario: A mailbox keeping no modification sequences

- **WHEN** a QRESYNC watch examines a mailbox answering `NOMODSEQ`
- **THEN** it re-reads the whole mailbox on every wake, its resync point staying 0

#### Scenario: A state with no resync point resumed under QRESYNC

- **WHEN** a watch resumed from a state with the resync point 0 enables QRESYNC
- **THEN** it writes `EXAMINE INBOX (CONDSTORE)` then `UID FETCH 1:* (UID FLAGS)`, not a QRESYNC parameter

#### Scenario: An incomplete re-read

- **WHEN** a watch with no resync point re-reads a mailbox whose EXAMINE names `HIGHESTMODSEQ 9` and whose FETCH skips a line
- **THEN** its state keeps the resync point 0

#### Scenario: A server that stops keeping modification sequences

- **WHEN** a watch at resync point 7 writes `EXAMINE INBOX (QRESYNC (1700 7))` and reads `NOMODSEQ`
- **THEN** it writes `UID FETCH 1:* (UID FLAGS)`, emits what changed, and its state holds the resync point 0

#### Scenario: A change the re-read saw, reported again

- **WHEN** the first QRESYNC after a resync point was adopted reports a message with the flags the re-read already handed over
- **THEN** nothing is emitted for it

## MODIFIED Requirements

### Requirement: An incomplete listing removes nothing

A whole-mailbox re-read whose FETCH skipped a line for not decoding, recovered a line in part without its `UID`, `FLAGS` or `MODSEQ`, or named two different UIDs under one sequence number (an EXPUNGE or VANISHED read between its lines shifting the numbers), SHALL report no removal and keep in the shadow the messages its snapshot misses, while still reporting the additions and flag changes it read. A QRESYNC reply that did either SHALL apply what it read and keep its resync point, so the next resync asks again from it. A message whose `UID`, `FLAGS` or `MODSEQ` did not decode SHALL be left out of the baseline, the re-read and the reply, as if its line were skipped, and so SHALL the messages of a re-read named under one sequence number with another UID.

#### Scenario: One line of the re-read does not decode

- **WHEN** a watch knowing UIDs 1 and 2 re-reads a mailbox whose line for UID 1 is skipped and whose UID 2 is now `\Seen`
- **THEN** it emits the `\Seen` of 2 alone, and its state still holds UID 1

#### Scenario: One line of a QRESYNC reply does not decode

- **WHEN** a watch at resync point 42 reads a reply announcing `HIGHESTMODSEQ 50` and skips one of its FETCH lines
- **THEN** its state keeps the resync point 42

#### Scenario: The flags of one message do not decode

- **WHEN** a watch knowing UID 2 as `\Seen` re-reads a mailbox whose line for UID 2 decodes its `UID` but not its `FLAGS`
- **THEN** it emits no flag change for 2, and its state still holds 2 as `\Seen`

#### Scenario: Two messages under one number

- **WHEN** a watch with no resync point, knowing UIDs 5 and 6, re-reads a mailbox whose reply sends `* 2 FETCH (UID 6 ..)`, `* VANISHED 5`, then `* 2 FETCH (UID 7 ..)`
- **THEN** it emits nothing, and its state keeps UIDs 5 and 6 and the resync point 0

### Requirement: A watch tells when its mailbox is open

A watch SHALL ask `ImapMailboxWatchOpen` once, when an EXAMINE of the watch succeeds and passes its checks (UIDVALIDITY present, UIDVALIDITY unchanged on a resume), and never before. An ENABLE alone SHALL NOT open the watch.

#### Scenario: Examined

- **WHEN** a watch reads the `OK` of its EXAMINE, with a UIDVALIDITY
- **THEN** it asks `ImapMailboxWatchOpen` before it writes its baseline FETCH

#### Scenario: Refused

- **WHEN** a watch, new or resumed, with or without QRESYNC, reads `NO` to its EXAMINE
- **THEN** it fails with `Examine` without asking `ImapMailboxWatchOpen`

#### Scenario: Recreated mailbox

- **WHEN** a resumed watch reads an EXAMINE announcing another UIDVALIDITY
- **THEN** it fails with `UidValidityChanged` without asking `ImapMailboxWatchOpen`

## REMOVED Requirements
