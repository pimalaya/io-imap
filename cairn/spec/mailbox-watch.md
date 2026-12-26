---
cairn: spec
capability: mailbox-watch
---

# Mailbox watch

## Requirements

### Requirement: IDLE hands over what each read completes

While idling, the IDLE coroutine SHALL hand over the responses each read completes as an event, through `ImapIdleEmit`, before it reads again or acts on the host's interruption. It SHALL hand over no event for a read that completed no response, and a response an interruption split in two SHALL reach the event of DONE whole.

#### Scenario: Notification read before the interruption

- **WHEN** a read brings `* 5 EXISTS` and the host interrupts the next read
- **THEN** the EXISTS is handed over as an event, then `DONE` is written

#### Scenario: Read ending inside a line

- **WHEN** a read brings `* 5 EXI` and the host interrupts the next read
- **THEN** no event is handed over, and the EXISTS reaches the event of DONE once `STS` and the line end arrive

### Requirement: Data read while an IDLE ends is an event

The untagged responses read between `DONE` and its tagged completion SHALL be handed over as an event before the coroutine completes or, on a refresh, issues IDLE again. The host interrupting a read while a refresh waits for the completion of its `DONE` SHALL fail the IDLE, the exchange left mid-way.

#### Scenario: Message delivered during a refresh

- **WHEN** a refresh wrote `DONE` and reads `* 24 EXISTS`, then the tagged `OK`
- **THEN** the coroutine hands over an event holding the EXISTS before asking for the tag of the next IDLE

### Requirement: IDLE handles a BYE and an undecodable untagged response as a send does

A BYE read while idling SHALL end the coroutine with the `Command` variant of `ImapIdleError`, its failure a `Bye` carrying the server's text and its command `IDLE`. An untagged response that does not decode SHALL be skipped. Any other line that does not decode, or a response too long, SHALL fail the IDLE, and the session is lost with it, the server idling still.

#### Scenario: Autologout

- **WHEN** an idling coroutine reads `* BYE Autologout`
- **THEN** it fails with a `Bye` failure and the text `Autologout`

#### Scenario: Undecodable untagged line

- **WHEN** an idling coroutine reads `* FLAGS (OIB-Seen-[Gmail]/All Mail)`, then `* 5 EXISTS`
- **THEN** it hands over an event holding the EXISTS alone

### Requirement: The watch wakes on mailbox data only

The watcher SHALL end its IDLE and resync only on an event holding mailbox data: EXISTS, EXPUNGE, FETCH or VANISHED. Any other untagged response, a keepalive status among them, leaves it idling.

#### Scenario: Keepalive

- **WHEN** an idling watch reads `* OK Still here`
- **THEN** it asks for another read without writing `DONE`

#### Scenario: Message delivered during a refresh

- **WHEN** the IDLE of a watch is refreshed and `* 2 EXISTS` precedes the completion of `DONE`
- **THEN** the watch resyncs and emits the new message

### Requirement: The baseline is fetched by UID

The watcher SHALL read the UIDs and flags of its mailbox with `UID FETCH 1:* (UID FLAGS)`, `*` as a sequence number being an error on an empty mailbox (RFC 3501 section 9).

#### Scenario: Baseline

- **WHEN** a watch has examined its mailbox
- **THEN** it writes `UID FETCH 1:* (UID FLAGS)`

### Requirement: A watch resumes from the state of a previous one

A watch SHALL hand out what it knows of its mailbox once its baseline is taken: the UIDVALIDITY, the QRESYNC resync point and the flags of every known message by UID. A watch given such a state SHALL skip the baseline and start at the resync step, emitting what changed since. A watch finding its mailbox recreated (its UIDVALIDITY changed), resumed or between two resyncs, SHALL read it again whole as a new baseline and emit no change for it, its UIDs naming other messages; its state SHALL then be keyed on the new UIDVALIDITY, its resync point the HIGHESTMODSEQ that EXAMINE named once the re-read was complete, else none.

#### Scenario: Resumed without QRESYNC

- **WHEN** a watch resumed from UIDs 1 and 2 reads a mailbox holding UID 2 flagged `\Seen` and UID 3
- **THEN** it emits the removal of 1, the `\Seen` of 2 and the addition of 3

#### Scenario: Resumed with QRESYNC

- **WHEN** a watch is resumed from UIDVALIDITY 1700 and resync point 42
- **THEN** after an ENABLE answered with `* ENABLED QRESYNC` it writes `EXAMINE INBOX (QRESYNC (1700 42))`, and emits what the reply reports

#### Scenario: Recreated between two resyncs

- **WHEN** a watch knowing UIDs 1 and 2 under UIDVALIDITY 1700 is woken and its EXAMINE announces UIDVALIDITY 1701
- **THEN** it emits nothing, and its state holds the UIDs it re-read under 1701

#### Scenario: Recreated while no watch ran

- **WHEN** a watch resumed from UIDVALIDITY 1700 reads an EXAMINE announcing 1701
- **THEN** it opens, emits no change, and its state holds the UIDs it read under 1701

### Requirement: An incomplete listing removes nothing

A whole-mailbox re-read whose FETCH skipped a line for not decoding, recovered a line in part without its `UID`, `FLAGS` or `MODSEQ`, or skipped a line it could not place (another UID under one number, or an EXPUNGE or VANISHED that does not fit the lines read), SHALL report no removal and keep in the shadow the messages its snapshot misses, while still reporting the additions and flag changes it read. A QRESYNC reply that did either SHALL apply what it read and keep its resync point, so the next resync asks again from it. A message whose `UID`, `FLAGS` or `MODSEQ` did not decode SHALL be left out of the baseline, the re-read and the reply, as if its line were skipped, known in a FETCH by its `UID` when that item decoded, by the sequence number its line carried otherwise.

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

- **WHEN** a watch with no resync point, knowing UIDs 5 and 6, re-reads a mailbox whose reply sends `* 1 FETCH (UID 5 ..)`, `* 2 FETCH (UID 6 ..)`, then `* 2 FETCH (UID 7 ..)` with no EXPUNGE or VANISHED between them
- **THEN** it emits nothing, and its state keeps UIDs 5 and 6 and the resync point 0

#### Scenario: A re-read across a VANISHED

- **WHEN** a watch with no resync point, knowing UIDs 5 and 6, re-reads a mailbox examined at `HIGHESTMODSEQ 9` whose reply sends `* 1 FETCH (UID 5 ..)`, `* 2 FETCH (UID 6 ..)`, `* VANISHED 5`, then `* 2 FETCH (UID 7 ..)`
- **THEN** it emits UID 5 removed and UID 7 added, and its state holds UIDs 6 and 7 at resync point 9

#### Scenario: A re-read across a VANISHED of a UID not held

- **WHEN** the same watch re-reads a reply sending `* 1 FETCH (UID 5 ..)`, `* VANISHED 3`, `* 2 FETCH (UID 6 ..)`, then `* 3 FETCH (UID 7 ..)`
- **THEN** it emits UID 7 added, removes nothing, and its state keeps UIDs 5 and 6 and the resync point 0

#### Scenario: A line recovered in part before a VANISHED

- **WHEN** the same re-read decodes the `UID` of UID 6 but not its `FLAGS`
- **THEN** it leaves UID 6 out, not UID 7 now under its number: it emits UID 7 added, removes nothing, and adopts no resync point

### Requirement: A watch tells when its mailbox is open

A watch SHALL emit `ImapMailboxWatchEvent::Opened`, mapped by its caller, once, when an EXAMINE of the watch succeeds and passes its checks (a UIDVALIDITY present), and never before. An ENABLE alone SHALL NOT open the watch.

#### Scenario: Examined

- **WHEN** a watch reads the `OK` of its EXAMINE, with a UIDVALIDITY
- **THEN** it emits `Opened` before it writes its baseline FETCH

#### Scenario: Refused

- **WHEN** a watch, new or resumed, with or without QRESYNC, reads `NO` to its EXAMINE
- **THEN** it fails with `Examine` without emitting `Opened`

### Requirement: Only what ENABLED lists is enabled

An extension SHALL count as enabled only when the untagged `ENABLED` answering the ENABLE names it (RFC 5161 section 3.2). A watch whose server advertises QRESYNC SHALL take the QRESYNC path only when that `ENABLED` names QRESYNC, and the whole-mailbox fallback otherwise: a plain `EXAMINE`, then `UID FETCH 1:* (UID FLAGS)` diffed against its shadow, on every wake. CONDSTORE named alone SHALL NOT open the QRESYNC path.

#### Scenario: ENABLE answered by a bare OK

- **WHEN** a watch of a server advertising QRESYNC reads `OK` to its ENABLE with no `ENABLED`, takes its baseline, and is woken by `* 2 EXISTS`
- **THEN** it writes `EXAMINE INBOX` without parameters then `UID FETCH 1:* (UID FLAGS)`, and emits the added message

#### Scenario: ENABLED names CONDSTORE alone

- **WHEN** a watch of a server advertising QRESYNC reads `* ENABLED CONDSTORE` to its ENABLE
- **THEN** it watches the whole mailbox, as on a bare `OK`

#### Scenario: Resumed watch whose ENABLE lists nothing

- **WHEN** a watch resumed from resync point 225 reads `OK` to its ENABLE with no `ENABLED`
- **THEN** it writes `EXAMINE INBOX` without parameters, not `EXAMINE INBOX (QRESYNC (1700 225))`, and emits what its re-read finds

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

### Requirement: The watch emits through io.emit

The watch SHALL ask its host for no request of its own beyond an IDLE's and a sleep: it SHALL emit through `io.emit`, never suspended by it, what the closure `emit` its caller gives makes of each `ImapMailboxWatchEvent`, `Opened` once then one `Changes` per resync that found any, each batch applied to the state once emitted.

#### Scenario: Events mapped by the caller

- **GIVEN** a watch run with `emit` mapping each event to an application's own
- **WHEN** its baseline is taken and a resync finds UID 3 added
- **THEN** the host receives the mapping of `Opened`, then of `Changes([EnvelopeAdded 3])`, and no request to answer for either
