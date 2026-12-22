---
cairn: delta
change: watch-on-events
---

# Delta

## MODIFIED Requirements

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

### Requirement: A watch tells when its mailbox is open

A watch SHALL emit `ImapMailboxWatchEvent::Opened`, mapped by its caller, once, when an EXAMINE of the watch succeeds and passes its checks (a UIDVALIDITY present), and never before. An ENABLE alone SHALL NOT open the watch.

#### Scenario: Examined

- **WHEN** a watch reads the `OK` of its EXAMINE, with a UIDVALIDITY
- **THEN** it emits `Opened` before it writes its baseline FETCH

#### Scenario: Refused

- **WHEN** a watch, new or resumed, with or without QRESYNC, reads `NO` to its EXAMINE
- **THEN** it fails with `Examine` without emitting `Opened`

The requirement below is of spec/commands.md.

### Requirement: A watch hands its events to a module

A watch run through `ImapWatchRun` SHALL emit its `ImapMailboxWatchEvent`s to the events module of the application's catalogue (an `events:` line of io-free's `app!` taking `ImapMailboxWatchEvent`), asking no slot of its own; the clock requests go to the catalogue's time module.

#### Scenario: A resumed polling watch

- **GIVEN** a state knowing UID 1, and a mailbox now holding UIDs 1 and 2
- **WHEN** a polling watch runs on a catalogue whose time module interrupts every sleep
- **THEN** the events module gets `Opened`, then the addition of UID 2, the time module was asked one sleep, and the watch returns no IDLE

## ADDED Requirements

### Requirement: The watch emits through io.emit

The watch SHALL ask its host for no request of its own beyond an IDLE's and a sleep: it SHALL emit through `io.emit`, never suspended by it, what the function `emit` its caller gives makes of each `ImapMailboxWatchEvent`, `Opened` once then one `Changes` per resync that found any, each batch applied to the state once emitted.

#### Scenario: Events mapped by the caller

- **GIVEN** a watch run with `emit` mapping each event to an application's own
- **WHEN** its baseline is taken and a resync finds UID 3 added
- **THEN** the host receives the mapping of `Opened`, then of `Changes([EnvelopeAdded 3])`, and no request to answer for either

### Requirement: The binding watches a mailbox

`ImapPimConfig` SHALL implement io-pim's `PimWatch` with `type Cursor = ImapMailboxWatchState`, its options' `idle_timeout` taken from `PimWatchParams::idle` and its poll interval from `PimWatchParams::poll`. Without IDLE on the server and without a poll interval, it SHALL fail coded `unsupported`. It SHALL emit `PimEvent::Session(Watching)` for the opening and `PimEvent::Changes` for each batch, keyed by UID, flags as `PimFlag::from_raw` of their IMAP spelling. An interrupted wait or command SHALL end it with `Ok`, the session marked lost after an interrupted IDLE; a failure the network caused SHALL be coded `disconnected`. A session connect or start the network failed SHALL be coded `disconnected` rather than `session`.

#### Scenario: No IDLE and no poll

- **GIVEN** a session whose capabilities lack `IDLE`
- **WHEN** `watch` runs without a poll interval
- **THEN** it fails coded `unsupported` without writing a line
