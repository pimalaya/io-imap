---
cairn: spec
capability: message-fetch
---

# Message fetch

## Requirements

### Requirement: A single-message FETCH returns the requested message

`imap_message_fetch_first` SHALL return the items of the FETCH responses for the message it asked for, matched by sequence number, or by their `UID` item in UID mode, and fail with `MissingData` when there is none. It SHALL also fail with `MissingData` when a FETCH response for that message was recovered in part, matched by the `seq` of its `partial` entry, or by its `uid` in UID mode. A FETCH response for another message, which a server may send at any time (RFC 3501 section 7.4.2), is left out, whether it decoded whole or in part.

#### Scenario: Flag change of another message

- **WHEN** a UID FETCH of UID 42 reads `* 7 FETCH (UID 42)`, then `* 9 FETCH (FLAGS (\Seen))`
- **THEN** it returns the `UID 42` item alone

#### Scenario: The requested envelope does not decode

- **WHEN** a UID FETCH of UID 42 reads `* 7 FETCH (UID 42 FLAGS (\Seen) ENVELOPE (NIL))`, then its `OK`
- **THEN** it fails with `MissingData`

### Requirement: A FETCH groups its messages by their numbers once the reply ends

`imap_message_fetch` SHALL key each message by the sequence number it has once the reply ended, merging the lines of one message in the order read. An untagged EXPUNGE read between FETCH lines, which RFC 3501 section 7.4.1 allows during a `UID FETCH`, SHALL drop the message it names and move every message read after its number one down; a VANISHED without `EARLIER` SHALL drop the messages whose UID it names and move every other one down by the number of named UIDs below its own (UIDs grow with sequence numbers, RFC 3501 section 2.3.1.1), a UID named twice counting once. A VANISHED `(EARLIER)` SHALL renumber nothing. The `seq` of a `partial` entry SHALL stay the number its line carried. What the reply does not let it place SHALL go to `skipped`, re-encoded, never dropped unsaid: a line whose `UID` items disagree, a line naming another UID than the message already under its number, a line without `UID` read before a VANISHED, and the EXPUNGE and VANISHED responses themselves when they do not fit together (a VANISHED naming more UIDs below a message than messages before it, an EXPUNGE moving a number past `u32::MAX`, or one reply holding both), every line then keeping the number it carried. Placing a reply of n lines, e EXPUNGE and v VANISHED responses carrying at most r UID ranges SHALL cost O(e² + v·r + n log(e + r)), not a pass over the messages read per EXPUNGE.

#### Scenario: An EXPUNGE between two lines

- **WHEN** a UID FETCH reads `* 1 FETCH (UID 5 ..)`, `* 2 FETCH (UID 6 ..)`, `* 1 EXPUNGE`, then `* 2 FETCH (UID 7 ..)`
- **THEN** its data holds UID 6 under 1 and UID 7 under 2

#### Scenario: A VANISHED range

- **WHEN** a UID FETCH reads `* 4 FETCH (UID 10 ..)`, `* VANISHED 2:4,20`, then `* 2 FETCH (UID 11 ..)`
- **THEN** its data holds UID 10 under 1 and UID 11 under 2

#### Scenario: A VANISHED naming a UID the mailbox did not hold

- **WHEN** a UID FETCH reads `* 1 FETCH (UID 5 ..)`, `* VANISHED 3`, `* 2 FETCH (UID 6 ..)`, then `* 3 FETCH (UID 7 ..)`
- **THEN** its data holds UIDs 5, 6 and 7 under 1, 2 and 3, and its `skipped` holds the VANISHED

#### Scenario: Another UID under one number

- **WHEN** a UID FETCH reads `* 1 FETCH (UID 5 ..)`, then `* 1 FETCH (UID 6 ..)`
- **THEN** its data holds UID 5 under 1, and its `skipped` holds the second line

### Requirement: A FETCH line keeps the items that decode

A send reading an untagged `* <number> FETCH (…)` message that does not decode SHALL split its top level into its items, a name and a value each, with a scanner counting the depth of parenthesised lists without recursion and taking quoted strings and literals whole, and SHALL decode each item alone. The items that decode SHALL join the command's data under the line's sequence number, as a whole line's would. The items that do not SHALL be returned in the output's `partial`, as an `ImapFetchPartial { seq, uid, failed }`: `uid` the line's `UID` when that item decoded, `failed` one `ImapFetchFailedItem { name, raw }` per failed item, its name as sent and its bytes. A line whose top level does not scan SHALL stay skipped whole.

#### Scenario: A body structure nested too deep

- **WHEN** a FETCH reads `* 7 FETCH (UID 34 FLAGS (\Seen) BODYSTRUCTURE <seven nested multiparts>)`, then its `OK`
- **THEN** its data holds message 7 with `UID 34` and `FLAGS (\Seen)`, and its `partial` holds `{seq: 7, uid: 34, failed: [BODYSTRUCTURE]}`

#### Scenario: An item holding a literal

- **WHEN** a FETCH reads `* 3 FETCH (UID 9 BODY[HEADER] {14}` and its 14 octets, then `FLAGS (OIB-Seen-[Gmail]/All Mail))`, then its `OK`
- **THEN** its data holds message 3 with `UID 9` and its header, and its `partial` names `FLAGS`

#### Scenario: A line that does not scan

- **WHEN** a FETCH reads `* 2 FETCH (UID 5 FLAGS (\Seen)`, its parenthesis never closed, then its `OK`
- **THEN** its output holds the line as skipped and no `partial` entry
