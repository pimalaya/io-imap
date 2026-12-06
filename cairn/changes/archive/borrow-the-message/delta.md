---
cairn: delta
change: borrow-the-message
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: A literal is written uncopied

A send SHALL drop the command once it is encoded, and write each literal in write requests of its own, never appended to a line nor a line to it: up to io-free's `WRITE_CHUNK` octets, the literal moved out of the encoded command as the payload of one request; past it, copied one chunk at a time. A buffered APPEND SHALL borrow its message (`&[u8]`) and SHALL add no more than one copy of it to the heap, the one its encoder makes, its caller keeping the message.

#### Scenario: Synchronising literal

- **WHEN** an APPEND of `hi` tagged `A1` reads `+ go`
- **THEN** it writes `hi`, then the line end in a second write

#### Scenario: Non-synchronising literal

- **WHEN** an APPEND of `hi` with a non-synchronising literal is given its tag
- **THEN** it writes the line ending in `{2+}`, `hi`, then the line end, in three writes and without reading

#### Scenario: Peak of a buffered APPEND

- **WHEN** a buffered APPEND of 8 MiB, lent by a caller keeping it, runs to its completion
- **THEN** the heap grows by less than 12 MiB at its peak

### Requirement: An io-pim backend

With the `pim` feature, `ImapPimBackend` SHALL state `mail.message.add` only, append the message to the collection with its flags, handing APPEND the bytes the params borrow and copying none itself, give the id the server names through APPENDUID, keep one session between additions and check it with `NOOP` before reuse, close the handle of a session that failed to start, and forget its secret when the server refused it.

#### Scenario: A sent copy filed

- **GIVEN** an SMTP sender and an IMAP store, a copy asked in `Sent`
- **WHEN** `pim_mail_send` sends a message
- **THEN** the server receives one APPEND to `Sent` with `\Seen`, and the send reports the id APPENDUID named

## REMOVED Requirements
