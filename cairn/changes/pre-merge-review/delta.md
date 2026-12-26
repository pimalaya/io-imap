---
cairn: delta
change: pre-merge-review
---

## ADDED Requirements

### Requirement: Each error message says its own level

Every error SHALL be written by hand, with its own `Display` and `Error`. A `Display` SHALL NOT print the error it wraps, which `source()` returns, so each message of a chain says one level once; a variant holding only a cause opaque to the caller (a status text, a parser's message) MAY print it.

#### Scenario: A SELECT timing out

- **WHEN** a SELECT fails on a read timeout
- **THEN** the chain reads `IMAP SELECT failed`, `IMAP command failed`, `Network request timed out`

### Requirement: Cleartext credentials

The session SHALL refuse with `CleartextAuth`, before any write, a mechanism disclosing a reusable credential (the LOGIN command, PLAIN, LOGIN, OAUTHBEARER and XOAUTH2) over a plain TCP transport that STARTTLS did not upgrade, unless `allow_cleartext_auth` is set. Implicit TLS and a local socket count as protected.

#### Scenario: PLAIN over imap://

- **GIVEN** a plain TCP transport without STARTTLS and default options
- **WHEN** the session opens with PLAIN credentials
- **THEN** it fails with `CleartextAuth(Plain)` and writes nothing past the greeting

#### Scenario: ANONYMOUS over imap://

- **WHEN** the session opens with ANONYMOUS credentials over the same transport
- **THEN** it authenticates

### Requirement: The std client refuses commands after a lost connection

Once a command failed with an error whose `is_connection_lost` is true, `ImapClientStd` SHALL refuse every command, the streamed bodies and the mailbox watch included, with `ImapClientError::ConnectionLost` before writing anything. The docs of `ImapClient` and `ImapClientAsync` SHALL ask the same of every implementation of `run`.

#### Scenario: Late untagged data

- **GIVEN** a LIST failing at its read deadline, its `* LIST () "/" Ghost` arriving later
- **WHEN** a second LIST runs
- **THEN** it fails with `ConnectionLost`, and the server reads nothing more

## MODIFIED Requirements

### Requirement: The client error tells a lost connection

`ImapClientError::is_connection_lost` SHALL be true when the stream ended or failed during an exchange, a read deadline passed included, whatever the depth of the error, when the server closed the session with a BYE, when an exchange failed inside a response or a literal (`MessageTooLong`, `ResponseTooLong`, a FETCH body stream failing other than with NO or BAD, a streamed APPEND whose source ran short), the next command would read the rest, and for `ConnectionLost`. It SHALL be false for a refused command.

#### Scenario: Stream ended while opening a session

- **WHEN** the AUTHENTICATE of a session being opened reads the end of the stream
- **THEN** the client error says the connection is lost

#### Scenario: Refused COPY

- **WHEN** a COPY completes with `NO mailbox does not exist`
- **THEN** the client error says the connection is not lost

#### Scenario: A response past its bound

- **WHEN** a NOOP fails with `MessageTooLong`
- **THEN** the error tells a lost connection
