---
cairn: spec
capability: server-session
---

# Server session

`server::ImapServerSession` (feature `server`) is the I/O-free server side of one client connection. `serve(io, handle)` runs it as one io-free coroutine over the bound `ImapServerIo` (vocabulary `ImapServer`): it asks io-net to read, write and accept TLS on the stream, and its caller, the host, for the answers to the commands (`ImapServerCommand`, then `ImapServerCommandNext`), for the pushes (`ImapServerIdle`, `ImapServerPush`) and for a verdict on the credentials its caller judges.

## Requirements

### Requirement: The session frames, then hands out commands in order

The session SHALL write its greeting first (OK, or PREAUTH when configured, with a CAPABILITY code), then decode the commands a client sent in the order they arrived, pipelined ones included, handing each command it does not answer itself to its caller and decoding the next one only once the caller wrote the tagged completion of the previous one.

#### Scenario: Pipelined commands

- **WHEN** a client sends `1 LOGIN`, `2 SELECT`, `3 NOOP` and `4 CHECK` in one read
- **THEN** the session writes their completions tagged 1, 2, 3, 4 in that order

#### Scenario: Streamed answer

- **WHEN** the caller answers a command with untagged data only
- **THEN** the session writes it and asks `ImapServerCommandNext` until the tagged completion comes

### Requirement: A session serves one connection, to its end

`serve` SHALL return `Ok` once the connection is over, by a LOGOUT, a BYE of either cause or the client closing the stream, and `ImapServerError::Net` when the host fails a read, a write or the TLS upgrade. What is pending SHALL be written before each read and each request to the host, pipelined commands the session answers alone being answered in one write. Serving a session again SHALL fail with `ImapServerError::Closed`, asking nothing.

#### Scenario: End of the stream

- **WHEN** the client closes the stream without a LOGOUT
- **THEN** the session writes nothing more and `serve` returns `Ok`

### Requirement: The host interrupts a read to push

A read failed with `NetError::Interrupted` SHALL NOT end the session: it SHALL ask `ImapServerPush`, write the responses given, end the connection when a BYE is among them, then read again, the bytes already received kept. This holds in every state, a command half received included.

#### Scenario: Push in the middle of a command

- **GIVEN** a client that sent `A4 NO`
- **WHEN** the host interrupts the read and gives `* 6 EXISTS`, then the client sends `OP`
- **THEN** the session writes `* 6 EXISTS`, then `A4 OK NOOP completed`

#### Scenario: The host shuts down

- **WHEN** the host interrupts the read and gives a BYE
- **THEN** the session writes it and `serve` returns `Ok`

### Requirement: The session tracks the connection state

The session SHALL answer BAD to a command invalid in the current state (RFC 9051 §3, ENABLE in the authenticated state only) without handing it out, enter the authenticated state on a LOGIN or AUTHENTICATE its caller approves, enter the selected state on the caller's tagged OK to SELECT or EXAMINE (read-only for EXAMINE or a READ-ONLY code), return to the authenticated state on the caller's tagged NO to SELECT or EXAMINE and on its tagged OK to CLOSE or UNSELECT, and answer LOGOUT with a BYE then a tagged OK before closing.

#### Scenario: Command before authentication

- **WHEN** a client sends `A1 SELECT INBOX` before authenticating
- **THEN** the session writes `A1 BAD Command invalid in this state` and hands nothing out

#### Scenario: Failed reselect

- **WHEN** a mailbox is selected and the caller answers a new SELECT with NO
- **THEN** the session is in the authenticated state

### Requirement: The session runs authentication up to the verdict

The session SHALL run AUTHENTICATE through io-sasl for the configured mechanisms (PLAIN and LOGIN), with or without an initial response, writing each challenge base64-encoded after `+ `, and ask the verdict on the credentials with `ImapServerAuthenticate`; those of a LOGIN SHALL be asked the same way with `ImapServerLogin`. A cancelled exchange (`*`) or an undecodable response SHALL be answered BAD, and the host's `ImapServerVerdict` as follows: `Accept` OK with the capabilities of the authenticated state, `Reject` NO with the AUTHENTICATIONFAILED code, `No` NO with the host's code and text (UNAVAILABLE when it cannot check credentials), the session going on, and `Bye` that BYE alone, the command left uncompleted and the session ended.

#### Scenario: PLAIN with SASL-IR

- **WHEN** a client sends `A1 AUTHENTICATE PLAIN` with the initial response of alice and the caller approves
- **THEN** the session writes `A1 OK [CAPABILITY ...]` and is authenticated

#### Scenario: Too many failed sign-ins

- **WHEN** a client sends `A1 LOGIN` and `A2 NOOP` in one read and the host answers `Bye`
- **THEN** the session writes the `* BYE` only, hands nothing more out and `serve` returns `Ok`

#### Scenario: Cancel

- **WHEN** a client answers a LOGIN challenge with `*`
- **THEN** the session writes `A1 BAD AUTHENTICATE cancelled`

### Requirement: Plaintext credentials wait for TLS when configured

With `login_disabled` set and the connection not under TLS, the session SHALL advertise LOGINDISABLED and no AUTH= capability, and answer LOGIN and AUTHENTICATE NO with the PRIVACYREQUIRED code. On STARTTLS (offered when configured) it SHALL write the tagged OK, discard every byte it already read past the command, and ask the server side of the handshake (`NetTlsAccept` with no ALPN protocol, the host bringing its own certificate).

#### Scenario: Injected command after STARTTLS

- **WHEN** a client sends `A2 STARTTLS` and `A3 LOGIN ...` in one read
- **THEN** the session writes only `A2 OK`, asks `NetTlsAccept`, and never reads `A3`

### Requirement: ENABLE turns on only what is advertised

The session SHALL answer ENABLE itself, turning on CONDSTORE, QRESYNC (which also turns on CONDSTORE), UTF8=ACCEPT and IMAP4rev2 when advertised, listing in `* ENABLED` only those it newly turned on, and giving them with each command handed out.

#### Scenario: QRESYNC

- **WHEN** a client sends `ENABLE QRESYNC UTF8=ACCEPT X-UNKNOWN` to a server advertising QRESYNC only
- **THEN** the session writes `* ENABLED QRESYNC`, and `enabled` reports QRESYNC and CONDSTORE

### Requirement: IDLE pushes until DONE

The session SHALL answer IDLE with `+ idling` and ask `ImapServerIdle`, write the untagged responses it gives then those of each `ImapServerPush`, and on `DONE` write the tagged OK and tell the host with `ImapServerIdleDone`; any other line SHALL end IDLE with a tagged BAD.

#### Scenario: Push while idling

- **WHEN** the caller pushes `* 4 EXISTS` during IDLE and the client sends `DONE`
- **THEN** the session writes `+ idling`, `* 4 EXISTS`, then the tagged `OK IDLE terminated`

### Requirement: An application's catalogue holds a session

Every request only the host decides SHALL route (io-free's `Route`) to `ImapServerHost`, the vocabulary of exactly these requests, the network requests keeping io-net's slot, so an `app!` or `app_async!` of a net module and of a module serving `ImapServerHost` runs `serve`. A host reacting to events of its own while the session reads pumps `serve` by hand instead, failing the pending read with `NetError::Interrupted`.

#### Scenario: A host with events of its own

- **GIVEN** a host pumping `serve` by hand, a read pending
- **WHEN** it fails the read with `NetError::Interrupted`
- **THEN** the session asks `ImapServerPush`, the octets already read kept

### Requirement: Literals and lines are bounded

The session SHALL answer a synchronising literal with a `+` continuation when it fits the limits, and with a tagged BAD (skipping the command, the session going on) when it does not. It SHALL accept a non-synchronising literal only under LITERAL+, or under LITERAL- up to 4096 octets, within the limits; any other non-synchronising literal SHALL get a tagged BAD then a BYE, and the session closes. Before authentication the literal limit is the lower of `max_literal_len` and `max_line_len`, and a command, its lines and literals together, holds the lower of `max_command_len` and four times `max_line_len`, a literal that would pass it being refused as an oversized one is. A line longer than `max_line_len`, terminated or not, SHALL get a BYE and close the session.

#### Scenario: Oversized synchronising literal

- **WHEN** an authenticated client announces `{1073741824}` in an APPEND
- **THEN** the session writes `A2 BAD Literal too large` and answers the next command

#### Scenario: Literals chained by a stranger

- **GIVEN** a client that has not authenticated
- **WHEN** it sends one command of literals each within the limit, past four lines together
- **THEN** the session writes `A1 BAD Literal too large`, holding no more than those four lines

#### Scenario: Non-synchronising literal without LITERAL+

- **WHEN** a client sends `{5+}` to a server advertising neither LITERAL+ nor LITERAL-
- **THEN** the session writes a tagged BAD, then a BYE, and closes

#### Scenario: Endless line

- **WHEN** a client sends more than `max_line_len` octets without a line ending
- **THEN** the session writes `* BYE Line too long` and closes
