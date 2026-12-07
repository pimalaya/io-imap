---
cairn: spec
capability: std-client
---

# Blocking client

## Requirements

### Requirement: Closing a watch stream never waits on its own events

`ImapMailboxWatchStream` SHALL drop its event receiver before joining its worker, on `close`, `into_state` and drop alike, so a worker blocked on a full channel returns. `into_state` SHALL return the state the watch ended with.

#### Scenario: Events nobody drains

- **WHEN** the worker holds more events than the channel takes and the stream is closed without being drained
- **THEN** `close` returns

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

### Requirement: Every variant of the client error answers both questions

`ImapClientError::status` and `ImapClientError::is_connection_lost` SHALL each match every variant of `ImapClientError` by name, with no wildcard arm, so a variant added later does not compile before it answers both. A variant holding the error of a command SHALL ask that error for its NO or BAD status and for what ends the session: `send::ImapCommandError` answers both (`status`, `is_bye`) for the commands with no failure of their own, and every other error (the commands holding the common one in a `Command` variant, the session, the authentication, the watch, the client-side sort, the streamed bodies, the greeting, STARTTLS, the raw command, LOGOUT) writes its answers by hand, naming every variant of its own, its `Command` variant asking the common error. `is_connection_lost` SHALL first search the source chain for a lost stream, whatever the variant.

#### Scenario: A variant added later

- **WHEN** a variant is added to `ImapClientError` and one of the two functions does not name it
- **THEN** the crate does not compile

#### Scenario: A BYE while sorting client-side

- **WHEN** the FETCH of a client-side sort ends on a BYE
- **THEN** the client error asks the sort error, which asks its FETCH error, and the connection is lost

#### Scenario: A CAPABILITY or an ID chained after a login

- **WHEN** the CAPABILITY or the ID chained after a LOGIN is refused with NO, or answered with a BYE
- **THEN** the client error gives no status, and the connection is not lost

### Requirement: The watch stream tells when its mailbox is open

The worker of `ImapClientStd::mailbox_watch` SHALL signal the opening of its watch once, when the watch asks `ImapMailboxWatchOpen`, before answering it. `ImapMailboxWatchStream::wait_opened` SHALL return `Ok(())` once the watch is open, `Timeout` while it is not yet, and `Disconnected` when the worker ended without opening it, its error then waiting on the stream. `ImapMailboxWatchStream::opened` SHALL tell the same without waiting.

#### Scenario: Examined

- **WHEN** the server answers the EXAMINE of the watch with `OK` and a UIDVALIDITY
- **THEN** `wait_opened` returns `Ok(())`

#### Scenario: Refused

- **WHEN** the server answers the EXAMINE of the watch with `NO`
- **THEN** `wait_opened` returns `Disconnected`, and the stream yields the refusal

### Requirement: The std client bounds its reads

The std client SHALL fail a read with `TimedOut` once `ImapClientConnectOptions::read_timeout` (60 s by default), the read timeout of its `NetHost` (`set_read_timeout`), passed without a byte, when the command asked no deadline of its own, the connection then lost; the reads of a streamed body SHALL wait the same. The same timeout SHALL bound, as the connect and write timeouts of the client's `NetHost`, the connect (through a proxy or not), the TLS handshake of the connect and of STARTTLS, and each socket write, a timeout passing failing with `TimedOut`, the connection lost. The timeout SHALL apply to each socket operation (the TCP connect to each resolved address, each read or write of a proxy or TLS handshake, each write), not to the connect or the command as a whole. The name resolution and the connect of a Unix-domain socket wait for ever.

#### Scenario: A silent server

- **GIVEN** a server going silent after its greeting, and a read timeout of 200 ms
- **WHEN** a NOOP runs
- **THEN** it fails within a second, the connection lost

#### Scenario: A server that never answers the ClientHello

- **GIVEN** an `imaps://` server accepting the connection and sending nothing, and a read timeout of 200 ms
- **WHEN** the client connects
- **THEN** the connect fails with the session's `Net(TimedOut)` within 2 s

#### Scenario: A server that stops reading

- **GIVEN** a server answering the APPEND continuation request then reading nothing, and a read timeout of 200 ms
- **WHEN** a 64 MiB message is appended
- **THEN** the APPEND fails with `Net(TimedOut)` within 2 s, the connection lost

### Requirement: Only the network profile the std client holds

`ImapClientConnectOptions::prepare`, and so `ImapClientStd::connect`, SHALL fail with `ImapClientError::ProfileUnsupported`, naming the profile, when `session.profile` is not `NetProfile(0)`, before opening any socket: a host built from the options holds their TLS and proxy as profile 0 only. The error SHALL NOT tell a lost connection.

#### Scenario: Profile 3

- **GIVEN** session options naming `NetProfile(3)`
- **WHEN** `connect` runs against a listening socket
- **THEN** it fails with `ProfileUnsupported(NetProfile(3))`, reading `IMAP network profile 3 unsupported: the std client connects with profile 0 only`, and the socket accepted no connection

### Requirement: The std client refuses commands after a lost connection

Once a command failed with an error whose `is_connection_lost` is true, `ImapClientStd` SHALL refuse every command, the streamed bodies and the mailbox watch included, with `ImapClientError::ConnectionLost` before writing anything. The docs of `ImapClient` and `ImapClientAsync` SHALL ask the same of every implementation of `run`.

#### Scenario: Late untagged data

- **GIVEN** a LIST failing at its read deadline, its `* LIST () "/" Ghost` arriving later
- **WHEN** a second LIST runs
- **THEN** it fails with `ConnectionLost`, and the server reads nothing more

### Requirement: The async client trait tells of a dropped run

The docs of `ImapClientAsync` SHALL say that a `run` future dropped before it completes (a timeout, a `select`) leaves a reply of its command on the stream, and that an implementation SHALL NOT run the next command on that stream: it opens a new one, or refuses with io-free's `RunGuard`, returned as a lost connection.

### Requirement: The client error holds the commands with no failure of their own in one variant

`ImapClientError` SHALL hold the failure of every command with no failure of its own in one variant, `Command(ImapCommandError)`, and one variant for each coroutine error of its own shape, each with a `From`, so `run` takes any coroutine of the crate. A variant holding a coroutine error SHALL print that error's message and return its source: the client error adds no level to the chain.

#### Scenario: Every command refused through a client

- **GIVEN** each command a client runs on the command exchange, answered a NO, a BAD, a BYE, a continuation request in place of its completion, the end of the stream and a response that does not decode
- **WHEN** its error chain is walked through `source()`
- **THEN** it reads `IMAP <COMMAND> failed`, with the refusal after it or the send error as its source, naming the command sent; the status is the one of the NO or the BAD, and the connection is lost on the BYE and on the end of the stream only

### Requirement: The connect preparation needs no runtime

With the `connect` feature, `ImapClientConnectOptions::prepare` SHALL check the profile and the ALPN lists, read the URL, draw an empty SCRAM nonce and build the `imap_session_open` coroutine before any socket, returning them with the TLS, proxy and read timeout of the host in an `ImapClientConnect`. `ImapClientStd::connect` SHALL build its host from it and pump the coroutine only.

#### Scenario: A client on another runtime

- **GIVEN** connect options and an `imap://` URL
- **WHEN** `prepare` runs
- **THEN** it returns the host's settings and the session coroutine, and opens no socket
