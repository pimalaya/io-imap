---
cairn: delta
change: coroutine-v2
---

## ADDED Requirements

### Requirement: Coroutines on io-free

Every client coroutine SHALL be an `async fn` over a vocabulary bound by the requests it yields (network reads and writes, the tag request), with no transport of its own.

#### Scenario: One host for IMAP and SMTP
- GIVEN an application vocabulary embedding io-free's network group and IMAP's tag request
- WHEN an IMAP and an SMTP coroutine run over it
- THEN one host answers both

### Requirement: An io-pim backend

With the `pim` feature, `ImapPimBackend` SHALL state `mail.message.add` only, append the message to the collection with its flags, give the id the server names through APPENDUID, keep one session between additions and check it with `NOOP` before reuse, close the handle of a session that failed to start, and forget its secret when the server refused it.

#### Scenario: A sent copy filed
- GIVEN an SMTP sender and an IMAP store, a copy asked in `Sent`
- WHEN `pim_mail_send` sends a message
- THEN the server receives one APPEND to `Sent` with `\Seen`, and the send reports the id APPENDUID named

## MODIFIED Requirements

### Requirement: Command tags come from the caller

Before each tagged command, a coroutine SHALL ask the tag request `ImapTagNext` and build the command from the tag the host replies, a typed `Tag` that can be neither missing nor invalid. The std clients SHALL answer it from a tag generator they own.

#### Scenario: Chained command
- GIVEN an AUTHENTICATE completing on the bytes it read, and a CAPABILITY chained after it
- WHEN the exchange of the CAPABILITY starts
- THEN it asks the tag request instead of reading those bytes as its tag

### Requirement: STARTTLS refuses an injection itself

The STARTTLS coroutine SHALL fail with `Injection` when bytes follow its tagged OK, leaving them unread, so that no caller upgrades the stream past them.

#### Scenario: Plaintext behind the OK
- GIVEN a server answering `A1 OK begin TLS` followed by `* injected` in the same read
- WHEN the coroutine reads the answer
- THEN it fails with `Injection`, and `* injected` stays unread in the host's buffer

### Requirement: A response is bounded by the budget

A response SHALL be framed in the host's read buffer, its literals included, and SHALL fail the exchange with `MessageTooLong` once it grows past the `message` bound of the exchange's budget, 100 MiB by default and 1 MiB before authentication. The greeting SHALL be bounded as the commands sent before authentication.

#### Scenario: A literal announced past the bound
- GIVEN a budget of 32 octets per response
- WHEN a response announces a literal of 99999999999999999999 octets
- THEN the exchange fails with `MessageTooLong` before holding more than the bound and a read

### Requirement: STARTTLS needs a host name

Opening a session with STARTTLS over a local socket SHALL fail with `StartTlsOverUnix` before connecting, as over TLS it fails with `StartTlsOverTls`.

### Requirement: An error carries the first octets of a response

The errors holding a response that did not decode or exceeded its bound, in a send, the greeting and IDLE, SHALL carry its first 1024 octets at most.

#### Scenario: Undecodable line of 64 KiB
- WHEN a send reads a tagged line of 64 KiB that does not decode
- THEN it fails with `DecodingFailure` holding the first 1024 octets of the line

### Requirement: Bytes read past a completion stay with the connection

Every exchange SHALL consume the responses of its own command only, up to its tagged completion, a BYE (but for a LOGOUT) or a continuation request, leaving the bytes past it in the host's read buffer, where the next exchange on the stream reads them; a LOGOUT takes a BYE already read past its completion. Before writing a tagged command, an exchange SHALL take the whole responses already in the buffer: the untagged ones join it, while a completion or a continuation request, which cannot answer a command not yet sent, is skipped. STARTTLS SHALL discard the whole lines read past the greeting before its command.

#### Scenario: BYE behind the completion
- WHEN a FETCH body stream reads `A1 OK done` followed by `* BYE bye` in the same read
- THEN it completes, and the host's buffer holds `* BYE bye`

#### Scenario: A continuation request read early
- GIVEN a NOOP whose completion came with `+ go` in the same read
- WHEN an APPEND of a synchronising literal follows
- THEN it writes its line and waits for a continuation request read after it before writing the literal

#### Scenario: A completion read early
- GIVEN a NOOP whose completion came with `A2 OK early` in the same read
- WHEN the next command is tagged `A2`
- THEN it reads on, and completes on the `A2` completion read after its line

### Requirement: A literal is written uncopied

A send SHALL drop the command once it is encoded, and write each literal in write requests of its own, never appended to a line nor a line to it: up to io-free's `WRITE_CHUNK` octets, the literal moved out of the encoded command as the payload of one request; past it, copied one chunk at a time. A buffered APPEND given a message it owns SHALL add no more than one copy of it to the heap, the one its encoder makes.

#### Scenario: Synchronising literal
- WHEN an APPEND of `hi` tagged `A1` reads `+ go`
- THEN it writes `hi`, then the line end in a second write

#### Scenario: Peak of a buffered APPEND
- WHEN a buffered APPEND of 8 MiB runs to its completion
- THEN the heap grows by less than 12 MiB at its peak

### Requirement: The bare core is no_std

Building io-imap without default features enables no `std` feature in its dependency tree, with the `client`, `server` and `scram` features as without them. Only the `std` feature pulls std, with pimalaya-stream, the imap-types tag generator the std client answers tags with, and the rand dependency that draws a SCRAM nonce.

#### Scenario: SCRAM alone
- WHEN io-imap is built with `--no-default-features --features scram`
- THEN its dependency tree holds no rand

### Requirement: The client error tells a lost connection

`ImapClientError::is_connection_lost` SHALL be true when the stream ended or failed during an exchange, whatever the depth of the error, when the server closed the session with a BYE, and when an exchange failed inside a response or a literal (`MessageTooLong`, `ResponseTooLong`, a FETCH body stream failing other than with NO or BAD, a streamed APPEND whose source ran short), the next command would read the rest.

#### Scenario: A response past its bound
- WHEN a NOOP fails with `MessageTooLong`
- THEN the error tells a lost connection

### Requirement: The std client bounds its reads

The std client SHALL fail a read with `TimedOut` once `ImapClientStdConnectOptions::read_timeout` (60 s by default) passed without a byte, when the command asked no deadline of its own, the connection then lost.

#### Scenario: A silent server
- GIVEN a server going silent after its greeting, and a read timeout of 200 ms
- WHEN a NOOP runs
- THEN it fails within a second, the connection lost

## REMOVED Requirements

### Requirement: A client around the caller's stream

`ImapClientStd::new(stream)` goes: a client is built by `connect`, its host opening the stream.

### Requirement: A write shows its length only

The yields this requirement covered are gone: the request sums of an io-free vocabulary have no `Debug`.

### Requirement: A stream swap starts a new fragmentizer

`set_stream` and the client's fragmentizer go: a client is built by `connect`, its read buffer living as long as its stream.

### Requirement: The blocking client flushes what it writes

The client writes through pimalaya-stream's `NetHost`, which flushes each write before answering it; the requirement lives in pimalaya-stream.
