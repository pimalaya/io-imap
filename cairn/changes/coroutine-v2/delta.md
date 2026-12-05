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

## REMOVED Requirements

### Requirement: A client around the caller's stream

`ImapClientStd::new(stream)` goes: a client is built by `connect`, its host opening the stream.

### Requirement: A write shows its length only

The yields this requirement covered are gone: the request sums of an io-free vocabulary have no `Debug`.
