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

Before each tagged command, a coroutine SHALL yield the tag request and build the command from the bytes it gets; a missing or invalid tag SHALL fail the exchange. The std clients SHALL answer it from a tag generator they own.

## REMOVED Requirements

### Requirement: A client around the caller's stream

`ImapClientStd::new(stream)` goes: a client is built by `connect`, its host opening the stream.
