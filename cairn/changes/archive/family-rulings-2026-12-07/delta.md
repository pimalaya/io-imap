---
cairn: delta
change: family-rulings-2026-12-07
---

## ADDED Requirements

### Requirement: Tests through the public API live in tests/

Capability: testing. A test going through the public API SHALL live in tests/, grouped by topic into a few test binaries; src/ SHALL keep only the unit tests of private items.

#### Scenario: A test of a private helper

- **GIVEN** a test calling a private function, such as the COPYUID reading of a non-standard code
- **WHEN** the tests move
- **THEN** it stays in the `mod tests` of its module, and the API does not widen for it

### Requirement: The connect preparation needs no runtime

Capability: std-client. With the `connect` feature, `ImapClientConnectOptions::prepare` SHALL check the profile and the ALPN lists, read the URL, draw an empty SCRAM nonce and build the `imap_session_open` coroutine before any socket, returning them with the TLS, proxy and read timeout of the host in an `ImapClientConnect`. `ImapClientStd::connect` SHALL build its host from it and pump the coroutine only.

#### Scenario: A client on another runtime

- **GIVEN** connect options and an `imap://` URL
- **WHEN** `prepare` runs
- **THEN** it returns the host's settings and the session coroutine, and opens no socket

## MODIFIED Requirements

### Requirement: The scripted host

Capability: testing. The scripted host of tests/scripted/mod.rs SHALL take the shape io-smtp's takes: the steps `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade` and `Fail`; `script` returning the output of a coroutine, `run` returning it with the bytes left unread and the tags given, and `Scripted`, running coroutines one after the other over one read buffer and one tag count and implementing the client traits. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes. Beside it, `Host` SHALL answer each read with the next canned chunk then with the end of the stream and record every write (`replay`, and `Replies` implementing the client traits), and tests/scripted/stream.rs SHALL script the body requests of the streamed APPEND and FETCHes.

### Requirement: The std client bounds its reads

Capability: std-client. The options are `ImapClientConnectOptions`: `ImapClientStdConnectOptions::read_timeout` becomes `ImapClientConnectOptions::read_timeout`, the rest of the requirement unchanged.

### Requirement: Only the network profile the std client holds

Capability: std-client. `ImapClientConnectOptions::prepare`, and so `ImapClientStd::connect`, SHALL fail with `ImapClientError::ProfileUnsupported`, naming the profile, when `session.profile` is not `NetProfile(0)`, before opening any socket: a host built from the options holds their TLS and proxy as profile 0 only. The error SHALL NOT tell a lost connection.

## REMOVED Requirements

None.
