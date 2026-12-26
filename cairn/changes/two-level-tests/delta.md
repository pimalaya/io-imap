---
cairn: delta
change: two-level-tests
---

## ADDED Requirements

### Requirement: Two levels

The crate SHALL test on two levels (GUIDELINES tests-002). Unit tests SHALL live in src/, in the `#[cfg(test)] mod tests` closing a file, and touch no network: they test the items of their file, a coroutine included, driven by hand. Integration tests SHALL live in tests/ and run production code through the public API against real implementations: the test accounts (Google pimalaya.org Workspace, Microsoft, Fastmail) and the Stalwart container of tests/stalwart.sh. A test SHALL never go through a module standing in for a host or the network inside an `app!` catalogue, nor through a peer written for the test on a socket; production code SHALL hold no test code.

#### Scenario: A test of a private helper

- **GIVEN** a test calling a private function, such as the tag parse of a raw command or the local sort of the SORT fallback
- **WHEN** it is written
- **THEN** it lives in the `mod tests` of its file, and the API does not widen for it

### Requirement: Failure policies are pure decisions

A failure policy of a session SHALL be a pure function a unit test covers, never tested through a fake network: `ImapSession::run` (the session lost once a command lost its connection) with ready futures, and the kept-session policy of the io-pim backend, `imap_pim_session_fate` (src/pim/session.rs), whose fate (keep, check, close, close and forget, drop) the backend's coroutines follow.

#### Scenario: A lent session failing

- **GIVEN** a session the application lent the backend
- **WHEN** its APPEND fails on the stream
- **THEN** `imap_pim_session_fate` drops it unclosed, where the backend's own session is closed

### Requirement: A global instrument runs alone

A test installing a process-global instrument SHALL live in tests/, alone in its binary, and drive its coroutine by hand: tests/append_peak.rs and its counting `#[global_allocator]`.

### Requirement: The integration tests

The integration tests SHALL be `#[ignore]`d and run by CI only (.github/workflows/tests.yml), on a catalogue over the net, env, random and time modules of io-net-std, io-env-std, io-random-std and io-time-std (tests/common/mod.rs). The Stalwart suite runs with the `pim` feature: the LOGIN flow, the client layer over PLAIN and over the LOGIN command, AUTHENTICATE LOGIN and PLAIN with and without the initial response, a refused password, a watch resumed from its state, and the io-pim backend. The Fastmail suite runs the LOGIN flow, the client layer over PLAIN and the resumed watch; the Gmail and Outlook suites run the client layer over OAuth and a refused token, Gmail the LOGIN flow too.

#### Scenario: A watch resumed from its state

- **GIVEN** a watch of a new mailbox that took its baseline and ended
- **WHEN** a message is appended while nothing watches, then a second watch is lent the state
- **THEN** the second watch emits the addition at its resync

### Requirement: One fake left for the owner

tests/client.rs `a_command_future_is_send` SHALL be the only test run through scripted modules (tests/scripted/net.rs and random.rs in the `futures` catalogue of tests/scripted/mod.rs), until the owner rules on what replaces it (cairn change two-level-tests, question 4).

### Requirement: The hand drivers

A unit test in src/ driving a coroutine SHALL use `Hand` (src/tests.rs, the crate's one unit driver): each read answered with the next canned chunk then with the end of the stream, each connect with `Handle(0)`, the writes and the closes kept, the tags drawn `A1`, `A2` and so on, any other random bytes 0, 1, 2 and so on, or every draw failing. A test of tests/ driving a public coroutine by hand SHALL use the shared drivers of tests/scripted/: `Scripted` checks each network request against the next step (`Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade`, `Fail`, and `Unavailable` failing the next random draw) and runs coroutines one after the other over one read buffer and one tag count; `Host` answers each read with the next canned chunk then with the end of the stream and records every write, over a read buffer the test lends from command to command; tests/scripted/stream.rs scripts the body requests of the streamed APPEND and FETCHes, `Unavailable` included. The in-file drivers of tests/extensions.rs (`idle`), tests/watch.rs and tests/server.rs drive their coroutines the same way, no socket and no host module.

#### Scenario: Bytes read past a completion

- **GIVEN** a NOOP whose read carried an untagged line past its completion
- **WHEN** a second NOOP runs on the same read buffer through `Host`
- **THEN** it takes that line, and the bytes left unread and the reads counted are those a client would see

## REMOVED Requirements

### Requirement: The scripted host

Replaced by "The hand drivers": the test catalogues `blocking` and `futures` over the scripted net, random, body, watch and time modules are gone (but `futures` over net and random, kept for the one test waiting for the owner), and so are `replies` and `unread`.

### Requirement: Tests through the public API live in tests/

Replaced by "Two levels".
