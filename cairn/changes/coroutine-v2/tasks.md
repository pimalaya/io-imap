---
cairn: tasks
change: coroutine-v2
---

## A. Read and snapshot

- [x] Owner's rulings: full port; sessions per mailbox deferred
- [x] Read io-free cairn/spec (vocabulary, driver, buffers), io-smtp's `coroutine-v2` history and its changes flat-io-feasibility and std-client-on-net-host, the prototype ~/code/pimalaya/.night-audit/pushpull/io-imap-flat, io-imap cairn/spec
- [x] Snapshot master: test names and counts, clippy, feature builds (`--no-default-features`, `client`, `server`, `std`, `scram`)
- [x] Branch `coroutine-v2` from master, this plan committed on it

Snapshot of master (8e37f78), all features: 457 tests (362 unit in src, 1 append_peak, 3 client_async, 8 rfc3501, 25 server, 48 doc tests, 10 live tests ignored in fastmail, gmail, outlook and stalwart). Clippy and rustdoc with broken links denied: clean. The five feature builds: clean. Client code (src without server.rs, test modules apart): 17,839 lines of code and 10,768 lines of unit tests; the 15 % ceiling is 20,515 lines of code.

## B. Core

- [x] `ImapIo` and the tag request, `imap_send` and the responses framed in the host's read buffer
- [x] Greeting, capability, login, SASL mechanisms, STARTTLS, session open (connect and start split as io-smtp's)
- [x] Select, examine, append, their tests

## C. The other coroutines

- [ ] rfc3501 folder, then each extension folder
- [ ] IDLE and the watch, after the prototype

## D. Clients and tests

- [ ] `ImapClient` and `ImapClientAsync` on io-free, `ImapClientStd` on `NetHost`, `new(stream)` dropped
- [ ] tests/scripted, tests/rfc3501 and the others ported, examples, docs, CHANGELOG
- [ ] Whole suite, clippy, docs with broken links denied, feature builds

## E. io-pim backend

- [ ] Feature `pim`, `ImapPimBackend` serving `mail.message.add`, kept session, `NOOP`, `LOGOUT`, failed start closed, refused secret forgotten
- [ ] Tests against a loopback server

## F. Himalaya

- [ ] Adapter on the new client, suite identical
- [ ] Send-and-file through `pim_mail_send`, SMTP sender and IMAP store; `pim_mail_send_check` read before I/O
- [ ] Tests for the rules at risk: copy failing after a send, `--no-save`, the copy's flags, the saved id, a store without the capability, error codes
- [ ] Lines deleted against added

## G. Close

- [ ] Live on the Fastmail test account, on the owner's word
- [ ] Fold into cairn/spec, log, CHANGELOG; report beside io-pim's

## Tests of master not kept as they were

Each test of master is kept under its name unless listed here.

### Removed

- `send::tests::command_tag_missing_returns_missing_tag_error`, `send::tests::command_tag_invalid_returns_invalid_tag_error`, `rfc3501::starttls::tests::missing_tag_returns_missing_tag_error`: the host answers `ImapTagNext` with a typed `Tag`, which can be neither missing nor invalid, so `MissingTag` and `InvalidTag` are gone with what they tested. `send::tests::command_tag_answered_writes_tagged_command` checks the tag asked and used.
- `coroutine::tests::debug_of_a_write_prints_its_length_only`, `session::tests::debug_of_a_write_prints_its_length_only`: `ImapYield` and `ImapSessionOpenYield` are gone; the sums `vocab!` generates have no `Debug`, so a write's octets cannot be formatted at all.

### Renamed or moved

- `rfc3501::starttls::tests::injected_bytes_are_returned` → `injected_bytes_refuse_the_upgrade`: the coroutine fails with `Injection` and leaves the bytes unread, as io-smtp's does, instead of returning them.
- `rfc3501::login::tests::nul_in_password_fails_at_construction` → `nul_in_password_fails_before_writing`: no constructor any more, the function fails before its first request.
- `rfc7677::auth_scram_sha_256::tests::short_nonce_fails_the_first_resume` → `short_nonce_fails_before_writing`, same reason.
- `sasl::auth_cancel::tests::unanswered_cancellation_returns_the_given_error` → `sasl::exchange::tests::unanswered_cancellation_returns_the_given_error`: the cancellation is part of the AUTHENTICATE exchange shared by every mechanism.
- `session::tests::tcp_transport_yields_tcp_connect_then_greeting` → `tcp_transport_connects_then_reads_the_greeting`.
- `rfc2177::idle::tests::bytes_read_once_done_is_set_yield_event` → `bytes_read_before_the_interruption_yield_event`: the `done` flag is gone, the host stops an IDLE by interrupting its read. Master's other IDLE tests keep their names; `data_read_before_refresh_completion_yields_event`, std-only in master (a zero timeout on the wall clock), now runs everywhere on the host's clock.

## Behaviour changed on purpose

- IDLE (C4): the coroutine owns no clock nor stop flag. `imap_idle_wait` returns `Interrupted` when the host interrupts its read, the IDLE still running; an interruption during the IDLE or DONE exchange, a refresh's DONE included, fails the exchange (`Send(Net(Interrupted))`), the stream to close, where master completed a refresh cleanly when its flag was set meanwhile: a host cannot tell which read it interrupts. To fold into cairn/spec/mailbox-watch.md, which still speaks of the `done` flag.
- Streams (C3): the yields `WantsStream`, `BodyChunk`, `MessageStart` and `MessageEnd` become the requests `ImapMessageBodyWrite`, `ImapMessageBodyStream`, `ImapMessageBodyChunk`, `ImapMessageBodyStart` and `ImapMessageBodyEnd`, each replying `Result<(), NetError>`; the octets a FETCH body stream consumed from the host's buffer go up as a chunk, and the host streams the rest straight from the socket. A host failure is a new `Net` variant of the stream and raw errors. To fold into cairn/spec/message-stream.md, and coroutines.md where it still names the fragmentizer.
- RAW (C3): it ends on the completion of its last command, the bytes past it left unread for the next exchange, where master also captured the responses arriving in the same read; its bounds are `ImapRawOptions::max_response_len` (1 GiB summed, `ResponseTooLong`) and `max_message_len` (one response, `MessageTooLong`), and master's 50 MiB parse limit of the command goes.
- Watch (C5): `imap_mailbox_watch` borrows the state (`&mut Option<ImapMailboxWatchState>`) in place of `resume_from` and `state()`, each event applied once the host took it; the host ends the watch by interrupting its read (`Ok(Some(idling))`, the IDLE still running) or its polling sleep (`Ok(None)`); `ImapMailboxWatchOpen` replaces `opened()`; `ImapMailboxWatchOptions::poll` becomes the polling interval the watch sleeps on the host's clock; `InvalidSequenceSet` goes, `1:*` being built without a parse. To fold into cairn/spec/mailbox-watch.md.
- Std client (D): `ImapClientStd` runs on pimalaya-stream's `NetHost` with a read buffer and a tag generator; `new(stream)`, `set_stream`, the public `stream`, `fragmentizer`, `tags` and `auto_id` fields and the `ImapStream` trait go; `connect` takes the ALPN of the session options or of the TLS ones, failing with `AlpnConflict` when both differ; `ImapClientError` loses `Tls` and `InvalidLoginCredentials` (now `Login(InvalidCredentials)`), keeps `Io` for the caller's sinks and sources, and a network failure anywhere in its chain loses the connection; the watch stream's worker interrupts its read or sleep when the stream is closed.

### Removed with the std client's stream (D)

- `client::tests::commands_are_flushed_before_reading`: the client writes through `NetHost::write`, which flushes before answering; that host is tested in pimalaya-stream (its tests/net.rs), as io-smtp did.
- `client::tests::set_stream_forgets_bytes_of_the_previous_stream`, `client::tests::set_stream_keeps_the_configured_message_size`: `set_stream` and the client's fragmentizer are gone; a client is built by `connect`, its buffer living as long as its stream.
- `client::tests::a_watch_stream_opens_once_its_examine_succeeds` and `a_watch_stream_refused_its_examine_never_opens` keep their names, run against a loopback server instead of a scripted stream; `connection_is_kept_on_a_refused_command` checks `QresyncNotSupported` in place of the gone `MissingTag`. Added: `a_connected_client_runs_its_commands_on_the_opened_handle`.
