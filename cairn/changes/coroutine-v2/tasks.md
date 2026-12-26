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

- [x] rfc3501 folder, then each extension folder
- [x] IDLE and the watch, after the prototype

## D. Clients and tests

- [x] `ImapClient` and `ImapClientAsync` on io-free, `ImapClientStd` on `NetHost`, `new(stream)` dropped
- [x] tests/scripted, tests/rfc3501 and the others ported, examples, fuzz targets, docs, CHANGELOG
- [x] Whole suite, clippy, docs with broken links denied, feature builds

## E. io-pim backend

- [x] Feature `pim`, `ImapPimBackend` serving `mail.message.add`, kept session, `NOOP`, `LOGOUT`, failed start closed, refused secret forgotten
- [x] Tests against a loopback server (tests/pim.rs, nine tests: shared session, reopened session, failed start, refused APPEND keeping the session, flag refused before any I/O, the copy of `pim_mail_send` filed, three pooled instances on three threads, a first refusal stopping the batch)

## F. Himalaya

- [x] Adapter on the new client, suite identical (Himalaya 0ae0c600: 900 tests as on f677c382; 57 commands against local Dovecot and Stalwart, `--json` and exit codes identical but for server-assigned values)
- [-] Send-and-file through `pim_mail_send`: dropped, owner ruling A (2026-12-05), see "For step F"
- [-] Tests for the rules at risk: dropped with it
- [-] Lines deleted against added: measured by reading, none deleted, so the criterion would trip

## G. Close

- [x] Live, on the owner's word to push (2026-12-05): CI run 47557643408 ran the live suites green, Fastmail 1, Stalwart 2, Gmail 4, Outlook 3
- [x] Fold into cairn/spec, log, CHANGELOG; report beside io-pim's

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

## Fresh review (after C)

- Auth and session: SASL LOGIN with its user name inline accepted a tagged OK before the password was sent, where master refused any tagged response before a continuation (verified by the reviewer and against the old code by `sasl::auth_login::tests::ir_ok_before_password_returns_unexpected_ok_error`, which failed before the fix). Fixed: `ImapAuthFailure::completes_inline`, false for LOGIN.
- Auth and session: LOGIN now also reads the capabilities announced in an untagged status response code, as master's SASL mechanisms did, so `ensure_capabilities` skips the CAPABILITY round-trip after `* OK [CAPABILITY ...]`. Kept on purpose: one rule for every authentication.
- Auth and session: error shapes moved, for the CHANGELOG: `ImapSessionOpenError::InvalidLoginCredentials` goes (a NUL in a LOGIN credential is `Login(InvalidCredentials)`), `ImapSessionOpenError` gains `StartTlsOverUnix` and `Net`, its `StartTls` variant is built through `From<ImapStartTlsError>` (an injection becoming `StartTlsInjection`), `ImapLoginError` gains `InvalidCredentials`.
- Auth and session, not changed: `imap_session_start` is bounded by `ImapSessionIo` though it never connects, as io-smtp's `smtp_session_start` is; narrowing it is a family decision, left for the owner.
- IDLE and watch: the std watch worker panicked on an `idle_timeout` past what an `Instant` holds (`Duration::MAX`), losing the state to resume from, where master compared elapsed times; the deadline now saturates to none. A polling watch with a zero `shutdown_poll` spun without ever re-reading (master refused that duration when arming its read timeout); its sleep steps are now 1 ms at least. Both verified by the reviewer and by `client::tests::a_watch_with_an_endless_idle_timeout_keeps_its_state` and `a_polling_watch_with_a_zero_shutdown_poll_re_reads`, which failed before the fixes.
- IDLE and watch, not changed: closing a watch stream drops the events still queued in its channel while the returned state counts them, as in master; `into_state` is meant after the stream's error, once drained.
- Exchange: a continuation request or a completion read before a command was written answered it (a stale `+` released a synchronising literal, an early `A2 OK` ended the next command), where master absorbed every response of a read into the exchange in progress; STARTTLS took an OK read with the greeting as its answer. Fixed: an exchange takes the responses already buffered before writing, skipping completions and continuation requests; STARTTLS discards the lines read before its command. Tests `send::tests::a_stale_continuation_request_releases_no_literal`, `a_stale_completion_ends_no_command`, `starttls::tests::an_ok_read_before_its_command_is_not_its_answer`, all failing before the fix. tests/replies.rs, written meanwhile against the unguarded rule, was rewritten to it.
- Exchange and commands: a LOGOUT whose completion came before its BYE in one read failed with `MissingBye`, and one whose stream failed after its BYE (rustls reports an abrupt close as a failure, not an end) failed too; master absorbed the BYE and took the end. Fixed, tests `logout_takes_a_bye_read_past_its_completion`, `logout_completes_on_a_failed_read_after_its_bye`, both failing before.
- Exchange: a response reaching its bound exactly asked one more read, which a host whose buffer is as large as the bound refuses; the unended bound is now inclusive, in the send, the greeting, IDLE and RAW (`a_response_reaching_its_bound_fails_without_reading_on`, failing before).
- Commands: the bytes past a completion now go to the next command for every command, not RAW only (`A1 OK done` then `* BYE` in one read completes the command, the BYE failing the next one); declared in delta.md, "Bytes read past a completion stay with the connection".
- Exchange and commands: a literal past io-free's `WRITE_CHUNK` (64 KiB) goes out as copied chunks, one at a time, not as one moved write; the 8 MiB peak holds (tests/append_peak.rs: 8 MiB and 168 octets). Declared in delta.md.
- Client: a command against a silent server blocked for ever, where master's pimalaya-stream streams failed it after 60 s. Fixed: `ImapClientStdConnectOptions::read_timeout`, 60 s by default (`client::tests::a_silent_server_fails_the_command_at_its_read_deadline`; the option is new, the reviewer verified the hang before).
- Client and streams: `MessageTooLong`, `ResponseTooLong`, a FETCH body stream failing mid-response (an EOF there being `MissingTagged`) and a streamed APPEND short of source left the client wedged with `is_connection_lost` false. Fixed (`connection_is_lost_mid_response`, failing before); the last one was already so in master.
- Client: `connection_is_kept_on_a_refused_command` had swapped master's `Send(MissingTag)` for an error with no source; it now checks `Send(DecodingFailure)`, which walks the chain. The TLS features' removal was undeclared in this change: now in CHANGELOG, README and the CI workflow (which passed `--features rustls-ring`); the live suites are gated on `std`. `run` taking any future is documented.
- RAW: its bound named the tag request it never asks; now `Yields<NetRead> + Yields<NetWrite>`.
- Watch doc example: it interrupted every read once stopped, so DONE could not read its completion; it now interrupts once.

### Review findings left as they are, for the owner

- The 100 MiB response bound of the commands is not settable per command (master took it from the caller's `Fragmentizer`): `imap_send_with` takes a budget, the commands use the default one. The doc examples build a 1 MiB read buffer, below it.
- `literal_len` saturates an announcement past `usize`, so such a greeting is refused and a send ends on `MessageTooLong`, where master's fragmentizer read the line as text; `LiteralTooLong` of a body stream then names `u32::MAX`, not the length sent.
- A host layered under another must drain its own buffer before answering `ImapMessageBodyStream`; stated on the request, not enforced.
- Over rustls an abrupt close surfaces as `Net(Failed)`, not `Eof` (pimalaya-stream's `rustls_read`); `is_connection_lost` holds either way.
- Spurious `WouldBlock` and `Interrupted` reads, which master's pimalaya-stream retried, fail the command through `NetHost::read`.
- Doc example lines run past 80 columns where they call a coroutine with its arguments on one line (rustfmt does not format them); naming nits: `ImapIdling`, `ImapIdleWake`, `ImapMessageBodyChunk`, the unprefixed private body helpers of the std client.

## For step F

- The backend's id is the UID of APPENDUID only. Himalaya's IMAP `add_message` falls back, on a server without UIDPLUS, to a SELECT and a SEARCH by Message-ID; the backend selects nothing (decision 2), so on such a server the send-and-file path would report no id where Himalaya reports one today. Owner ruling (2026-12-05): Himalaya keeps its fallback (SELECT, then SEARCH by Message-ID) when `pim_mail_send` reports `Filed(None)`, so the `--json` output stays the same.
- A refused APPEND (NO, BAD) is `PimError::Refused` and keeps the session; any other APPEND failure is `PimError::Failed` and closes it.
- Step F stopped before send and file (2026-12-05): see Himalaya cairn/changes/imap-on-io-free/tasks.md, "Stopped before send and file" (one TLS and proxy per host, a second IMAP session per send, no line deleted). Owner ruling A (2026-12-05): F ends at the adapter, the copy stays on the storage session; a host serving several backends, each with its own network settings, is the next io-pim round.
