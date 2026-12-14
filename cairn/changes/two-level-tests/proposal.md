---
cairn: change
id: two-level-tests
status: active
created: 2026-12-14
---

# Two-level tests

## Why

GUIDELINES tests-002 (ruled 2026-12-14) and the family rulings 1 to 9 (io-free cairn/changes/family-two-level-tests): a crate tests on two levels. Unit tests live in src/ (the `#[cfg(test)] mod tests` closing a file or its sibling tests.rs), touch no network and drive a coroutine by hand. Integration tests live in tests/ and run production code through the public API against real implementations: the test accounts (Google pimalaya.org, Microsoft, Fastmail), a real server in a local container (Stalwart), the OS. A hand-written peer or host module is a fake and goes. A test installing a process-global instrument stays in tests/, alone in its binary, driven by hand (ruling 9). Production code holds no test code.

This revision applies the correction of 2026-12-14: a helper that resumes a `Pump` and answers each yield in process with a canned reply is a hand driver, not a fake. Only a module standing in for a host inside an `app!` catalogue, or a peer on a socket, is a fake. Each helper of tests/ was read before classifying (see "Helpers of tests/"). The first draft of this inventory (same day) counted 439 C rows; 422 of them are hand-driver tests (H), 17 go through a fake (16 C, and 1 U once its length check is extracted).

This proposal is the inventory only: no code changes with it.

## Summary

Categories: D duplicate (delete), U pure unit test of a function, H hand-driver test already in tests/ (its place is the family question Q6, not decided here), F fake-module test with no single coroutine to land on, C test through a fake that becomes a hand-driven test of a named coroutine, O application orchestration (none in a library), P failure policy as a pure decision, G global instrument (ruling 9), I integration against a real implementation, K keep otherwise.

| Test binary | Tests | D | U | H | F | C | O | P | G | I | K |
|---|---|---|---|---|---|---|---|---|---|---|---|
| tests/rfc3501.rs | 121 | 5 | 9 | 107 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| tests/messages.rs | 100 | 0 | 0 | 100 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| tests/extensions.rs | 69 | 1 | 5 | 63 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| tests/auth.rs | 47 | 0 | 0 | 47 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| tests/watch.rs | 43 | 0 | 0 | 43 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| tests/client.rs | 30 | 10 | 12 | 0 | 0 | 6 | 0 | 2 | 0 | 0 | 0 |
| tests/replies.rs | 29 | 0 | 1 | 24 | 0 | 4 | 0 | 0 | 0 | 0 | 0 |
| tests/server.rs | 25 | 0 | 0 | 25 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| tests/session.rs | 15 | 0 | 2 | 13 | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| tests/pim.rs | 14 | 3 | 2 | 0 | 0 | 3 | 0 | 6 | 0 | 0 | 0 |
| tests/failures.rs | 3 | 0 | 0 | 0 | 0 | 3 | 0 | 0 | 0 | 0 | 0 |
| tests/append_peak.rs | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 | 0 |
| tests/gmail.rs | 4 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 4 | 0 |
| tests/outlook.rs | 3 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 3 | 0 |
| tests/stalwart.rs | 2 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 2 | 0 |
| tests/fastmail.rs | 1 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 0 | 1 | 0 |
| **Total** | **507** | **19** | **31** | **422** | **0** | **16** | **0** | **8** | **1** | **10** | **0** |

src/ holds 34 pure unit tests, untouched (src/rfc3501/mailbox.rs 14, src/send.rs 6, src/rfc5256/sort.rs 6, src/coroutine.rs 2, src/rfc3501/copy.rs 2, src/watch.rs 1, src/sasl/exchange.rs 1, src/rfc2177/idle.rs 1, src/rfc3501/fetch_stream_batch.rs 1); src/sasl/exchange.rs and src/rfc2177/idle.rs already drive a coroutine by hand.

No F row: every test through a fake has a target of its own (a coroutine, a pure decision, a function, or a covering test), so it is C, P, U or D. The fakes go all the same (see "Fakes in tests/").

After the change: 34 + 31 + 16 + 8 unit tests in src/ at least (fewer if the P rows collapse into one table test), the 422 H rows where Q6 puts them, tests/append_peak.rs alone in its binary, 10 integration tests plus the gaps filled, 19 tests deleted with their cover named.

## Helpers of tests/

Read on 2026-12-14, code not names.

| Helper | Lines | Kind | Tests using it |
|---|---|---|---|
| tests/scripted/mod.rs `Scripted`, `Step`, `Run`, `script`, `run`, `draw` | 389 of 425 (all but 48-68 and 325-339), with `Host` below | Hand driver: resumes a `Pump<Imap>`, checks each net request against the next step, answers it in process, draws tags `A1`, `A2` | 284 H: tests/rfc3501.rs 104, tests/messages.rs 55, tests/extensions.rs 41, tests/auth.rs 47, tests/replies.rs `send` 24, tests/session.rs 13 |
| tests/scripted/mod.rs `Host`, `Replay`, `replay` | inside the 389 above | Hand driver: resumes a `Pump<Imap>`, answers reads with canned chunks, records writes | 3 H of tests/rfc3501.rs (top level) |
| tests/scripted/stream.rs `run`, `script` | 205 | Hand driver: its own `ImapStream` vocabulary, net and body requests answered in process | 45 H of tests/messages.rs (`append_stream` 9, `fetch_stream` 17, `fetch_stream_batch` 19) |
| tests/extensions.rs `idle` module `IdleTest`, `run` | 45-166 (122) | Hand driver in the test file | 22 H (`idle`) |
| tests/watch.rs `WatchTest`, `run` | 56-203 (148) | Hand driver in the test file | 43 H |
| tests/server.rs `Link`, `backend`, `response` | 53-178 (126) | Hand driver of `ImapServerSession::resume`: each `Command` yield answered with canned responses (`backend` is that canned reply, not a store standing in for a host) | 25 H |
| tests/server.rs `Peer`, `Client::run` | 580-667 (88) | Hand driver of a client coroutine whose writes are fed to the `Link` above | 3 of the 25 H (rows below) |
| tests/append_peak.rs pump loop | in the test | Hand driver, inline | 1 G |
| tests/scripted/mod.rs `blocking`, `futures` catalogues (48-68), `replies`, `unread` (325-339) with tests/scripted/net.rs, random.rs, body.rs, watch.rs, time.rs | 36 + 382 | Fake: scripted modules serving an `app!` / `app_async!` catalogue | tests/client.rs 19, tests/failures.rs 3, tests/replies.rs 4 (top level) |
| tests/pim.rs `tcp`, `pass`, `random` modules, `app!`, `serve`, `commands`, `Host` | 58-467 | Fake: a blocking net module, a secret source and a random module in an `app!` catalogue, and a hand-written IMAP server on a loopback socket (`serve`) | tests/pim.rs 12 |
| tests/common/mod.rs | 830 | Integration harness: an `app!` catalogue over io-net-std, io-env-std, io-random-std, io-time-std | 10 I |

## Test code in production files

| File | Lines | Count | What | Removing it needs |
|---|---|---|---|---|
| src/rfc5256/sort.rs | 626-627 | 2 | `#[cfg(test)]` bump of `tests::STRIP_BLOB_CALLS` in `strip_blob`; the thread-local it bumps sits in the test module (654) | Rewrite `base_subject_work_is_linear_in_blobs` (685) on its output only, an input large enough that quadratic work never finishes, or drop it (question 2) |

No other seam: no scripted module, fake, test-only constructor or `#[cfg(test)]` item lives in src/ outside the test modules, and no Cargo feature exists for tests.

## Fakes in tests/

| File | Lines | What |
|---|---|---|
| tests/scripted/mod.rs | 48-68, 325-339 (36) | The `blocking` and `futures` test catalogues over the scripted modules, `replies` (catalogue plus session on `HANDLE`), `unread` |
| tests/scripted/net.rs | 126 | `NetReplies`, the net module of the test catalogues: canned reads, recorded writes, a failure and a hang on demand |
| tests/scripted/random.rs | 67 | `RandomScripted`, the random module: tags `A1`, `A2`, bytes 0, 1, 2, unavailable on demand |
| tests/scripted/body.rs | 65 | `Bodies`, the body module's sink and source |
| tests/scripted/watch.rs | 70 | `Watched`, the watch module keeping the events |
| tests/scripted/time.rs | 54 | `Clock`, a time module interrupting every sleep |
| tests/pim.rs | 58-467 (410) | `tcp` blocking net module, `pass` secret source, `random` module, the test `app!`, `serve` (a hand-written IMAP server on a loopback socket), `Host` |

All go with the C, P, U and D rows that use them; tests/client.rs, tests/failures.rs and tests/pim.rs then hold no test and are deleted.

## Rows

H rows are counted per file and helper above, not listed, except the ambiguous ones. The test names of each H file stay as they are wherever Q6 puts them; the first draft's target per test (the src/ file of the coroutine it drives) still holds for a move.

### tests/rfc3501.rs (D 5, U 9, H 107)

| Test | Cat | Reason | Target |
|---|---|---|---|
| `greeting_ok` | D | Same inline-CAPABILITY greeting as the scripted module test. | Delete; covered by tests/rfc3501.rs greeting::ok_with_inline_capability_returns_ok |
| `capability_ok` | D | Same CAPABILITY exchange as the scripted module test. | Delete; covered by tests/rfc3501.rs capability::data_capability_returns_capabilities |
| `greeting_with_capability_ok` | D | Same greeting asking capabilities, none written. | Delete; covered by tests/rfc3501.rs greeting::ok_with_inline_capability_returns_ok |
| `noop_ok` | D | Same NOOP exchange as the scripted module test. | Delete; covered by tests/rfc3501.rs noop::success_returns_ok |
| `list_decodes_mailbox_from_modified_utf7` | D | Same modified UTF-7 LIST row as the module test. | Delete; covered by tests/rfc3501.rs list::modified_utf7_names_are_decoded and src/rfc3501/mailbox.rs tests::decode_rfc3501_reference_vector |
| `capability::bare_capabilities_offer_only_the_login_command` | U | Calls a pure function, no host. | src/rfc3501/capability.rs `available_auth_mechanisms` |
| `capability::advertised_mechanisms_are_ordered_by_preference_with_login_last` | U | Calls a pure function, no host. | src/rfc3501/capability.rs `available_auth_mechanisms` |
| `capability::login_disabled_drops_the_login_command` | U | Calls a pure function, no host. | src/rfc3501/capability.rs `available_auth_mechanisms` |
| `capability::token_and_anonymous_mechanisms_are_recognised` | U | Calls a pure function, no host. | src/rfc3501/capability.rs `available_auth_mechanisms` |
| `raw::command_with_literal_is_parsed_for_its_tag` | U | Calls a pure function, no host. | src/rfc3501/raw.rs `imap_raw_tags` |
| `raw::missing_tag_is_rejected` | U | Fails on the command bytes before any request, decided by the tag parse. | src/rfc3501/raw.rs `imap_raw_tags` |
| `raw::duplicate_tag_is_rejected` | U | Fails on the command bytes before any request, decided by the tag parse. | src/rfc3501/raw.rs `imap_raw_tags` |
| `raw::unterminated_command_is_rejected` | U | Fails on the command bytes before any request, decided by the tag parse. | src/rfc3501/raw.rs `imap_raw_tags` |
| `raw::empty_input_is_rejected` | U | Fails on the command bytes before any request, decided by the tag parse. | src/rfc3501/raw.rs `imap_raw_tags` |

### tests/messages.rs (H 100)

No row: 55 H on `scripted::script`, 45 H on tests/scripted/stream.rs. Question 5 on the 15 renumbering rows of `fetch::`.

### tests/extensions.rs (D 1, U 5, H 63)

| Test | Cat | Reason | Target |
|---|---|---|---|
| `sort::fallback_sorts_subjects_by_base_subject_ignoring_case` | U | The order is the local sort's, the exchange is incidental. | src/rfc5256/sort.rs `local_sort` (SUBJECT key) |
| `sort::fallback_sorts_addresses_by_first_mailbox` | U | The order is the local sort's, the exchange is incidental. | src/rfc5256/sort.rs `sort_value` and `local_sort` (FROM/TO/CC keys) |
| `sort::fallback_ties_keep_sequence_order_when_reversed` | U | The order is the local sort's, the exchange is incidental. | src/rfc5256/sort.rs `local_sort` (REVERSE, ties) |
| `sort::fallback_date_falls_back_to_the_internal_date` | U | The key is chosen by the local sort, the exchange is incidental. | src/rfc5256/sort.rs `sort_value` (DATE key without a Date header) |
| `sort::fallback_date_ignores_a_wrong_weekday` | D | The weekday leniency is the date key's. | Delete; covered by src/rfc5256/sort.rs tests::date_sort_key_ignores_a_wrong_weekday |
| `sort::fallback_reverse_flips_order` | U | The order is the local sort's, the exchange is incidental. | src/rfc5256/sort.rs `local_sort` (REVERSE) |

### tests/auth.rs (H 47)

No row: 47 H on `scripted::script`.

### tests/watch.rs (H 43)

No row: 43 H on the in-file driver `run` (56-203).

### tests/client.rs (D 10, U 12, C 6, P 2)

Every test of this file but the error ones runs through the fake `blocking` or `futures` catalogue.

| Test | Cat | Reason | Target |
|---|---|---|---|
| `an_opened_session_runs_its_commands_on_its_stream` | D | Opens a session and runs commands through the catalogue, as the live flow does. | Delete; covered by tests/session.rs tcp_transport_connects_then_reads_the_greeting (H) and live tests/common/mod.rs `run_client` (gmail, outlook, stalwart) |
| `an_empty_scram_nonce_is_drawn_from_the_random_module` | D | The catalogue only answers the random request the session coroutine asks. | Delete; covered by tests/session.rs an_empty_scram_nonce_is_drawn_when_the_session_authenticates |
| `an_empty_scram_nonce_is_drawn_on_authenticate` | D | `imap_authenticate` hands the credentials to the SCRAM coroutine, which draws. | Delete; covered by tests/auth.rs auth_scram_sha_256::an_empty_nonce_is_drawn_from_the_host |
| `a_run_dropped_mid_command_loses_the_session` | D | The next command reading a stale response, then the session losing itself, are each covered. | Delete; covered by tests/replies.rs send::a_stale_completion_ends_no_command (H) and the `ImapSession::run` P rows |
| `a_command_future_is_send` | U | A compile-time property, checked with an `assert_send` helper. | src/client.rs tests: `assert_send` of the command coroutines; the `Send` of `run_traits!` futures is io-free's to test |
| `authenticate_runs_sasl_and_login_the_command` | D | Same LOGIN-credentials dispatch as the coroutine test. | Delete; covered by tests/rfc3501.rs authenticate::login_credentials_run_authenticate_login |
| `a_streamed_fetch_moves_its_body_through_the_body_module` | D | The body module only answers the body requests of the coroutine. | Delete; covered by tests/messages.rs fetch_stream::partial_body_in_header_read_chunks_then_streams |
| `a_batched_fetch_starts_each_body_with_its_uid` | D | The body module only answers the body requests of the coroutine. | Delete; covered by tests/messages.rs fetch_stream_batch::streams_two_bodies_routed_by_uid |
| `a_streamed_append_reads_its_message_from_the_body_module` | D | The body module only answers the body requests of the coroutine. | Delete; covered by tests/messages.rs append_stream::sync_success_with_appenduid_returns_pair |
| `a_short_streamed_message_loses_the_session` | D | Short message and lost connection are each covered. | Delete; covered by tests/messages.rs append_stream::short_stream_returns_short_message_error and tests/client.rs connection_is_lost_mid_response (U) |
| `a_watch_hands_its_events_to_the_watch_module` | D | The watch module only answers the event requests of the coroutine. | Delete; covered by tests/watch.rs a_resumed_fallback_watch_emits_what_changed_meanwhile and a_polling_watch_re_reads_instead_of_idling |
| `status_gives_the_response_code_of_a_refused_command` | U | Builds errors and reads `status`, no host. | src/client/error.rs `ImapClientError::status` |
| `status_gives_the_response_code_of_a_refused_session` | U | Builds errors and reads `status`, no host. | src/client/error.rs `ImapClientError::status` |
| `connection_is_lost_on_eof_bye_and_host_error` | U | Builds errors and reads `is_connection_lost`, no host. | src/client/error.rs `ImapClientError::is_connection_lost` |
| `connection_is_kept_on_a_refused_command` | U | Builds errors and reads `is_connection_lost`, no host. | src/client/error.rs `ImapClientError::is_connection_lost` |
| `connection_is_lost_mid_response` | U | Builds errors and reads `is_connection_lost`, no host. | src/client/error.rs `ImapClientError::is_connection_lost` |
| `failures_are_the_six_a_command_meets` | U | Pins the six failures the helper builds by scripting a NOOP. | src/client/error.rs tests, the six errors built by driving `imap_noop` by hand |
| `a_command_error_answers_status_and_connection_lost` | U | Every wrapping variant crossed with the six failures, read back through two pure methods. | src/client/error.rs `status` and `is_connection_lost`, errors from `imap_noop` driven by hand |
| `a_chained_command_error_answers_for_a_lost_stream_only` | U | Same, for the chained CAPABILITY variants. | src/client/error.rs `status` and `is_connection_lost` |
| `an_error_of_its_own_shape_answers_status_and_connection_lost` | U | Same, for the variants with their own shape. | src/client/error.rs `status` and `is_connection_lost` |
| `a_url_error_answers_status_and_connection_lost` | U | Builds URL errors and reads both answers, no host. | src/client/error.rs `status` and `is_connection_lost` |
| `a_tag_never_drawn_fails_the_command_unwritten` | C | The tag draw is a request of the command coroutine; the random answer fails it before a write. | src/send.rs `imap_send` (via `imap_noop`): random request answered with an error, no write; then src/client/error.rs U that this error does not lose the connection |
| `a_tag_never_drawn_fails_a_streamed_fetch_unwritten` | C | Same for a coroutine drawing its own tag. | src/rfc3501/fetch_stream.rs `imap_message_fetch_stream`: random request answered with an error, no write |
| `a_tag_never_drawn_fails_starttls_unwritten` | C | Same for STARTTLS drawing after the greeting. | src/rfc3501/starttls.rs `imap_start_tls`: random request answered with an error, no write |
| `a_session_failing_to_start_closes_its_stream` | C | The close on failure sits in the body of `ImapRun::imap_session_open`, inside `run_traits!`. | Body of `imap_session_open` in src/client.rs moved to a crate coroutine (sketch `imap_client_session_open(io, transport, sasl, opts)`), driven by hand: BYE greeting, then a Close request on the handle |
| `a_random_module_failing_writes_no_authenticate` | C | The random failure and the close are requests of the session start. | Same crate coroutine as a_session_failing_to_start_closes_its_stream: random answered with an error, no AUTHENTICATE written, then Close |
| `a_lost_session_refuses_every_command_unwritten` | P | The lost flag is the session's failure policy. | `ImapSession::run` (src/client.rs), already a pure step over a command future: unit test with ready futures, no I/O |
| `a_refused_command_keeps_the_session` | P | The lost flag is the session's failure policy. | `ImapSession::run` with a ready `Err` of a NO |
| `a_failing_sink_fails_the_command_with_its_error` | C | A body request answered with an error fails the fetch. | src/rfc3501/fetch_stream.rs `imap_message_fetch_stream`: body request answered with an error, the error as source |
| `a_streamed_append_over_u32_fails_before_writing` | U | Through the fake catalogue; the length check sits in the `run_traits!` body of `ImapBodyRun::imap_message_append_stream` (src/client.rs), not in the coroutine, which takes a `u32`. | Extract the check (sketch `imap_append_literal_len(len: usize) -> Result<u32, ImapClientError>`) and test it pure; the first draft targeted the coroutine, which cannot see the length |

### tests/replies.rs (U 1, H 24, C 4)

The 24 H rows are the `send` module on `scripted::script` and `scripted::run`.

| Test | Cat | Reason | Target |
|---|---|---|---|
| `send::status_code_bytes_spell_the_wire_code` | U | Decodes a line with the codec and reads the code back, no host. | src/send.rs `ImapStatusError::code_bytes` |
| `a_response_ends_the_same_whatever_the_reads` | C | Through the fake catalogue (`replies`); what it pins is the framing of the read buffer kept across two coroutines, the reads cut at every octet. | src/send.rs `imap_receive`: `imap_greeting_get` then `imap_message_fetch` driven by hand over one read buffer (`Scripted` keeps it), each cut answered as its own read |
| `bytes_past_a_completion_reach_the_next_command` | C | Through the fake catalogue; the bytes past a completion stay in the buffer for the next coroutine. | src/send.rs `imap_receive`: two `imap_noop` driven by hand over one buffer, the untagged line read with the first completion reaching the second |
| `raw_leaves_the_bytes_past_its_completion_unread` | C | Through the fake catalogue; the same for RAW. | src/rfc3501/raw.rs `imap_raw` then `imap_noop` driven by hand over one buffer |
| `the_end_of_the_stream_fails_the_next_command` | C | Through the fake catalogue; the end of the stream fails the next command and loses the connection. | src/send.rs `imap_send` via `imap_noop` driven by hand, its read answered with nothing; `is_connection_lost` of the error is a U row of src/client/error.rs already |

### tests/server.rs (H 25)

22 H on the in-file `Link` driver of `ImapServerSession`; its `backend` is the canned answer to each `Command` yield, in process, so a hand driver under the correction, not a fake store. Three rows are ambiguous:

| Test | Cat | Reason | Target |
|---|---|---|---|
| `client_coroutines_against_the_server` | H | Both ends driven by hand in process: `Client::run` resumes a client coroutine and feeds its writes to the crate's own `ImapServerSession`, whose `Command` yields `backend` answers. The peer is production code of this crate, not a hand-written one. | Stays with the other server rows under Q6 (src/server.rs test module, or tests/); question 3 |
| `client_literal_login_against_the_server` | H | Same pairing, an 8-bit password in a literal. | Same |
| `client_idle_against_the_server` | H | Same pairing, an IDLE pushed by the server and ended by DONE. | Same |

### tests/session.rs (U 2, H 13)

13 H on `scripted::script` (`imap_session_open`, `imap_session_connect`, `imap_session_start`).

| Test | Cat | Reason | Target |
|---|---|---|---|
| `urls_map_onto_transports` | U | Pure URL mapping, no host. | src/session.rs `ImapSessionTransport::from_url` |
| `url_errors_show_scheme_host_and_port_only` | U | Pure URL mapping and error text, no host. | src/session.rs `ImapSessionTransport::from_url` |

### tests/pim.rs (D 3, U 2, C 3, P 6)

Every row but the two U runs `ImapPimBackend` in a test `app!` over a blocking loopback net module against `serve`, a hand-written IMAP server on a loopback socket: a fake host module and a fake peer. The end-to-end run of the backend becomes integration on Stalwart (gap 1).

| Test | Cat | Reason | Target |
|---|---|---|---|
| `the_backend_states_message_add_only` | U | The capability set is static, no server needed. | src/pim.rs `ImapPimBackend` capabilities (MAIL_MESSAGE_ADD, no MAIL_SUBMIT) |
| `a_flag_imap_cannot_carry_is_refused_before_any_io` | U | The mailbox and flag checks run before any request. | Input check of `imap_pim_message_add` extracted (sketch `imap_pim_message_input(&PimMailMessageAddParams) -> Result<(Mailbox, Vec<Flag>), PimError>`) in src/pim/message_add.rs |
| `a_sent_copy_is_filed_through_pim_mail_send` | D | The copy routing is io-pim's; the IMAP part is APPENDUID becoming the id. | Delete; covered by io-pim tests/send.rs a_copy_not_filed_by_the_submission_is_added_once_sent and tests/extensions.rs appenduid::success_with_appenduid_returns_pair, plus a new C on `imap_pim_message_add` (APPENDUID to id) |
| `three_instances_on_three_threads_add_every_message_once` | D | The pool is io-pim's `PimPool`, the batch loop is the test's own helper. | Delete; covered by io-pim tests/pool.rs a_warm_pool_hands_out_idle_ones_first_up_to_its_maximum |
| `a_first_authentication_failing_stops_the_batch` | D | Stopping the batch is the test helper's policy, not io-imap's. | Delete; the forget-on-refusal part is the P decision above, the pool is io-pim tests/pool.rs |
| `two_additions_share_one_session_and_one_password_run` | P | Session reuse after a NOOP is the backend's session policy; one password run is io-pim's memo. | Pure decision (sketch below) for the reuse; the memo is covered by io-pim tests/secret.rs a_memo_runs_a_command_once_for_every_backend_naming_it |
| `a_session_the_server_dropped_is_reopened` | P | A kept session failing its NOOP is closed and reopened. | `imap_pim_session_fate(lent, ImapPimOutcome::NoopFailed) -> Close` |
| `a_session_failing_to_start_closes_its_handle_and_forgets_the_password` | P | A start failure closes the handle and forgets a refused secret. | `imap_pim_session_fate(false, ImapPimOutcome::StartFailed(&err)) -> CloseAndForget` over the pure `imap_pim_auth_refused` (src/pim/sasl.rs) |
| `a_refused_append_keeps_the_session` | P | A NO or BAD to APPEND keeps the session. | `imap_pim_session_fate(lent, ImapPimOutcome::Appended(&Err(NO))) -> Keep` |
| `a_plain_addition_asks_no_random_bytes` | C | The SASL build of PLAIN asks no random request. | src/pim/sasl.rs `imap_pim_sasl` driven by hand: PLAIN yields only the secret request |
| `a_scram_nonce_is_the_random_bytes_of_the_host` | C | The SASL build of SCRAM asks 18 random bytes and base64s them as the nonce. | src/pim/sasl.rs `imap_pim_sasl` driven by hand: random request answered with known bytes, nonce checked |
| `a_scram_addition_fails_on_a_host_without_random_bytes` | C | A random failure fails the SASL build before any connection, and forgets no secret. | src/pim/sasl.rs `imap_pim_sasl`: random answered with an error; the no-forget part is the P decision (only a refused authentication forgets) |
| `a_lent_session_is_used_and_left_open` | P | A lent session is neither checked nor ended. | `imap_pim_session_fate(true, ...)` never Close; `imap_pim_close` skipping a lent session as a pure filter |
| `a_lent_session_failing_is_dropped_not_closed` | P | A lent session failing is dropped, not closed. | `imap_pim_session_fate(true, ImapPimOutcome::Appended(&Err(EOF))) -> Drop` |

### tests/failures.rs (C 3)

All three run through `Client::new`, which builds the fake `blocking` catalogue (`replies`).

| Test | Cat | Reason | Target |
|---|---|---|---|
| `a_failed_command_names_itself_and_says_each_level_once` | C | A matrix of every command coroutine against six failure replies, then the client error chain read back. | src/client/error.rs tests: each command coroutine driven by hand with each failure reply, the `ImapClientError` chain checked (needs the shared hand driver, see questions) |
| `a_chained_id_fails_in_the_command_variant` | C | The ID chained after LOGIN or AUTHENTICATE fails in the command variant. | src/rfc3501/login.rs `imap_login` and src/rfc3501/authenticate.rs `imap_authenticate`: chained ID answered NO |
| `a_refused_fallback_search_is_the_search_step_of_the_sort` | C | The fallback SEARCH refused fails the SORT at its search step. | src/rfc5256/sort.rs `imap_message_sort`: fallback SEARCH answered NO |

### tests/append_peak.rs (G 1)

| Test | Cat | Reason | Target |
|---|---|---|---|
| `buffered_append_adds_one_copy_of_the_message` | G | A counting `#[global_allocator]` measures the peak heap of a buffered APPEND; ruling 9 names this file. | Stays in tests/, alone in its binary. Already drives `imap_message_append` by hand (its own pump loop), no fake: nothing to rewrite |

### Integration (I 10)

All `#[ignore]`d, run by .github/workflows/tests.yml with `--ignored`, one job each, secrets from the repository.

| Test | Cat | Real thing | Covers |
|---|---|---|---|
| tests/gmail.rs `gmail` | I | Gmail app-password account, imap.gmail.com | LOGIN flow (`run_imaps`) |
| tests/gmail.rs `oauth_xoauth2` | I | Workspace account google@pimalaya.org, token from `IMAP_GOOGLE_SERVICE_ACCOUNT_KEY` | Every advertised command (`run_client`), a polling watch beside it |
| tests/gmail.rs `oauth_oauthbearer` | I | Same account | OAUTHBEARER open, NOOP, LOGOUT |
| tests/gmail.rs `oauth_xoauth2_rejected` | I | imap.gmail.com, a bogus token | XOAUTH2 refusal |
| tests/outlook.rs `oauth_xoauth2` | I | Microsoft account microsoft@pimalaya.onmicrosoft.com | `run_client` |
| tests/outlook.rs `oauth_appenduid` | I | Same account | APPENDUID |
| tests/outlook.rs `oauth_xoauth2_rejected` | I | outlook.office365.com, a bogus token | XOAUTH2 refusal |
| tests/stalwart.rs `stalwart` | I | Stalwart container (tests/stalwart.sh), plain IMAP on 143 | LOGIN flow (`run_imap`) |
| tests/stalwart.rs `stalwart_client` | I | Same container | `run_client` with AUTHENTICATE PLAIN |
| tests/fastmail.rs `fastmail` | I | Fastmail test account, imap.fastmail.com | LOGIN flow (`run_imaps`) |

`run_client` (tests/common/mod.rs) covers CAPABILITY, NOOP, raw, ID, ENABLE, LIST, LSUB, STATUS, CREATE, RENAME, SUBSCRIBE, UNSUBSCRIBE, SELECT, EXAMINE, CHECK, CLOSE, UNSELECT, EXPUNGE, UID EXPUNGE, APPEND (buffered and streamed), FETCH (buffered, streamed, batched), SEARCH, STORE, COPY, MOVE, SORT, THREAD, a polling watch from no state, and LOGOUT, each where advertised.

## Pure decision of the pim backend (P rows)

The kept-session policy of src/pim/session.rs and src/pim/message_add.rs is spread over three coroutines. One pure decision covers the six P rows of tests/pim.rs:

```rust
pub(crate) enum ImapPimOutcome<'a> {
    NoopFailed,
    StartFailed(&'a ImapSessionOpenError),
    Appended(&'a Result<(), ImapCommandError>),
}

pub(crate) enum ImapPimSessionFate { Keep, Close, CloseAndForget, Drop }

pub(crate) fn imap_pim_session_fate(lent: bool, outcome: ImapPimOutcome<'_>) -> ImapPimSessionFate
```

The coroutines then do what the fate says; `imap_pim_auth_refused` (src/pim/sasl.rs) is already pure and feeds `CloseAndForget`. The two P rows of tests/client.rs need no extraction: `ImapSession::run` (src/client.rs) is already a pure step over a command future, tested with ready futures.

## Integration gaps (ruling 8)

1. The io-pim backend end to end: `ImapPimBackend` message add on the Stalwart container (two additions on one session, a flagged message, APPENDUID becoming the id, a wrong password forgetting the secret), then on the Fastmail account. Today only the fake server of tests/pim.rs runs it.
2. Fastmail runs the LOGIN flow only: `run_client` with AUTHENTICATE PLAIN on the Fastmail account (QRESYNC, CONDSTORE, MOVE, SORT, THREAD as advertised).
3. The watch live is a polling watch from no state: an IDLE watch and a watch resumed from a state (QRESYNC and the fallback) on Stalwart and Fastmail.
4. STARTTLS has no live run: a STARTTLS listener in the Stalwart container (its certificate trusted by the test, if io-net-std's profile allows a root of its own), or Outlook on outlook.office365.com:143 with the Microsoft account.
5. AUTHENTICATE LOGIN and PLAIN without SASL-IR, and the LOGIN command over `run_client`, on Stalwart.
6. A refused authentication on Stalwart (wrong password): the status and code reach the caller and the session open closes its stream.
7. SCRAM-SHA-256 and ANONYMOUS: no family container or account is known to advertise them; check Stalwart's AUTH list before planning (question 6).
8. The server feature (`ImapServerSession`) has no real client to run against in the family containers: no gap to fill there, its tests stay H.

## Owner questions

1. Q6 (family, not decided here): where the 422 H rows go. Five drivers serve them: tests/scripted/mod.rs (389 lines, 287 rows), tests/scripted/stream.rs (205, 45 rows), and the in-file drivers of tests/extensions.rs `idle` (122, 22 rows), tests/watch.rs (148, 43 rows) and tests/server.rs (126 + 88, 25 rows). A move to src/ puts the shared two either in a `#[cfg(test)] mod tests;` sibling of src/lib.rs (src/tests.rs, used through `crate::tests`) or copied per test module (about 40 modules).
2. src/rfc5256/sort.rs seam (626-627): rewrite `base_subject_work_is_linear_in_blobs` on its output with an input large enough that quadratic work never finishes (no counter, no timing), or drop the regression test?
3. tests/server.rs: the three client-against-server rows pair a client coroutine with the crate's own server session, both driven by hand, `backend` answering in process. Read as H here, not a fake; confirm.
4. `a_command_future_is_send` (U): once the fake `futures` catalogue goes, only the `Send` of the command coroutines can be asserted in src/client.rs; the `Send` of the `run_traits!` futures is io-free's to test. Accept the narrower test, or keep one async catalogue over io-net-std for it?
5. The 15 renumbering rows of tests/messages.rs `fetch::` (EXPUNGE and VANISHED between lines) and the re-read rows of tests/watch.rs are H; they could be U on `Placing::of` and `place` (src/rfc3501/fetch.rs), smaller but no longer pinning the decoding of the lines.
6. SCRAM-SHA-256 and STARTTLS live: which container or account should carry them (gaps 4 and 7)?
7. The D rows were judged from the test names, doc comments and bodies; each cover is checked to fail under the same mutation before its duplicate is deleted (tasks.md), and a D whose cover does not hold turns C or H.
