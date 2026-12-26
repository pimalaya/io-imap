---
cairn: tasks
change: two-level-tests
---

- [x] Owner rulings: Q6 settled by family ruling 10 (the H rows stay in tests/ on the shared drivers); the local questions 2, 4 and 6 stay open (below)
- [x] Record the test counts per binary (`cargo test --all-features` and the default features) as the baseline, 2026-12-14
- [x] Check each D row's cover exists and runs, then delete the 19 D tests (pairs below)
- [x] U rows into the `mod tests` of their files: `available_auth_mechanisms`, `imap_raw_tags`, `ImapStatusError::code_bytes`, `ImapSessionTransport::from_url`, `local_sort` and `sort_value`, `ImapClientError::status` and `is_connection_lost` (errors built by driving `imap_noop` and `imap_logout` by hand), the pim capability set, the extracted `imap_pim_message_input`, the extracted `imap_append_literal_len`, `qresync_parameters`
- [x] P rows: unit tests of `ImapSession::run` with ready futures; `imap_pim_session_fate` extracted from src/pim/session.rs and src/pim/message_add.rs, the coroutines doing what it says, one test per P row
- [x] Move the body of `ImapRun::imap_session_open` (src/client.rs) into the crate coroutine `imap_client_session_open`, its close on a failed start and on a failed nonce draw covered by hand
- [x] C rows driven by hand: the tag draw failing `imap_send` (tests/replies.rs), `imap_message_fetch_stream` (tests/messages.rs) and `imap_start_tls` (tests/rfc3501.rs) unwritten; a sink failing `imap_message_fetch_stream` (tests/messages.rs); the four buffer rows of tests/replies.rs on one read buffer across coroutines (`Host`); the three tests/failures.rs rows on `Host`; `imap_pim_sasl` (PLAIN asks no random bytes, SCRAM nonce from the host, random failure) and `imap_pim_message_add` (APPENDUID becomes the id) in src/pim
- [x] H rows left in tests/ on the shared drivers (ruling 10), names kept; `Step::Unavailable` added to `Scripted` and to the stream driver
- [ ] Remove the seam of src/rfc5256/sort.rs (`STRIP_BLOB_CALLS`) and rewrite or drop `base_subject_work_is_linear_in_blobs`: waits for the owner (question 2)
- [x] Delete the fakes: tests/scripted/body.rs, watch.rs, time.rs, the `blocking` catalogue, `replies`, `unread` and `new_buffers` of tests/scripted/mod.rs, tests/pim.rs whole; the dev-dependencies io-pim and io-process dropped (the stalwart pim test uses the optional io-pim)
- [ ] tests/client.rs `a_command_future_is_send` and the fake it runs on (tests/scripted/net.rs, random.rs, the `futures` catalogue): waits for the owner (question 4)
- [x] tests/append_peak.rs stays alone in its binary (G, ruling 9), unchanged
- [x] Integration gaps written, CI-only: the io-pim backend on Stalwart (`stalwart_pim_backend`, the CI job now runs `--features pim`), `run_client` with PLAIN on Fastmail (`fastmail_client`), a watch resumed from its state on Stalwart and Fastmail (`run_watch_resume`), the LOGIN command over `run_client` and AUTHENTICATE LOGIN and PLAIN with and without the initial response on Stalwart, a refused password on Stalwart
- [ ] Integration gaps left: an IDLE watch live (io-net-std offers no way to interrupt the pending read of an IDLE but its read deadline, whose effect on a waiting watch is untested); STARTTLS and SCRAM-SHA-256 live (question 6)
- [x] Gates: `cargo fmt --check`, `cargo clippy --all-targets --all-features -- -D warnings` and with the default features, `cargo test --all-features` and the default features, `cargo deny check`; counts per binary before and after, every test that went named (log of 2026-12-14)
- [x] Spec: cairn/spec/testing.md rewritten (delta.md), CONTRIBUTING (Stalwart command), log cairn/log/2026-12-14-two-level-tests.md; no CHANGELOG entry, nothing public changed
- [ ] Archive the change once the owner rules on questions 2, 4 and 6

## D covers

| Row | Covering test |
|---|---|
| tests/rfc3501.rs `greeting_ok` | tests/rfc3501.rs `greeting::ok_with_inline_capability_returns_ok` |
| tests/rfc3501.rs `capability_ok` | tests/rfc3501.rs `capability::data_capability_returns_capabilities` |
| tests/rfc3501.rs `greeting_with_capability_ok` | tests/rfc3501.rs `greeting::ok_with_inline_capability_returns_ok` |
| tests/rfc3501.rs `noop_ok` | tests/rfc3501.rs `noop::success_returns_ok` |
| tests/rfc3501.rs `list_decodes_mailbox_from_modified_utf7` | tests/rfc3501.rs `list::modified_utf7_names_are_decoded`, src/rfc3501/mailbox.rs `tests::decode_rfc3501_reference_vector` |
| tests/extensions.rs `sort::fallback_date_ignores_a_wrong_weekday` | src/rfc5256/sort.rs `tests::date_sort_key_ignores_a_wrong_weekday` |
| tests/client.rs `an_opened_session_runs_its_commands_on_its_stream` | tests/session.rs `tcp_transport_connects_then_reads_the_greeting`, tests/common/mod.rs `run_client` (live) |
| tests/client.rs `an_empty_scram_nonce_is_drawn_from_the_random_module` | tests/session.rs `an_empty_scram_nonce_is_drawn_when_the_session_authenticates` |
| tests/client.rs `an_empty_scram_nonce_is_drawn_on_authenticate` | tests/auth.rs `auth_scram_sha_256::an_empty_nonce_is_drawn_from_the_host` |
| tests/client.rs `a_run_dropped_mid_command_loses_the_session` | tests/replies.rs `send::a_stale_completion_ends_no_command`, src/client.rs `tests::a_lost_session_refuses_every_command_unwritten` |
| tests/client.rs `authenticate_runs_sasl_and_login_the_command` | tests/rfc3501.rs `authenticate::login_credentials_run_authenticate_login` |
| tests/client.rs `a_streamed_fetch_moves_its_body_through_the_body_module` | tests/messages.rs `fetch_stream::partial_body_in_header_read_chunks_then_streams` |
| tests/client.rs `a_batched_fetch_starts_each_body_with_its_uid` | tests/messages.rs `fetch_stream_batch::streams_two_bodies_routed_by_uid` |
| tests/client.rs `a_streamed_append_reads_its_message_from_the_body_module` | tests/messages.rs `append_stream::sync_success_with_appenduid_returns_pair` |
| tests/client.rs `a_short_streamed_message_loses_the_session` | tests/messages.rs `append_stream::short_stream_returns_short_message_error`, src/client/error.rs `tests::connection_is_lost_mid_response` |
| tests/client.rs `a_watch_hands_its_events_to_the_watch_module` | tests/watch.rs `a_resumed_fallback_watch_emits_what_changed_meanwhile`, `a_polling_watch_re_reads_instead_of_idling` |
| tests/pim.rs `a_sent_copy_is_filed_through_pim_mail_send` | io-pim tests/send.rs `a_copy_not_filed_by_the_submission_is_added_once_sent`, tests/extensions.rs `appenduid::success_with_appenduid_returns_pair`, src/pim/message_add.rs `tests::the_appenduid_is_the_id_of_the_message_added` |
| tests/pim.rs `three_instances_on_three_threads_add_every_message_once` | io-pim tests/pool.rs `a_warm_pool_hands_out_idle_ones_first_up_to_its_maximum` |
| tests/pim.rs `a_first_authentication_failing_stops_the_batch` | src/pim/session.rs `tests::a_refused_authentication_closes_the_session_and_forgets_the_secret`, io-pim tests/pool.rs |

The one-password-run half of tests/pim.rs `two_additions_share_one_session_and_one_password_run` is covered by io-pim tests/secret.rs `a_memo_runs_a_command_once_for_every_backend_naming_it`.

## Moves

| From | To |
|---|---|
| tests/rfc3501.rs `capability::` 4 U rows | src/rfc3501/capability.rs `tests::`, same names |
| tests/rfc3501.rs `raw::` 5 U rows | src/rfc3501/raw.rs `tests::`, same names, on `imap_raw_tags` |
| tests/extensions.rs `sort::fallback_*` 5 U rows | src/rfc5256/sort.rs `tests::`, same names, on `local_sort` |
| tests/session.rs `urls_map_onto_transports`, `url_errors_show_scheme_host_and_port_only` | src/session.rs `tests::`, same names |
| tests/replies.rs `send::status_code_bytes_spell_the_wire_code` | src/send.rs `tests::`, same name |
| tests/client.rs 10 error U rows (`status_gives_*` 2, `connection_is_*` 3, `failures_are_the_six_a_command_meets`, `a_command_error_answers_status_and_connection_lost`, `a_chained_command_error_answers_for_a_lost_stream_only`, `an_error_of_its_own_shape_answers_status_and_connection_lost`, `a_url_error_answers_status_and_connection_lost`) | src/client/error.rs `tests::`, same names |
| tests/client.rs `a_streamed_append_over_u32_fails_before_writing` | src/client.rs `tests::`, same name, on `imap_append_literal_len` |
| tests/client.rs `a_lost_session_refuses_every_command_unwritten`, `a_refused_command_keeps_the_session` (P) | src/client.rs `tests::`, same names |
| tests/client.rs `a_session_failing_to_start_closes_its_stream` (C) | src/client.rs `tests::`, same name |
| tests/client.rs `a_random_module_failing_writes_no_authenticate` (C) | src/client.rs `tests::a_failed_nonce_draw_writes_no_authenticate` |
| tests/client.rs `a_tag_never_drawn_fails_the_command_unwritten` (C) | tests/replies.rs `send::`, same name |
| tests/client.rs `a_tag_never_drawn_fails_a_streamed_fetch_unwritten`, `a_failing_sink_fails_the_command_with_its_error` (C) | tests/messages.rs `fetch_stream::`, same names |
| tests/client.rs `a_tag_never_drawn_fails_starttls_unwritten` (C) | tests/rfc3501.rs `starttls::`, same name |
| tests/pim.rs `the_backend_states_message_add_only` (U) | src/pim.rs `tests::`, same name |
| tests/pim.rs `a_flag_imap_cannot_carry_is_refused_before_any_io` (U) | src/pim/message_add.rs `tests::`, same name, on `imap_pim_message_input` |
| tests/pim.rs `a_plain_addition_asks_no_random_bytes`, `a_scram_nonce_is_the_random_bytes_of_the_host`, `a_scram_addition_fails_on_a_host_without_random_bytes` (C) | src/pim/sasl.rs `tests::`, same names |
| tests/pim.rs `two_additions_share_one_session_and_one_password_run` (P) | src/pim/session.rs `tests::a_kept_session_is_checked_before_reuse` |
| tests/pim.rs `a_session_the_server_dropped_is_reopened` (P) | src/pim/session.rs `tests::a_session_failing_its_check_is_closed` |
| tests/pim.rs `a_session_failing_to_start_closes_its_handle_and_forgets_the_password` (P) | src/pim/session.rs `tests::a_refused_authentication_closes_the_session_and_forgets_the_secret` |
| tests/pim.rs `a_refused_append_keeps_the_session`, `a_lent_session_is_used_and_left_open`, `a_lent_session_failing_is_dropped_not_closed` (P) | src/pim/session.rs `tests::`, same names |
| tests/replies.rs 4 top-level C rows, tests/failures.rs 3 C rows | rewritten in place on `Host`, same names |
