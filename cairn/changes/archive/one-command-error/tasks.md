---
cairn: tasks
change: one-command-error
---

- [x] Pin written first and seen passing on the code before the change: tests/failures.rs `a_failed_command_names_itself_and_says_each_level_once`, every command a client runs on the command exchange (42 cases with SCRAM, 244 pairs of a command and a reply: the 23 commands with no failure of their own, the APPENDUID twin, CAPABILITY, FETCH, THREAD, SORT and both steps of its fallback, LOGIN, the six mechanisms, LOGOUT, the CAPABILITY and the ID chained after a LOGIN and after an AUTHENTICATE) against a NO, a BAD, a BYE, a continuation request in place of the completion, the end of the stream and a response that does not decode, asserting the chain of messages, the status and the lost connection, naming no per-command error type
- [x] Pins of the three places where a `?` picked a variant by type, seen passing on the code before the change: `a_refused_chained_id_is_not_a_refused_authentication` (LOGIN and AUTHENTICATE PLAIN, `ServerId`, no status, connection kept), `a_refused_fallback_search_is_the_search_step_of_the_sort` (`Search`), `watch::tests::a_refused_enable_fails_the_watch_at_its_enable_step` (`Enable`)
- [x] Pins of the two exchanges a scripted client cannot run, seen passing on the code before the change: `rfc2177::idle::tests::a_failed_idle_names_itself_and_says_each_level_once` (13 rows) and `rfc3501::append_stream::tests::a_failed_append_names_itself_and_says_each_level_once` (11 rows)
- [x] `ImapCommandError`, `ImapCommandFailure`, `imap_send_ok`, `imap_send_ok_with`, `ImapSendOutput::completed(command)` and `code` in the send module
- [x] The 23 coroutines return the common error, their enums and the alias removed, their tests changing their constructors only
- [x] `ImapClientError::Command` in place of the 23 variants
- [x] CAPABILITY, FETCH and THREAD hold `Command`; then LOGOUT, the streamed APPEND and IDLE, naming their command themselves
- [x] LOGIN and the six mechanisms hold `Command` beside `ServerId`, `ImapAuthFailure` with `COMMAND` and `server_id`, `imap_auth_done` taking the constructor of the ID; SORT holds `Command` beside `Search`; the watch maps its EXAMINE and its ENABLE by name
- [x] The trait `ImapCommandError` and `imap_command_error!` removed; the refusal match of src/pim.rs; the header of src/lib.rs and the docs of the send module and of the client error
- [x] `ImapCommandFailure::No` and `Bad` boxing their status, `ImapClientError` having passed the 128 bytes of clippy's `result_large_err`
- [x] The table tests of src/client.rs re-shaped, constructors only: the fourth test and the answer constants are byte for byte those of before
- [x] The pins fail on a changed answer, checked once each and reverted: `EXPUNGE` for `UID EXPUNGE`, the ID of a LOGIN and of a PLAIN routed into `Command`, the SEARCH of a fallback routed into `Command`, the ENABLE of a watch routed into `Examine`, the old message of IDLE
- [x] CHANGELOG, spec folded (coroutines, std-client, mailbox-watch), log written
- [x] Gate: fmt, clippy on all targets with warnings denied on eleven feature sets, the tests with all features and on the default, `std` and `std,pim` sets, the three checks without default features, rustdoc with warnings denied
