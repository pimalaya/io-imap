---
cairn: tasks
change: the-chained-id-fails-as-a-command
---

- [x] Consumers checked: no `ServerId` and no reading of a login error's status in himalaya, neverest, android, sirup, carillon
- [x] `ServerId` removed from LOGIN and the six mechanisms, `ImapAuthFailure::server_id` removed, `imap_auth_done` bounded by `From<ImapCommandError>`
- [x] tests/failures.rs: the chained ID cases of `a_failed_command_names_itself_and_says_each_level_once` run on the failures of any command (status on NO and BAD, BYE losing the connection), and `a_chained_id_fails_in_the_command_variant` replaces `a_refused_chained_id_is_not_a_refused_authentication`; both fail on the code before the change
- [x] tests/client.rs: the ID cases leave `a_chained_command_error_answers_for_a_lost_stream_only`
- [x] Spec folded (coroutines, commands), log, CHANGELOG
- [x] Gate: fmt, clippy on all targets and features with warnings denied, the tests with all features (576), the build without default features
