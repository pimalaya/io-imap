---
cairn: tasks
change: pre-merge-review
---

- [x] thiserror removed: every error written by hand, each `Display` saying its own level, the `Net` variants no longer repeating "network request failed"; `send::tests::a_failure_chain_says_each_level_once` (failed on the old code: `IMAP SELECT failed: IMAP network request failed`)
- [x] `ImapClientError::ConnectionLost`; `ImapClientStd` refuses `run`, the streamed bodies and the watch after a lost connection; trait docs and `is_connection_lost` doc; `client::tests::a_late_response_answers_no_later_command` (failed on the old code: the second LIST returned `[Ghost, INBOX]`)
- [x] `ImapSessionOpenError::CleartextAuth`, `ImapSessionOpenOptions::allow_cleartext_auth`; `session::tests::plain_over_cleartext_is_refused_and_allowed_on_demand` and `every_mechanism_disclosing_a_credential_is_refused_over_cleartext` (both failed on the old code: the PLAIN credentials were written), `a_protected_transport_carries_plain_without_asking`; the loopback tests (tests/pim.rs, the Stalwart live helper) allow cleartext
- [x] `ImapClientStd::mailbox_watch`
- [x] io-proxy pin; Cargo.lock on io-free 45a7cce, pimalaya-stream 0f0ab49, io-proxy 14c92a2, io-pim 0068b18; fuzz/Cargo.lock on io-free 45a7cce; `cargo tree -d` lists no family crate twice
- [x] CONTRIBUTING.md feature matrix; message-fetch.md and message-sort.md name `imap_message_fetch_first` and `imap_message_sort`; the "master" test docs reworded
- [x] CHANGELOG `[Unreleased]` folded
- [ ] MSRV 1.92: refused by the permission layer, left to the controller
- [x] Cleartext refusal withdrawn by the owner the same day (2026-12-06): a user who writes `imap://` without STARTTLS chose cleartext, so the session does what the configuration says, as on master; the variant, the option, the check and their three tests are gone (cairn/log/2026-12-06-cleartext-refusal-withdrawn.md)
