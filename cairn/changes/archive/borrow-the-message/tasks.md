---
cairn: tasks
change: borrow-the-message
---

- [x] Prototype over the four repositories, report to the owner (2026-12-06)
- [x] Owner: accepted (2026-12-06)
- [x] Test seen failing on the previous code: tests/append_peak.rs with its caller keeping the message, which had to clone it (a peak of 16 MiB for 8 MiB)
- [x] `imap_message_append` borrows its message
- [x] `ImapClient::append` and its async twin pass the slice on
- [x] The io-pim backend hands APPEND the bytes of the params
- [x] Tests and examples lend their messages
- [x] Spec folded (coroutines, pim-backend), log written, CHANGELOG
- [x] Gate: fmt, clippy on all targets, tests with all features and with the default ones, the checks without default features
- [ ] Re-lock on io-pim once its change of the same id is pushed: until then the tree builds only with a path override to it
