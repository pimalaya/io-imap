---
cairn: tasks
change: scram-nonce-drawn-by-the-coroutine
---

- [x] Draw an empty nonce in `imap_auth_scram_sha256`, `Random` error, `EmptyNonce` and `sasl_check` removed
- [x] `ImapAuthenticateIo`, `ImapSessionIo` on it, `Random(RandomBytes)` in `Imap`
- [x] Hand-pumped hosts (tests, examples, session doc) answer `Random`; catalogues (tests, examples) name a random module
- [x] Tests: the coroutine, the session opening, the `imap_authenticate` command and a failing random module, each failing against the code before
- [x] Docs, README, CHANGELOG, spec, log
