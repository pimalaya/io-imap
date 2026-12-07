---
cairn: tasks
change: family-rulings-2026-12-07
---

- [x] Baseline on `coroutine-v2` (648d66d): 573 passed and 10 ignored (465 unit, 58 integration, 50 doc), guard 161 hits
- [x] Ruling 1: scripted hosts to tests/scripted/, public-API tests to tests/ (new binaries auth, client, extensions, messages, session, watch; send tests into replies, command tests into rfc3501), private-item tests kept in src/
- [x] Ruling 2: `ImapClientStdConnectOptions` renamed `ImapClientConnectOptions`, examples, tests, docs and spec followed
- [x] Ruling 3: client.rs split into client/error.rs, client/std.rs, client/connect.rs, `connect` feature, `prepare`, re-exports removed
- [x] The pim split: pim/sasl.rs, pim/message_add.rs, pim/session.rs
- [x] Ruling 5: module headers, import order and item order, guard at 0
- [x] Gate: tests, clippy, the feature checks, fuzz, docs, cairn verify, fmt
- [x] Delta folded into cairn/spec, log 2026-12-07-family-rulings-2026-12-07, archived
