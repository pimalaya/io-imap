---
cairn: tasks
change: random-bytes
---

- [x] Owner: the nonce comes from a randomness request answered by the host (2026-12-06)
- [x] Cargo.lock on io-free 840cad1
- [x] Tests first, seen failing on the previous code (tests/pim.rs): the nonce the host drew on the wire and a host without a source; another mechanism asking nothing is a guard, passing there
- [x] `ImapPimVocab` asks `RandomIo`, unconditionally
- [x] `imap_pim_sasl` asks the nonce of the host, a `RandomError` failing the addition
- [x] `ImapPimSasl::ScramSha256` under `scram` only, no `rand` in src/pim.rs
- [x] The vocabulary and the host of tests/pim.rs hold and answer `RandomBytes`
- [x] `ImapClientAsync` docs: a dropped `run`, `RunGuard`
- [x] Spec folded (pim-backend, std-client), log written, CHANGELOG
- [x] Gate: fmt, clippy on all targets, tests with all features and with the default ones, rustdoc with broken links denied, the checks without default features, `client,scram,pim` without `std`
