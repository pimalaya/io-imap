---
cairn: change
id: family-rulings-2026-12-07
status: landed
created: 2026-12-07
---

# The family rulings of 2026-12-07

## Why

The owner ruled on io-smtp on 2026-12-07 (io-smtp cairn/changes/archive/the-owner-review) and extended part of it to the family (io-free cairn/changes/family-migration, section "Owner rulings, 2026-12-07"). io-smtp is the reference; this change applies to io-imap the rulings its brief names: 1, 2, 3, the pim split and 5. The libraries go to 1.0.0 at the merge, so the breaks need no version bump.

## What

1. Tests: the scripted host of src/coroutine/script.rs and every test going through the public API move to tests/, merged with the existing tests/scripted/mod.rs host (renamed `Host`, `replay`, `Replay` and `Replies`, the step host taking `Scripted`, `script`, `run` and `Run` as in io-smtp), the stream host of src/rfc3501/fetch_stream.rs moving to tests/scripted/stream.rs. src/ keeps the unit tests of private items only; a test needing a private item stays, none widens the API.
2. Options rename: `ImapClientStdConnectOptions` becomes `client::connect::ImapClientConnectOptions`.
3. Client split, as io-smtp a148a84: client.rs keeps the `imap_client_commands!` macro (traits `ImapClient`, `ImapClientAsync`), `IO` and `HANDLE`; client/error.rs holds `ImapClientError`; client/std.rs `ImapClientStd`, its streamed bodies and its mailbox watch stream; client/connect.rs the runtime-free part, `ImapClientConnectOptions::prepare` returning an `ImapClientConnect`, behind a new `connect` feature (pimalaya-stream's `std`, not `net`; `std` implies `connect`). The `client::default_alpn` and `client::default_port` re-exports and the duplicate `ImapClientStd::default_alpn` and `default_port` go.
4. The pim split, twin of io-smtp c1b8b22: pim.rs keeps `ImapPimVocab`, `ImapPimBackend`, `ImapPimConfig` and the `pim_impl!` invocation; pim/sasl.rs holds `ImapPimSasl` and the secret resolution; pim/message_add.rs the `mail.message.add` path and `ImapPimInputError` (named after io-pim's `mail::message_add`, as io-smtp's submit.rs after `mail::submit`); pim/session.rs, private, the session opening and close.
5. The guard: .github/scripts/check-rust-layout.sh exits 0 (module headers, crate-004 import order, crate-010 item order).

The `imap_codec as codec` and `imap_types as types` re-exports stay by owner exemption, the two separated by a blank line so the guard reads them as two re-exports, not one import block.

## Out of scope

Ruling 4 (memchr): io-imap has no hand-rolled byte search. The doc shortening of io-smtp's task 12 beyond the titled headers.
