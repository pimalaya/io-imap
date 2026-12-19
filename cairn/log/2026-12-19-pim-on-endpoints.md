---
cairn: log
change: pim-on-endpoints
landed: 2026-12-19
---

# The pim binding on io-pim's endpoints

io-imap follows io-pim's changes the-account-layer (the binding shape) and endpoints-by-delegation (the endpoint holding the session and the secret, the capability traits in a `Send` and a local variant), both in ~/code/pimalaya/io-pim/cairn/changes. There is no change folder here: io-pim's endpoints-by-delegation drives it. Commits, local on `coroutine-v2`, io-pim as a path patch until it is pushed:

- 742bbfb lends the session: the capabilities are implemented on `ImapPimConfig` with `type Session = ImapSession`, `ImapPimBackend` and its `session` method are gone, and `PimSessionOpen` opens the session with the secret given in clear, keeps it with `NOOP` and closes it with `LOGOUT`. A refused authentication fails coded `secret` where it yielded `PimSecretForget`; no `PimSecretGet` is asked.
- fef5334 makes `pim` enable `scram`: the binding matches on the SCRAM-SHA-256 refusal, so `--no-default-features --features pim` failed to build.
- 74ab87e, d7b8091 and d102ea5 take the params structs and give the output structs of io-pim (mailbox list, create, rename and delete; message get, copy and move, and flag write; envelope search), envelope list, message add and message file having taken theirs in 742bbfb; vacation stays io-pim's `Unsupported` default. `PimMailboxes::aliases` is left empty and `PimFlagged::spellings` gives each flag as written.
- 2c00012 builds on io-pim's `Send` capability traits: no source change, the impls' futures already `Send`; io-process joins the patches io-pim's secret source needs.
- f9d6e14 patches pimalaya-config, io-fs and io-notify for io-pim's secret.

Spec moved:

- pim-backend: "An io-pim backend" (`ImapPimBackend`, `mail.message.add` only, its kept session, its secret forgotten), "A lent session" (`with_session`) and "The SCRAM nonce is asked of the host" (`ImapPimVocab`, the nonce drawn before connecting) removed; "The binding is the configuration", "The session opens with the secret in clear", "The session is kept, told lost and closed", "A message added and a copy filed", "A flag write spells its flags" and "SCRAM with the pim feature" added. The removed requirements were stale since f75711d and 6e6b388 of 2026-12-16 and 2026-12-17, which bound the whole catalogue and left the spec on the APPEND-only backend.
- testing: "Failure policies are pure decisions" drops `imap_pim_session_fate` (src/pim/session.rs, gone with f75711d) for the binding's hand-driven tests; "The integration tests" no longer lists an io-pim backend in the Stalwart suite, which has none.

The rest of the catalogue (search lowering, sort fallback, mailbox creation, moves, deletions) is described by the doc comments of src/pim.rs and its unit tests, not yet by this spec.
