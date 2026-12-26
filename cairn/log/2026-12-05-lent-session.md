---
cairn: log
change: lent-session
landed: 2026-12-05
---

# The pim backend adds on a lent session

`ImapPimBackend::with_session(config, handle)` adds on the authenticated session an application opened on the same host, so a send and its copy log in once: no `NOOP` on it, no LOGOUT nor close when the backend closes, and a failure other than a refusal drops it without closing it, the next addition opening the backend's own. Ruled by the owner on 2026-12-05 (io-pim cairn/changes/backends-with-their-own-network). `pim_mail_send` now takes the application's backends in one slice (io-pim 8218bdd): the test of the store path puts its sender in the test's enum of backends.

Capabilities moved: pim-backend (added "A lent session").

Verified: tests/pim.rs `a_lent_session_is_used_and_left_open` and `a_lent_session_failing_is_dropped_not_closed`, each failing when its rule is mutated away; `cargo test --all-features` 522 passed; clippy, rustdoc with broken links denied, the `pim` build clean.
