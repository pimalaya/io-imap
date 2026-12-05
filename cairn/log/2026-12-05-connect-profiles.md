---
cairn: log
change: connect-profiles
landed: 2026-12-05
---

# The session connects with its network profile

`ImapSessionOpenOptions::profile` (`NetProfile(0)` by default) is asked by `imap_session_connect` in the `NetConnectTo` io-free's `NetConnect` now takes, so an application host serving several backends opens each IMAP connection with the TLS and proxy of its own configuration; `ImapPimBackend` carries it through its `session` options. The std client answers the connect with its `NetHost`'s settings for that profile.

Capabilities moved: coroutines (added "The session connects with its network profile").

Verified: `cargo test --all-features` 520 passed, among them `session::tests::the_connect_names_the_profile_of_the_options`; clippy, rustdoc with broken links denied (all features), the bare, `client`, `server`, `std`, `scram` and `pim` builds clean; the fuzz targets build.
