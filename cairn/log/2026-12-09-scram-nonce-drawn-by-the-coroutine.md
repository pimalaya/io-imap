---
cairn: log
change: scram-nonce-drawn-by-the-coroutine
landed: 2026-12-09
---

# The SCRAM coroutine draws a client nonce left empty

Owner ruling of 2026-12-09, landed the same way in io-smtp and io-managesieve: the SCRAM coroutine draws a client nonce left empty from the host's random bytes, so the app-catalogue port no longer breaks a caller opening a SCRAM session with no nonce, which the std client allowed.

`rfc7677::auth_scram_sha_256::imap_auth_scram_sha256` asks 18 bytes with io-free's `RandomBytes` when the nonce is empty and writes them in standard base64 (24 characters) before anything is written; a nonce given is sent untouched. `ImapAuthScramSha256Error::EmptyNonce` is gone, `Random(RandomError)` added (no status, no BYE, not a lost connection). `session::sasl_check` and the refusal before connecting are gone from `session::imap_session_open` and the `imap_session_open` command. `coroutine::ImapAuthenticateIo` (`ImapIo` and `RandomIo`) bounds `rfc3501::authenticate::imap_authenticate` and the SCRAM coroutine, `ImapSessionIo` builds on it, and `coroutine::Imap` holds `Random(RandomBytes)`; `client::ImapRunIo` inherits the bound, so a catalogue running `ImapRun` names a random module; it was `client::ImapClientIo` (unreleased), renamed after the bound of the other two crates (`SmtpRunIo`, `ManagesieveRunIo`). The `pim` backend keeps drawing its own nonce, which the coroutine then sends untouched.

Encoding: 18 bytes in base64 rather than the std clients' 24 rand alphanumerics, for 144 bits against about 143, no rejection sampling over random bytes, and the encoding the `pim` backends and io-managesieve already used.

Tests: tests/auth.rs `an_empty_nonce_is_drawn_from_the_host` (replacing `empty_nonce_is_refused`), tests/session.rs `an_empty_scram_nonce_is_drawn_when_the_session_authenticates` (replacing the refusal before connecting), tests/client.rs `an_empty_scram_nonce_is_drawn_from_the_random_module`, `an_empty_scram_nonce_is_drawn_on_authenticate` and `a_random_module_failing_writes_no_authenticate` (replacing `an_empty_scram_nonce_fails_the_open_before_connecting`); each fails against the code before, which refused with `EmptyNonce` or had no random module to ask. tests/scripted/random.rs is the test catalogues' random module, `Scripted` and `Host` answer `Random` with the bytes 0, 1, 2 and so on. The examples std_app (io-free-hosts' `random`, now a dev feature), tokio_session (a random module of its own over rustls' secure source, io-free-hosts' `RandomHost` serving no `ServeAsync`), tokio_watch and tokio_fetch_stream (a `Random` arm) and the session doc example follow.

Capabilities moved: coroutines ("A SCRAM exchange needs a client nonce" replaced by "A SCRAM client nonce left empty is drawn"; "Coroutines on io-free" and "One vocabulary over io-free's network group" modified), commands ("The commands extend the catalogue's runners" and "A session failing to start closes its stream" modified, a scenario added), testing ("The scripted host" modified).

Verified against io-free 09fc536 and io-free-hosts fe5300a by path, which the live tests and the examples on io-free-hosts' net module follow (a configuration holding the shared `Arc<NetView>`, no leaked view): `cargo test --all-features`, clippy with `-D warnings` on all targets with all features and on the lib with the default set, none, `client`, `client,scram`, `server`, `client,pim`, `scram,url`; `cargo doc` with warnings denied; `cargo fmt --check`; the fuzz targets checked.
