---
cairn: log
change: random-bytes
landed: 2026-12-07
---

# The SCRAM nonce is asked of the host

The audit of 2026-12-06 found the io-pim backend drawing the SCRAM client nonce with `rng()` inside a coroutine, which tied `ImapPimSasl::ScramSha256` to the `std` feature and left the nonce out of reach of a test. The owner ruled the same day that the nonce comes from a randomness request the host answers, not from a seed parameter; io-free 840cad1 has it (`RandomBytes`, `RandomIo`, `Io::random_bytes`).

`ImapPimVocab` asks `RandomIo` whatever the features, as it asks the tag request whatever the mechanism: a feature never changes the bounds of a public trait. `imap_pim_sasl` asks 18 bytes when the configured mechanism is SCRAM and the session authenticates (not over a local socket, which skips authentication), before it resolves the password, and writes them in base64 with the crate's base64-codec: 24 characters of the alphabet RFC 5802 section 5.1 allows. It now returns a `PimError` itself: a secret that cannot be resolved stays a refusal, a `RandomError` is a failure, met before any connection and before the password is asked, so nothing is forgotten. The variant, its two arms and its imports are gated on `scram` alone, and `rand` left src/pim.rs.

The docs of `ImapClientAsync` say that a `run` future dropped before it completes leaves a reply of its command on the stream, and name io-free's `RunGuard`. Doc only: `ImapClientStd` is blocking and runs every coroutine to its end.

Breaking for an application: its vocabulary holds `RandomBytes` (`Random(RandomBytes)` in its `vocab!`) and its host answers it, whatever the mechanism it configures. `coroutine::Imap` does not hold the request.

Cargo.lock: io-free moved from 45a7cce to 840cad1, nothing else.

Capabilities moved: pim-backend ("The SCRAM nonce is asked of the host" added), std-client ("The async client trait tells of a dropped run" added).

Verified by three tests of tests/pim.rs, whose vocabulary and host now hold and answer `RandomBytes`, a host answering `Unavailable` unless a test scripts its bytes. `a_scram_nonce_is_the_random_bytes_of_the_host` and `a_scram_addition_fails_on_a_host_without_random_bytes` were seen failing on the previous code, re-locked on the same io-free: the host was asked nothing (`[]` for `[18]`), and the addition went on to the server. `a_plain_addition_asks_no_random_bytes` is a guard and passed there. The nonce test reads the client-first-message a server refusing the authentication received: it runs no whole SCRAM exchange against the loopback server.

Left out: `ImapClientStd::connect` keeps drawing the nonce of credentials left without one from the thread's random source, being host code; pimalaya-stream answering `RandomBytes` is its own change.
