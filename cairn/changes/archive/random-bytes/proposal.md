---
cairn: change
id: random-bytes
status: landed
created: 2026-12-07
---

# The SCRAM nonce is asked of the host

## Why

The audit of 2026-12-06 found the io-pim backend, a coroutine, drawing the SCRAM client nonce itself: `rng().sample_iter(Alphanumeric)` in `imap_pim_sasl` (src/pim.rs). That is I/O inside a coroutine, it tied the `ScramSha256` variant of `ImapPimSasl` to the `std` feature (`cfg(all(feature = "scram", feature = "std"))`), and no test could pin the nonce.

## Owner ruling, 2026-12-06

The nonce comes from a randomness request answered by the host, not from a seed parameter. io-free 840cad1 has the request: `random::RandomBytes`, the `RandomIo` capability and `Io::random_bytes(len)`.

## What

1. `ImapPimVocab` also asks `RandomIo`, whatever the cargo features: a feature never changes the bounds of a public trait, as the tag request is asked whatever the mechanism.
2. `imap_pim_sasl` asks 18 random bytes of the host when the configured mechanism is SCRAM, and only then, before it resolves the password; the nonce is those bytes in base64, 24 characters, printable and without a comma, as RFC 5802 section 5.1 asks. A `RandomError` fails the addition as `PimError::Failed`, before any connection is opened, and forgets no secret.
3. `ImapPimSasl::ScramSha256` and what was gated with it need `scram` only. The `rand` import leaves src/pim.rs; the std client keeps its own (src/client/connect.rs), it is host code.
4. The docs of `ImapClientAsync` say what a `run` future dropped before it completes leaves on the stream, and name io-free's `RunGuard`. Doc only: the std client is blocking.
5. Cargo.lock: io-free moves from 45a7cce to 840cad1.

## Breaking

An application running `ImapPimBackend` holds `RandomBytes` in its vocabulary and answers it, whatever the mechanism it configures. `coroutine::Imap` does not hold it: the backend never ran over it alone usefully, a secret source asking requests of its own.

## Left out

`ImapClientStd::connect` keeps drawing the nonce of credentials left without one from the thread's random source: a host draws its own random bytes. pimalaya-stream answering `RandomBytes` from the operating system's source is its own change.
