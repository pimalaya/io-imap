---
cairn: change
id: scram-nonce-drawn-by-the-coroutine
status: landed
created: 2026-12-09
---

# The SCRAM coroutine draws a client nonce left empty

## Why

Before the app catalogue, the std client drew a SCRAM client nonce when the caller gave none (24 rand alphanumerics). The catalogue port left drawing to the caller and refused an empty nonce with `EmptyNonce` before connecting, a user-visible break: a caller opening a SCRAM session with no nonce, as it always could, now failed. RFC 5802 wants the nonce unpredictable, so it needs randomness, and io-free routes randomness through the host (`RandomBytes`). io-managesieve drew it in its command wrapper, io-imap and io-smtp refused it: three behaviours for one protocol step.

Owner ruling of 2026-12-09: harmonise at the coroutine level, in io-imap, io-smtp and io-managesieve alike. The SCRAM coroutine itself asks `RandomBytes` when it has no nonce, so every caller of the coroutine (the commands, a hand-pumped vocabulary, the session opening) gets a drawn nonce; the extension traits need `RandomIo` only because the coroutine asks it. The empty-nonce refusal goes away.

## What

- `imap_auth_scram_sha256` draws 18 random bytes and writes them in standard base64 (24 characters) when the nonce is empty, before anything is written. 18 bytes base64 rather than the old 24 rand alphanumerics: 144 bits against about 143, no rejection sampling over bytes (62 symbols do not divide 256), and the encoding the `pim` backends of io-imap and io-smtp and io-managesieve already use.
- `ImapAuthScramSha256Error::EmptyNonce` gives way to `Random(RandomError)`, the host failing to give the bytes, nothing written, the connection kept.
- `coroutine::ImapAuthenticateIo` (`ImapIo` and `RandomIo`) bounds `imap_authenticate` and the SCRAM coroutine; `ImapSessionIo` builds on it; `coroutine::Imap` holds `Random(RandomBytes)`. The bound holds whatever the features, so that a vocabulary does not change with a feature.
- `session::sasl_check` and its refusal before connecting are gone.
- A nonce given is sent untouched.
