---
cairn: change
id: pre-merge-review
status: landed
created: 2026-12-06
---

# Pre-merge review

## Why

The coherence review of 2026-12-06, before `coroutine-v2` is squashed into master and released, found what io-imap must fix first, and the owner ruled on the family's errors and cleartext credentials the same day.

## What

- Errors are written by hand (GUIDELINES crate-008): thiserror leaves the crate, each error gets its own `Display` and `Error`, and a `From` where thiserror generated one. No `Display` prints the error it wraps (crate-009): `IMAP SELECT failed: IMAP network request failed` becomes `IMAP SELECT failed`, then `IMAP command failed`, then the network error. A NO or BAD keeps its status text, which no `source()` returns.
- The std client refuses every command after a lost connection, with a new `ImapClientError::ConnectionLost`, as io-smtp's and io-managesieve's do: a command failing at its read deadline left its late untagged data to the next command's result (seams review, finding 2). The trait docs ask the same of every implementation of `run`, the streamed commands and the watch included.
- The session refuses a credential-disclosing authentication over cleartext, as io-managesieve does: the LOGIN command and PLAIN, LOGIN, OAUTHBEARER and XOAUTH2 fail with `ImapSessionOpenError::CleartextAuth` before any write on plain TCP not upgraded by STARTTLS, unless `ImapSessionOpenOptions::allow_cleartext_auth` is set.
- `ImapClientStd::watch_mailbox` becomes `mailbox_watch` (Domain-Target-Verb).
- io-proxy is pinned on `coroutine-v2` in `[patch.crates-io]`: pimalaya-stream's `net` imports items only its branch has, and stream's own pin does not reach dependents. Every family entry of Cargo.lock and fuzz/Cargo.lock is re-locked to its pushed head.
- Stale docs: CONTRIBUTING.md named removed features; the message-fetch and message-sort specs named removed coroutine structs; two test docs named "master".
- CHANGELOG `[Unreleased]` folded into final-state entries, each opening with a past-tense summary.

## Not done

- The MSRV ruling (1.92) relayed by the controller was not applied: the session's permission layer refused the edit, the original prompt having forbidden it. Cargo.toml line 6 is the only place naming the MSRV.
- The LOGIN command is still sent to a server advertising LOGINDISABLED when the caller allows cleartext credentials; the server then refuses it.
- The live suites keep io-oauth 0.7 from crates.io as a dev-dependency (merge review, finding 7).

## Withdrawn

- The cleartext refusal (`ImapSessionOpenError::CleartextAuth`, `ImapSessionOpenOptions::allow_cleartext_auth`) was withdrawn by the owner the same day, 2026-12-06: a user who writes `imap://` without STARTTLS chose cleartext, and the library does what the configuration says, as on master. See cairn/log/2026-12-06-cleartext-refusal-withdrawn.md.
