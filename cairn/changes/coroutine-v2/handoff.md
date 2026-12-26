---
cairn: change
id: coroutine-v2
part: handoff
---

# Handoff for a new session, 2026-12-05

Start here, then read proposal.md and tasks.md beside this file. Only this plan is committed, on io-imap's `coroutine-v2` branch; master is untouched. The owner ruled the full port and the parallel execution described in proposal.md (2026-12-05).

## Where the family stands

| Repository | Branch | Head | Pins |
|---|---|---|---|
| io-free | `coroutine-v2` | 0471385 | none |
| pimalaya-stream | `coroutine-v2` | f377be2 | io-free `coroutine-v2` |
| io-pim | master | 5b4ed70 | io-free `coroutine-v2` |
| io-smtp | `coroutine-v2` | e218630 | io-free and stream `coroutine-v2`, io-pim master |
| pimalaya-config | `coroutine-v2` | 14803a0 | none |
| Himalaya | `coroutine-v2` | f677c382 | the five above |

Every one is pushed, signed, CI green. Masters of io-smtp, pimalaya-stream, pimalaya-config and Himalaya are untouched; the owner asked not to touch io-smtp's master for now. io-imap, io-maildir, io-jmap, io-http and io-msgraph are not on io-free (io-free appears in their keywords only).

## Rulings already taken (do not re-ask)

- io-free's glossary (io-free cairn/changes/archive/the-coroutine-glossary): `Request::Params` and `Request::Output`, a vocabulary's `Yield` and `Output` sums (`AppYield`, `AppOutput`), `Yields<Q>`, `Io::r#yield` returning `Yielding`, `Pump::resume` returning `PumpState::{Yielded { request, answer }, Complete(output)}`, `Answer::reply`.
- io-pim (io-pim cairn/changes/capability-catalogue, report.md and its addenda): one trait `Pim` with refusing defaults, capabilities as `const` names from pimdir Annex B, `pim_impl!`, `pim_backend!`, `pim_secret!`, `pim_mail_send` and `pim_mail_send_check` (the check stays though nothing in production reads it yet), secrets resolved inside I/O-free with a memo bridged to pimalaya-config's `SecretResolver`, `PimPool` over hosted instances (one host per instance), the rustdoc kept as written.
- A host opens its own streams: `NetHost::adopt` and `SmtpClientStd::new(stream)` are gone; tests scripting a server use a client implementing the protocol's client trait on a script (io-smtp tests/scripted).
- Family rules met today: no `#[non_exhaustive]` (plain structs, literals), no inline `//` comments from AI, module layout and naming per the family memories, git pins in `[patch.crates-io]` without comments, branches pushed with `--no-follow-tags`.

## Templates to copy

- io-smtp `coroutine-v2`: the port itself (src/coroutine.rs, src/session.rs split into `smtp_session_connect` and `smtp_session_start`, src/client.rs on `NetHost`, src/pim.rs the io-pim backend, tests/scripted, tests/pim.rs with a loopback server and three hosted instances on threads).
- Himalaya `coroutine-v2`: src/pim.rs, the host (vocabulary, `pim_secret!`, `pim_backend!`, `NetHost::answer`, `ProcessHost`, the memo bridge, the error mapping to Himalaya's codes and messages).
- The prototype ~/code/pimalaya/.night-audit/pushpull/io-imap-flat: IMAP's command exchange, the tag request, IDLE and the watch on the flat core (written on `pimalaya-coroutine`, io-free's former name, with the old words: rename as the glossary says).

## Traps met on 2026-12-05

- Rewrite scripts: a regex on `Self::Reply` renamed Himalaya's CLI `reply` command; one on doc comments dropped their `//!` prefix; a file list passed through `nix-shell --run "..."` broke on newlines (pass it with `xargs -a FILE`). Rewrite with scripts kept in the session scratchpad, check `git diff` for every hit outside io-free names, and never use git to restore a file (owner rule): reverse a diff with `patch -R`.
- A protocol's own replies keep their names (io-smtp `SmtpServerReply`): rename only vocabulary sums.
- rustdoc cannot link to `r#yield`: link the anchor `#method.yield`.
- A pool instance must run on the host that opened its handles.
- SCRAM: the std client draws the client nonce when it is empty; a backend must draw it too (io-smtp src/pim.rs, under `std`).
- Himalaya's full suite shows one rare failure unrelated to IMAP or SMTP, `a_message_the_store_cannot_read_is_an_item_error` (tests/pimdir_search.rs), passing alone every time: rerun before suspecting the change.
- The CI runs on every branch push (tests and audit); cargo-deny refuses a git source not listed in deny.toml `allow-git` (io-smtp had to list io-free and io-pim).
