---
cairn: change
id: coroutine-v2
status: landed
created: 2026-12-05
---

# io-imap on io-free, and an io-pim backend

## Why

io-pim's capability catalogue (io-pim cairn/changes/capability-catalogue, report.md) runs one backend in production: io-smtp serving `mail.submit`. The concept it has to prove is several protocols composing in one application through the catalogue. The most common Himalaya account sends through SMTP and files the Sent copy in IMAP; today Himalaya does that filing by hand (src/unified/message/handler.rs, `SentCopy::Owed`), the very rule `pim_mail_send` holds. Serving `mail.message.add` from IMAP makes `pim_mail_send`'s store path and `pim_mail_send_check` run in production, and is the first step where Himalaya deletes code for io-pim instead of adding it.

io-imap is not on io-free: it has its own `ImapCoroutine` trait (resume with a fragmentizer and bytes, `WantsTag`, `WantsRead`, `WantsWrite`). io-smtp went through the same port on its `coroutine-v2` branch; io-imap follows it.

## What

1. Port io-imap's client side onto io-free (`coroutine-v2` branch, master untouched): every client coroutine becomes an `async fn` over a vocabulary bound (`ImapIo`: `NetRead`, `NetWrite`, and a tag request), as io-smtp's are.
   - The tag stays the caller's (spec coroutines.md, "Command tags come from the caller"): a request `ImapTagNext` answered by the host, as the push-protocols prototype did (~/code/pimalaya/.night-audit/pushpull/io-imap-flat, src/coroutine.rs).
   - The fragmentizer no longer travels with each resume: bytes past a response stay in the host's read buffer (io-free spec buffers.md), and an exchange builds its fragmentizer from what it reads. The prototype's src/send.rs is the reference.
   - The server side (src/server*, an I/O-free session of its own) stays on its own state machine, as io-smtp's did.
2. The std client on pimalaya-stream's `NetHost`: `ImapClient` keeps its macro-made default methods, so its consumers change little; `ImapClientStd::new(stream)` goes with `NetHost::adopt` (owner, 2026-12-05), `connect` builds the host; tests scripting a server run over a client implementing `ImapClient` on a script (io-smtp tests/scripted is the pattern).
3. Feature `pim`: `ImapPimBackend<S, V>` serving `mail.message.add` (APPEND, the id from APPENDUID when the server states UIDPLUS), its session kept and checked with `NOOP`, `LOGOUT` on close, the handle closed when a session fails to start, the secret forgotten when the server refuses it. io-smtp src/pim.rs is the template.
4. Himalaya (`coroutine-v2` branch): its IMAP adapter (src/imap, about 4,800 lines) follows the new client; then `message send` with an SMTP sender and an IMAP store goes through `pim_mail_send` (sender `SmtpPimBackend`, store `ImapPimBackend`), its copy rules and error messages unchanged.

## Order and checkpoints

- A. Read and reproduce: io-free's glossary (cairn/spec/vocabulary.md, driver.md), io-smtp's port (`coroutine-v2` history, cairn changes flat-io-feasibility and std-client-on-net-host), the prototype io-imap-flat, io-imap's spec (coroutines.md first). Snapshot the master suite: test names and counts (362 unit tests in src, tests/*.rs), clippy, and the live suites' last results.
- B. Core: vocabulary traits, `ImapTagNext`, the command exchange (`imap_send`), greeting, capability, login and SASL, session open, select and examine, append. Checkpoint: their tests pass over the new core.
- C. The other coroutines, RFC folder by RFC folder (47 implement `ImapCoroutine` today), then IDLE and the watch (the prototype ported both).
- D. Std client on `NetHost`, tests on scripts and loopback servers, the async twin, examples, docs, fuzz targets if any. Checkpoint: the whole suite passes, every test of master kept or its removal justified; Miri is not needed (no `unsafe` here) unless the port adds one.
- E. `pim` feature and its tests against a loopback server (io-smtp tests/pim.rs is the pattern).
- F. Himalaya: adapter on the new client, whole suite identical; then the send-and-file path through io-pim; tests for every rule at risk.
- G. Live, on the owner's word only: the Fastmail test account (IMAP and SMTP).

## Decisions

1. Full port (owner, 2026-12-05): the whole client moves to io-free, and Himalaya's IMAP adapter follows in the same round (step F). No coexistence of two io-imap versions in one binary.
2. Sessions per mailbox: deferred. APPEND needs no selection, so the backend never selects for `mail.message.add`; the pool's affinity on a selected mailbox comes with the first capability needing one (move, flags).

## Execution: parallel agents, one controller

The owner wants several agents working in parallel, the session controlling their output (2026-12-05).

- The controlling session does A and B itself, alone: the core (vocabulary, tag request, exchange, session open, select, append) fixes the shape every other coroutine copies, so it lands, passes and is reviewed before any fan-out.
- C fans out by disjoint file sets, one agent per group (rfc3501 commands in two or three groups, the extension folders, IDLE and the watch), each told the files it may touch, the core files it may only read, the glossary and the family rules, and the exact checks to run. Shared files (src/lib.rs, src/coroutine.rs, src/client.rs, Cargo.toml) stay the controller's: an agent needing a change there says so in its report instead.
- Agents never run git (family rule); the controller reviews each diff, runs the whole suite, clippy and the feature builds, and commits group by group, signed, on `coroutine-v2`.
- After C, one fresh agent per area reviews the port against master without seeing the controller's conclusions (behaviour kept, tests kept, glossary, family rules); its findings are checked by the controller before any fix.
- D and E are sequential (the client and the backend touch shared files); F (Himalaya) may run as one agent once D is in, the controller comparing outputs against Himalaya's `coroutine-v2` before the round.

## Stop criteria

- A test of master dropped without a reason written in tasks.md: stop.
- Himalaya's suite or its `--json` outputs and error codes differ from its `coroutine-v2` before the round: stop.
- Himalaya adds more lines than it deletes for the send-and-file path (adapter migration counted apart): report before going on.
- io-imap's client code grows over 15 % against master for the port alone (the `pim` module counted apart): report before going on.
