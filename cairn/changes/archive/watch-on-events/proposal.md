---
cairn: change
id: watch-on-events
status: landed
created: 2026-12-22
---

# The watch on events

## Why

io-free gained events (`io.emit`, `Emits<E>`, `Listen`, an optional `events:` line in `app!`) and io-pim a watch of its own (`PimEvent`, `PimChange`, `PimWatchSession`, the `PimWatch` capability, `pim_watch` owning the reconnection, the code `disconnected`), both on 2026-12-22. The mailbox watch asked its host through two requests of its own, `ImapMailboxWatchEmit` and `ImapMailboxWatchOpen`, which an application running io-pim's watch would have to serve beside io-pim's events, and the binding implemented no watch. Carillon, the first application on `pim_watch`, needs both.

## What

Commit 4a0d9d9 (2026-12-22):

- The mailbox watch emits through `io.emit` what a mapping function given by its caller (`emit: fn(ImapMailboxWatchEvent) -> E`) makes of each `ImapMailboxWatchEvent`: `Opened` once its first EXAMINE passed its checks, then `Changes`, one batch of `ImapMailboxWatchChange` per resync. `ImapMailboxWatchEmit`, `ImapMailboxWatchOpen` and the slot they filled are gone; `ImapMailboxWatchIo` asks an IDLE's requests and a sleep, `ImapMailboxWatchEmitIo` adds `Emits<ImapMailboxWatchEvent>` for `ImapWatchRun`.
- `ImapPimConfig` implements io-pim's `PimWatch` with `type Cursor = ImapMailboxWatchState`: `unsupported` without IDLE and without a poll interval, a role other than the inbox resolved off the listing, its events mapped to `PimEvent` (the opening as `Session(Watching)`, the changes as `PimChange` keyed by UID, flags as `PimFlag::from_raw`), an interrupted wait or command ending it with `Ok` (the session marked lost after an interrupted IDLE), a failure the network caused coded `disconnected`, a refusal coded as the other capabilities code theirs.
- A session start or connect the network failed is coded `disconnected` rather than `session`.

This change, on top of 4a0d9d9:

- A changed UIDVALIDITY takes a new baseline silently. 4a0d9d9 handed over every known UID as removed and every UID read as added; a consumer firing a hook per arrival (Carillon) would fire one per message of a recreated mailbox, and its v1 took a new baseline with no change reported. The rule for every binding: a watch emits the difference when its ids survive what ended its cursor (JMAP states, DAV sync tokens), and rebases silently when they do not (an IMAP UIDVALIDITY).
- io-pim's `PimWatchParams::idle` (new beside `poll`) is handed to the watch's `ImapMailboxWatchOptions::idle_timeout`, so an application keeps its configured IDLE refresh (Carillon's `imap.watch.idle.timeout`) through `PimWatch`; `None` keeps the watch's own default (`IMAP_IDLE_DEFAULT_TIMEOUT`).
