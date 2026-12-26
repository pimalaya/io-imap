---
cairn: log
change: watch-on-events
landed: 2026-12-22
---

# The watch on events

Commit 4a0d9d9 moved the mailbox watch onto io-free's events: it emits through `io.emit` what a mapping function its caller gives makes of each `ImapMailboxWatchEvent` (`Opened`, then `Changes` batches of `ImapMailboxWatchChange`), its own `ImapMailboxWatchEmit` and `ImapMailboxWatchOpen` requests and their slot gone. `ImapPimConfig` implements io-pim's `PimWatch` (cursor `ImapMailboxWatchState`, `unsupported` without IDLE and without a poll interval, events mapped to `PimEvent`, network failures coded `disconnected`, session opens the network failed coded `disconnected` too). On top of it, uncommitted for the owner's review: a mailbox recreated (its UIDVALIDITY changed) takes a new baseline silently instead of handing over every old UID as removed and every new one as added, as Carillon v1 did, the rule being that a binding emits the difference only when its ids survive what ended its cursor; and io-pim's `PimWatchParams::idle` carries an application's IDLE refresh to the watch; `ImapSession::lose` is built with `pim` alone, which left it unused in a default build. The two recreated-mailbox tests of tests/watch.rs now assert no event. Capabilities moved: mailbox-watch, pim-backend, commands.
