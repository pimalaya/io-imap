---
cairn: tasks
change: watch-on-events
---

# Tasks

- [x] Emit through `io.emit` with a mapping function, the watch's own requests removed (4a0d9d9)
- [x] `PimWatch` for `ImapPimConfig`, `disconnected` for network failures (4a0d9d9)
- [x] A recreated mailbox rebases silently: `rebase` hands nothing over, its state keyed on the new UIDVALIDITY
- [x] tests/watch.rs: `a_recreated_mailbox_takes_a_new_baseline_silently` and `a_resumed_watch_on_a_recreated_mailbox_takes_a_new_baseline` assert no event
- [x] `PimWatchParams::idle` handed to the watch
- [x] `ImapSession::lose` built with `pim` alone, the only feature using it
- [x] `cargo test --all-features` (586 passed), clippy `--all-targets --all-features` and `--no-default-features --features client,pim` clean, fmt clean
- [x] Fold into spec/mailbox-watch.md and spec/pim-backend.md, log, archive
