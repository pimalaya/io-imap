---
cairn: log
change: a-watch-of-several-collections
landed: 2026-12-24
---

# The watch follows io-pim's several collections

`ImapPimConfig` follows io-pim's change of the same name: it watches the one mailbox of `PimWatchParams::collections` and refuses any other set `unsupported`, names the mailbox in each batch, and takes its cursor away itself on a refusal, which `pim_watch` did before. `imap_mailbox_watch` takes `emit` as any `Fn(ImapMailboxWatchEvent) -> E`, in place of a function pointer. No change of behaviour for an application watching one mailbox. Trivial change, no proposal of its own. Capabilities moved: pim-backend, mailbox-watch.
