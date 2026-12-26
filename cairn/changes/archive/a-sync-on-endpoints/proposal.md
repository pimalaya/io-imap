---
cairn: change
id: a-sync-on-endpoints
status: landed
created: 2026-12-25
landed: 2026-12-25
---

# The binding lists a mailbox for a sync

## Why

io-pim's change a-sync-on-endpoints: a caller keeping a copy of a mailbox needs what changed, or everything page by page, then the bodies. Neverest held that code.

## What

`PimSync` on `ImapPimConfig`, taken from Neverest: same commands, same pages. QRESYNC enabled at the opening on demand, the mailbox selected kept by the session, the errors of the binding keeping their origin.
