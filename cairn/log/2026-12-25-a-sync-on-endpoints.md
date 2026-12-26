---
cairn: log
change: a-sync-on-endpoints
landed: 2026-12-25
---

# The binding lists a mailbox for a sync

`pim::ImapPimConfig` implements io-pim's `PimSync`, taken from Neverest's connector. `ImapSessionOpenOptions::qresync` enables QRESYNC at the opening, `ImapSession` keeps it and the mailbox selected, and the errors of the binding keep their origin. Neverest on it sends the same commands as v1.0.0 and leaves the same stores on a local Stalwart, over 14 runs. BREAKING for a literal of the options, the data or an exhaustive match of `ImapSessionOpenError`. Capability moved: pim-backend.
