---
cairn: log
change: a-closing-waits-a-few-seconds
landed: 2026-12-26
---

# A closing waits a few seconds

The audit before the merge had a server stop talking after its last answer: Himalaya, which now closes its sessions politely, waited a minute for the answer to `LOGOUT` at the end of `mailbox list`, where its release dropped the connection. The closing now waits 5 seconds, a deadline of the binding, whatever its host waits for a reply.

Capabilities touched: pim-backend.
