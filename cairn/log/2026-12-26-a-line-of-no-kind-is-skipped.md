---
cairn: log
change: a-line-of-no-kind-is-skipped
landed: 2026-12-26
---

# A line of no kind is skipped

The audit before the merge sent a FETCH response cut by a newline, which some servers write for a header holding one, and a continuation request in 8-bit text. Both failed the command with a session still called sound: the next `UID FETCH` returned the messages of the first, and an `APPEND` had the next command filed as the mail.

The endpoints and Android drop a session after any failure, so only a caller of the library alone could be served the wrong answer. A server answering a command with nothing but such a line now fails it at the read deadline rather than at once.

Capabilities touched: coroutines, commands, mailbox-watch.
