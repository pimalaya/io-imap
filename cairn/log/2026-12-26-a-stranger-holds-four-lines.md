---
cairn: log
change: a-stranger-holds-four-lines
landed: 2026-12-26
---

# A stranger holds four lines

The audit before the merge had a client chain a thousand literals of 64 KiB in one command before any login: a server on the default options held 64 MiB for that connection, as long as it stayed open.

Four lines hold every command a client sends before it authenticates, a LOGIN with two literals and an ID included.

Capabilities touched: server-session.
