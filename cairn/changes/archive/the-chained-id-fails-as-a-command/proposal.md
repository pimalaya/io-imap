---
cairn: change
id: the-chained-id-fails-as-a-command
status: landed
created: 2026-12-13
---

# The chained ID fails as a command

## Why

one-command-error (2026-12-07) kept `ServerId(ImapCommandError)` beside `Command(ImapCommandError)` in LOGIN and the six AUTHENTICATE mechanisms, so that the answers of the ID chained after an authentication did not move in that change: no status for its NO or BAD, a BYE not losing the connection. Its design pass left the question to the owner before 1.0.0 (question 4 of its section 7).

A BYE to that ID ends the session, yet the error said the connection was kept, so the next command failed on a dead stream. And two variants of one type allow no `From`, so a `?` on the ID would have landed in `Command` without a word: the crate handed a constructor by name to avoid it.

The owner ruled on 2026-12-13: fold the ID into `Command`, everywhere it is chained. No consumer of the family matched `ServerId` nor read the status of a login error to tell refused credentials (himalaya, neverest, android, sirup, carillon checked).

## What

- `ServerId` leaves `ImapLoginError` and the six mechanism errors (`ImapAuthAnonymousError`, `ImapAuthLoginError`, `ImapAuthPlainError`, `ImapAuthOauthbearerError`, `ImapAuthXoauth2Error`, `ImapAuthScramSha256Error`). The chained ID fails in `Command`, whose `command` reads `ID`: its NO or BAD gives its status, its BYE loses the connection, its message is the one of before (`IMAP ID failed: NO refused`).
- `ImapAuthFailure::server_id` goes, and `imap_auth_done` converts the ID's error with `From` in place of a constructor.
- SORT's `Search` and the watch's `Examine` and `Enable` keep their variants: they answer as their `Command` does, and the variant is the only key telling the step (`command` is a label, not a key).
