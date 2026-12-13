---
cairn: log
change: the-chained-id-fails-as-a-command
landed: 2026-12-13
---

# The chained ID fails as a command

The owner's ruling of 2026-12-13 on question 4 of the one-command-error design: the ID chained after a LOGIN or an AUTHENTICATE fails in the `Command` variant of the authentication's error, named `ID`, and `ServerId` leaves `ImapLoginError` and the six mechanism errors. Its NO or BAD now gives its status, and its BYE loses the connection where the error said it was kept; the messages did not move. `ImapAuthFailure::server_id` is gone and `imap_auth_done` converts through `From`. The table of tests/failures.rs runs the chained ID on the failures of any command, and both changed tests fail on the code before the change. Capabilities moved: coroutines, commands.
