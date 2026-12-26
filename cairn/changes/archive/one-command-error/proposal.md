---
cairn: change
id: one-command-error
status: landed
created: 2026-12-07
---

# One command error

## Why

The owner ruled on 2026-12-06: one error type per protocol for the command errors made only of the shared variants, the others wrapping it.

Twenty-three of the forty-five coroutine errors of this crate held `No(ImapStatusError)`, `Bad(ImapStatusError)`, `Bye(String)`, `MissingTagged` and `Send(ImapSendError)` and nothing else, each with its own `Display`, `Error`, `From` and `imap_command_error!` call: forty-six lines saying the same thing but for the name of the command. `ImapClientError` held for each a variant, four arms and a `From`. Thirteen more errors held the same five variants beside their own.

io-managesieve went first, as the template (its `one-command-error`, 2026-12-07). The design pass of the same day read this crate at 8e3843e.

## What

- `send::ImapCommandError { command: &'static str, failure: ImapCommandFailure }` and `send::ImapCommandFailure`, holding `No`, `Bad`, `Bye`, `MissingTagged` or `Send`. The struct prints the messages of before to the letter (`IMAP SELECT failed: NO ...`, `IMAP SELECT failed`) and returns the send error as its source, so no chain moves. `ImapCommandError::status` gives the NO or BAD, `is_bye` tells a BYE.
- `send::imap_send_ok` and `imap_send_ok_with`, crate-private: the command step. It sends, names the command (the keyword imap-types gives, `UID EXPUNGE` for a UID EXPUNGE) and turns a failed exchange, a BYE, a missing completion, a NO or a BAD into the failure. `ImapSendOutput::completed` takes the name of the command, and a crate-private `ImapSendOutput::code` gives the response code of the completion. `imap_send`, `imap_send_with`, `imap_send_message` and `imap_receive` stay as they are.
- The twenty-three enums of ID, APPEND, CHECK, CLOSE, COPY, CREATE, DELETE, EXAMINE, EXPUNGE, LIST, LSUB, NOOP, RENAME, SEARCH, SELECT, STATUS, STORE, SUBSCRIBE, UNSUBSCRIBE, UNSELECT, UID EXPUNGE, ENABLE and MOVE go, and the alias `ImapAppendUidError` with them: their coroutines return the common error.
- Fourteen errors hold it in a `Command` variant in place of the shared ones: CAPABILITY, FETCH, THREAD, SORT, the streamed APPEND, IDLE, LOGIN, LOGOUT and the six AUTHENTICATE mechanisms. LOGOUT, the AUTHENTICATE exchange, IDLE and the streamed APPEND run an exchange of their own and name their command themselves.
- The two streamed FETCH errors, STARTTLS, the greeting and the raw command keep their shape: they read the stream themselves.
- LOGIN and the six mechanisms keep `ServerId` beside `Command`, both holding the common error. The ID chained after an authentication is never converted: `imap_auth_done` takes its constructor, `ImapLoginError::ServerId` or the new `ImapAuthFailure::server_id`, and has no bound converting the common error. `ImapAuthFailure` builds the failures of the exchange from the common error (its supertrait is `From<ImapCommandError>`) and names its command with `COMMAND`, `AUTHENTICATE PLAIN` and the like.
- `ImapMessageSortError::Search` and `ImapMailboxWatchError::Examine` and `Enable` hold the common error. The SEARCH of a client-side sort is mapped by name; the watch error converts from neither, its `examine` mapping once and its ENABLE at its site.
- The crate-private trait `ImapCommandError` and `imap_command_error!` go. The wrapping errors answer `status` and `is_bye` (or `ends_session`) by hand, naming every variant.
- `ImapClientError`: one `Command(ImapCommandError)` in place of twenty-three variants, 46 variants to 24 and 39 `From` impls to 17. `status()` and `is_connection_lost()` keep their answers and their shape, with no wildcard arm.

## One thing the design did not see

The design pass built nothing. The common error is 16 bytes larger than each enum it replaces (the name of the command is a `&'static str`), and the nesting of this crate carried them up. Measured during the change, the status held bare: `ImapAuthenticateError` and `ImapSessionOpenError` at 128 bytes where they were 112, `ImapClientError` at 136 where it was 120, past the 128 bytes at which clippy's `result_large_err` refuses every function returning them. The base was one step under the bound, so any field added to the common error crosses it.

The family boxes in that case (io-gmail's `GmailSendError::Api` on 2026-12-06, io-smtp's `RcptTo` forward path on 2026-12-07), and boxes the data, not the error. Here: `ImapCommandFailure::No` and `Bad` hold a `Box<ImapStatusError>`. A caller still matches `No(status)` in place and reads `status.code` and `status.text` through the box, and `ImapCommandError::status` still gives `Option<&ImapStatusError>`; building one takes a `Box::new`. `ImapCommandError` is 48 bytes and `ImapClientError` 104, the streamed FETCH errors now its largest. Other ways out, not taken: boxing the response code inside `ImapStatusError` (it breaks every pattern on a code), raising clippy's threshold (it moves the lint to every consumer returning the client error).

## Messages

Every message is the one of before but one: an IDLE whose DONE gets no completion reads `IMAP IDLE failed: server did not return a tagged response`, without `to DONE`. The labels `UID EXPUNGE` and `AUTHENTICATE <MECHANISM>` stay.

## Out of scope

- The answers of the chained CAPABILITY and ID (no status, a BYE not seen), kept as they are: they are among the answers the change of 2026-12-06 listed for a ruling.
- The names (`ImapCommandError`, `ImapCommandFailure`, `command`, `failure`, `Command`) are the design's.
