---
cairn: change
id: client-error-answers-by-variant
status: landed
created: 2026-12-06
---

# The client error answers by variant

## Why

The coroutine-v2 audit of 2026-12-06 found `ImapClientError::status` and `ImapClientError::is_connection_lost` written as nested patterns over every command error by hand, each ending in a wildcard arm. A command added later and forgotten there answered `None` or `false` without a word from the compiler.

## What

- `ImapCommandError`, the crate-private trait of the command errors, gains two accessors beside its constructors: `status`, the NO or BAD that refused the command, and `is_bye`, whether the server closed the session. `imap_command_error!` generates both.
- The errors outside the macro answer by hand, in a match naming every variant: `ImapAuthenticateError`, `ImapSessionOpenError` and `ImapMailboxWatchError` ask the error they wrap; `ImapLogoutError` and the two streamed FETCH errors give their own status; the greeting, STARTTLS, raw, streamed FETCH, streamed APPEND and IDLE errors tell through `ends_session` what loses the connection past a BYE (an end of stream, a response left mid-way, a literal half sent).
- `ImapMessageSortError` implements the trait by hand instead of through the macro, its fallback wrapping a SEARCH and a FETCH error that both accessors ask.
- `status` and `is_connection_lost` become matches over the variants of `ImapClientError` with no wildcard arm: a command variant asks the error it wraps, those answering nothing are grouped by name. The search of the source chain for a lost stream stays as it was.

Nothing public changes, and no answer changes.

## Not done

Four answers look wrong and are kept, this change preserving behaviour; they are pinned by the table tests and left to a ruling:

- `ImapGreetingGetError::MessageTooLong`, `ImapIdleError::MessageTooLong`, `ImapRawError::MessageTooLong` and `ImapRawError::ResponseTooLong` leave the stream inside a response, yet are not a lost connection, when `ImapSendError::MessageTooLong` is.
- `ImapStartTlsError::LineTooLong` and `Injection` leave unread bytes on the stream and are not a lost connection.
- A BYE answering the CAPABILITY chained after a greeting is not seen, as documented for the one chained after a login.
- `NoWithError` of OAUTHBEARER and XOAUTH2 is a NO without a status: `status` gives `None`.
