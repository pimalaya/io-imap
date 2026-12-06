---
cairn: delta
change: client-error-answers-by-variant
---

## ADDED Requirements

### Requirement: Every variant of the client error answers both questions

`ImapClientError::status` and `ImapClientError::is_connection_lost` SHALL each match every variant of `ImapClientError` by name, with no wildcard arm, so a variant added later does not compile before it answers both. A variant wrapping a command error SHALL ask that error for its NO or BAD status and for what ends the session: `imap_command_error!` generates both answers for an error of the common shape (`No`, `Bad`, `Bye`, `MissingTagged`), and an error of its own shape (the session, the authentication, the watch, the client-side sort, the streamed bodies, the greeting, STARTTLS, the raw command, LOGOUT) writes them by hand, naming every variant of its own. `is_connection_lost` SHALL first search the source chain for a lost stream, whatever the variant.

#### Scenario: A variant added later

- **WHEN** a variant is added to `ImapClientError` and one of the two functions does not name it
- **THEN** the crate does not compile

#### Scenario: A BYE while sorting client-side

- **WHEN** the FETCH of a client-side sort ends on a BYE
- **THEN** the client error asks the sort error, which asks its FETCH error, and the connection is lost

#### Scenario: A CAPABILITY chained after a login

- **WHEN** the CAPABILITY chained after a LOGIN is refused with NO, or answered with a BYE
- **THEN** the client error gives no status, and the connection is not lost

## MODIFIED Requirements

## REMOVED Requirements
