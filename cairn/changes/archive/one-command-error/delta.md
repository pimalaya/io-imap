---
cairn: delta
change: one-command-error
---

## ADDED Requirements

### Requirement: One error for the commands with no failure of their own

A command with no failure of its own (ID, APPEND and its APPENDUID twin, CHECK, CLOSE, COPY, CREATE, DELETE, EXAMINE, EXPUNGE, LIST, LSUB, NOOP, RENAME, SEARCH, SELECT, STATUS, STORE, SUBSCRIBE, UNSUBSCRIBE, UNSELECT, UID EXPUNGE, ENABLE, MOVE) SHALL fail with `send::ImapCommandError`, written by hand: a struct holding `command`, the name of the command as its message prints it, and `failure`, a `send::ImapCommandFailure`, one of `No` and `Bad` (the status of the completion, in a box that keeps the error small), `Bye` (the text of the BYE), `MissingTagged` and `Send` (the exchange that failed). It SHALL read `IMAP <COMMAND> failed`, followed by `: NO <text>`, `: BAD <text>`, `: BYE <text>` or `: server did not return a tagged response`, and alone for `Send`, whose send error is its source. `command` SHALL be the keyword of the command, `UID EXPUNGE` for a UID EXPUNGE and `AUTHENTICATE <MECHANISM>` for an AUTHENTICATE. Those commands SHALL run on one crate-private step, `send::imap_send_ok` or `imap_send_ok_with`, which sends, names the command and turns its failed exchange, its BYE, its missing completion, its NO or its BAD into the failure, in that order: no other code SHALL build the common error for them.

A command with a failure of its own SHALL declare its own error, written by hand the same way. It SHALL hold the common error in one `Command` variant, printing its message and returning its source, when it runs on the command exchange (CAPABILITY, FETCH, THREAD, SORT, LOGIN, LOGOUT, IDLE, the streamed APPEND, the six AUTHENTICATE mechanisms), and SHALL keep its own variants when it reads the stream itself (the two streamed FETCHes, STARTTLS, the greeting, the raw command).

An error holding the common error in two variants SHALL NOT let it convert into the second one: the ID chained after a LOGIN or an AUTHENTICATE reaches `ServerId` through a constructor handed by name, the SEARCH of a client-side SORT is mapped to `Search`, and `ImapMailboxWatchError` converts from neither its EXAMINE nor its ENABLE, each mapped where it runs.

#### Scenario: A refused UID EXPUNGE

- **WHEN** a UID EXPUNGE completes with `NO [TRYCREATE] refused`
- **THEN** its error reads `IMAP UID EXPUNGE failed: NO refused`, alone in its chain, and gives the kind `NO`

#### Scenario: A NOOP reading the end of the stream

- **WHEN** a NOOP reads the end of the stream in place of its completion
- **THEN** the chain reads `IMAP NOOP failed`, `Reached unexpected EOF on IMAP stream`

#### Scenario: An ID refused after a login

- **GIVEN** a LOGIN, or an AUTHENTICATE PLAIN, chaining an ID
- **WHEN** the authentication completes with OK and the ID with `NO refused`
- **THEN** it fails with the `ServerId` variant, reading `IMAP ID failed: NO refused`

#### Scenario: A SEARCH refused in a client-side sort

- **WHEN** the SEARCH of a client-side SORT completes with `NO [CANNOT] refused`
- **THEN** the SORT fails with the `Search` variant, reading `IMAP SEARCH failed: NO refused`

#### Scenario: An ENABLE refused in a watch

- **WHEN** the ENABLE of a watch completes with `NO [CANNOT] not now`
- **THEN** the watch fails with the `Enable` variant, reading `IMAP ENABLE error` then `IMAP ENABLE failed: NO not now`, its mailbox never told open

### Requirement: The client error holds the commands with no failure of their own in one variant

`ImapClientError` SHALL hold the failure of every command with no failure of its own in one variant, `Command(ImapCommandError)`, and one variant for each coroutine error of its own shape, each with a `From`, so `run` takes any coroutine of the crate. A variant holding a coroutine error SHALL print that error's message and return its source: the client error adds no level to the chain.

#### Scenario: Every command refused through a client

- **GIVEN** each command a client runs on the command exchange, answered a NO, a BAD, a BYE, a continuation request in place of its completion, the end of the stream and a response that does not decode
- **WHEN** its error chain is walked through `source()`
- **THEN** it reads `IMAP <COMMAND> failed`, with the refusal after it or the send error as its source, naming the command sent; the status is the one of the NO or the BAD, and the connection is lost on the BYE and on the end of the stream only

## MODIFIED Requirements

### Requirement: Every variant of the client error answers both questions

`ImapClientError::status` and `ImapClientError::is_connection_lost` SHALL each match every variant of `ImapClientError` by name, with no wildcard arm, so a variant added later does not compile before it answers both. A variant holding the error of a command SHALL ask that error for its NO or BAD status and for what ends the session: `send::ImapCommandError` answers both (`status`, `is_bye`) for the commands with no failure of their own, and every other error (the commands holding the common one in a `Command` variant, the session, the authentication, the watch, the client-side sort, the streamed bodies, the greeting, STARTTLS, the raw command, LOGOUT) writes its answers by hand, naming every variant of its own, its `Command` variant asking the common error. `is_connection_lost` SHALL first search the source chain for a lost stream, whatever the variant.

#### Scenario: A variant added later

- **WHEN** a variant is added to `ImapClientError` and one of the two functions does not name it
- **THEN** the crate does not compile

#### Scenario: A BYE while sorting client-side

- **WHEN** the FETCH of a client-side sort ends on a BYE
- **THEN** the client error asks the sort error, which asks its FETCH error, and the connection is lost

#### Scenario: A CAPABILITY or an ID chained after a login

- **WHEN** the CAPABILITY or the ID chained after a LOGIN is refused with NO, or answered with a BYE
- **THEN** the client error gives no status, and the connection is not lost

### Requirement: IDLE handles a BYE and an undecodable line as a send does

A BYE read while idling SHALL end the coroutine with the `Command` variant of `ImapIdleError`, its failure a `Bye` carrying the server's text and its command `IDLE`. An untagged response that does not decode SHALL be skipped.

#### Scenario: Autologout

- **WHEN** an idling coroutine reads `* BYE Autologout`
- **THEN** it fails with a `Bye` failure and the text `Autologout`

#### Scenario: Undecodable untagged line

- **WHEN** an idling coroutine reads `* FLAGS (OIB-Seen-[Gmail]/All Mail)`, then `* 5 EXISTS`
- **THEN** it hands over an event holding the EXISTS alone

## REMOVED Requirements
