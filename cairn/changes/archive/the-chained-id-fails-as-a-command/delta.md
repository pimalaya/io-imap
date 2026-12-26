---
cairn: delta
change: the-chained-id-fails-as-a-command
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: One error for the commands with no failure of their own

The ID chained after a LOGIN or an AUTHENTICATE SHALL fail in the `Command` variant of the authentication's error, its `command` reading `ID`: it answers its status and its BYE as any command.

An error holding the common error in two variants SHALL NOT let it convert into the second one: the SEARCH of a client-side SORT is mapped to `Search`, and `ImapMailboxWatchError` converts from neither its EXAMINE nor its ENABLE, each mapped where it runs.

#### Scenario: An ID refused after a login

- **GIVEN** a LOGIN, or an AUTHENTICATE PLAIN, chaining an ID
- **WHEN** the authentication completes with OK and the ID with `NO refused`
- **THEN** it fails with the `Command` variant, whose `command` is `ID`, reading `IMAP ID failed: NO refused` and giving the kind `NO`

### Requirement: Every variant of the command error answers both questions

#### Scenario: A CAPABILITY chained after a login

- **WHEN** the CAPABILITY chained after a LOGIN is refused with NO, or answered with a BYE
- **THEN** the command error gives no status, and the connection is not lost

#### Scenario: An ID chained after a login

- **WHEN** the ID chained after a LOGIN, or an AUTHENTICATE, is refused with NO
- **THEN** the command error gives the status of that NO, and the connection is kept
- **WHEN** it is answered with a BYE
- **THEN** the connection is lost

## REMOVED Requirements
