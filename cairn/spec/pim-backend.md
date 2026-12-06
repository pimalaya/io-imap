---
cairn: spec
capability: pim-backend
---

# io-pim backend

## Requirements

### Requirement: An io-pim backend

With the `pim` feature, `ImapPimBackend` SHALL state `mail.message.add` only, append the message to the collection with its flags, handing APPEND the bytes the params borrow and copying none itself, give the id the server names through APPENDUID, keep one session between additions and check it with `NOOP` before reuse, close the handle of a session that failed to start, and forget its secret when the server refused it.

#### Scenario: A sent copy filed

- **GIVEN** an SMTP sender and an IMAP store, a copy asked in `Sent`
- **WHEN** `pim_mail_send` sends a message
- **THEN** the server receives one APPEND to `Sent` with `\Seen`, and the send reports the id APPENDUID named

### Requirement: A lent session

`ImapPimBackend::with_session` SHALL add on the authenticated session the application opened and lent it, logging in no second time. The backend SHALL send no `NOOP` on a lent session and SHALL leave it open when closed; a lent session failing other than by a NO or BAD SHALL be dropped without being closed, and the next addition SHALL open a session of the backend's own.

#### Scenario: A send and its copy on one session

- **GIVEN** an application that opened an IMAP session for its own commands and lent it to the backend
- **WHEN** the backend adds two messages, then is closed
- **THEN** the server reads one AUTHENTICATE, two APPENDs and no LOGOUT, and the session stays open
