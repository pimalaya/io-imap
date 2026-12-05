---
cairn: spec
capability: pim-backend
---

# io-pim backend

## Requirements

### Requirement: An io-pim backend

With the `pim` feature, `ImapPimBackend` SHALL state `mail.message.add` only, append the message to the collection with its flags, give the id the server names through APPENDUID, keep one session between additions and check it with `NOOP` before reuse, close the handle of a session that failed to start, and forget its secret when the server refused it.

#### Scenario: A sent copy filed

- **GIVEN** an SMTP sender and an IMAP store, a copy asked in `Sent`
- **WHEN** `pim_mail_send` sends a message
- **THEN** the server receives one APPEND to `Sent` with `\Seen`, and the send reports the id APPENDUID named
