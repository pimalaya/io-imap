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

### Requirement: The SCRAM nonce is asked of the host

`ImapPimVocab` SHALL ask io-free's `RandomIo` whatever the cargo features. With the `scram` feature, `ImapPimSasl::ScramSha256` SHALL exist without the `std` feature, and a backend configured with it SHALL ask its host 18 random bytes (`RandomBytes`) each time it opens a session, before it resolves the password and before it connects, its client nonce being those bytes in base64: 24 characters, each printable and none a comma (RFC 5802 section 5.1). A `RandomError` SHALL fail the addition as `PimError::Failed`, the error its source, with no connection opened and no secret resolved nor forgotten. A backend configured with another mechanism, or with none, SHALL ask no random bytes.

#### Scenario: The nonce the host drew

- **GIVEN** a backend configured with SCRAM-SHA-256, its host answering `RandomBytes` with the 18 bytes 0 to 17
- **WHEN** it adds a message to a server advertising SASL-IR
- **THEN** the host was asked 18 bytes once, and the client-first-message the server reads is `n,,n=alice,r=AAECAwQFBgcICQoLDA0ODxAR`

#### Scenario: A host without a source

- **GIVEN** a backend configured with SCRAM-SHA-256, its host answering `RandomError::Unavailable`
- **WHEN** it adds a message
- **THEN** the addition fails as `PimError::Failed` with that error as its source, the server accepted no connection and the password program did not run

#### Scenario: Another mechanism

- **GIVEN** a backend configured with PLAIN
- **WHEN** it adds a message
- **THEN** the host was asked no random bytes
