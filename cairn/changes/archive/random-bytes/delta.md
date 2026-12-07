---
cairn: delta
change: random-bytes
---

## ADDED Requirements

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

### Requirement: The async client trait tells of a dropped run

The docs of `ImapClientAsync` SHALL say that a `run` future dropped before it completes (a timeout, a `select`) leaves a reply of its command on the stream, and that an implementation SHALL NOT run the next command on that stream: it opens a new one, or refuses with io-free's `RunGuard`, returned as a lost connection.

## MODIFIED Requirements

## REMOVED Requirements
