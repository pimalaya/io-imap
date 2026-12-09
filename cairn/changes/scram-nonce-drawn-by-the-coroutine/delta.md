---
cairn: delta
change: scram-nonce-drawn-by-the-coroutine
---

## ADDED Requirements

### Requirement: A SCRAM client nonce left empty is drawn

`imap_auth_scram_sha256` SHALL draw a client nonce left empty before anything is written: 18 bytes asked of the host with io-free's `RandomBytes`, in standard base64 (24 characters), whatever runs the coroutine. A host failing to give them SHALL fail the exchange with `ImapAuthScramSha256Error::Random`, nothing written and the connection kept. A nonce given SHALL be sent untouched. An empty nonce SHALL never reach the wire, and SHALL never be refused.

#### Scenario: Empty nonce

- **GIVEN** a host answering random bytes 0, 1, 2 and so on
- **WHEN** the coroutine runs with credentials whose nonce is empty
- **THEN** it asks 18 random bytes, and its client-first-message carries `r=AAECAwQFBgcICQoLDA0ODxAR`

## MODIFIED Requirements

### Requirement: Coroutines on io-free

`coroutine::ImapAuthenticateIo` (`ImapIo` and io-free's `RandomIo`, whatever the features) SHALL bound AUTHENTICATE and its mechanisms, `coroutine::ImapSessionIo` building on it.

### Requirement: One vocabulary over io-free's network group

`coroutine::Imap` SHALL hold io-free's `RandomBytes` (`Random`) beside the network group and the tag request.

### Requirement: A session failing to start closes its stream

SCRAM credentials with an empty client nonce SHALL open the session, the SCRAM coroutine drawing the nonce from the catalogue's random module; so SHALL `imap_authenticate`.

## REMOVED Requirements

### Requirement: A SCRAM exchange needs a client nonce

Replaced by "A SCRAM client nonce left empty is drawn": no `EmptyNonce`, no refusal before connecting.
