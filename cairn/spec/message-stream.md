---
cairn: spec
capability: message-stream
---

# Message stream

## Requirements

### Requirement: A streamed body is bounded and sent once

The single FETCH body stream SHALL fail with `LiteralTooLong` when the body announces more octets than `max_literal_len` (100 MiB by default) or than the size its caller declared. The batched stream SHALL stream the body of a UID once, and fail with `UidRepeated` when a second body carries the same UID.

#### Scenario: Body announcing 4 GiB

- **WHEN** the single stream reads `* 1 FETCH (BODY[] {4294967295}`
- **THEN** it fails with `LiteralTooLong` before asking for any body octet

#### Scenario: Body repeated

- **WHEN** the batched stream reads two bodies for UID 10
- **THEN** it fails with `UidRepeated` at the second
