---
cairn: delta
change: connect-profiles
---

## ADDED Requirements

### Requirement: The session connects with its network profile

`imap_session_connect` SHALL ask the connection with a `NetConnectTo` holding the endpoint of its transport and the `NetProfile` of its options, `NetProfile(0)` by default.

#### Scenario: A profile of its own
- GIVEN session options naming profile 3
- WHEN the session connects
- THEN the connect request names profile 3

## MODIFIED Requirements

## REMOVED Requirements
