---
cairn: change
id: connect-profiles
status: landed
created: 2026-12-05
---

# The session connects with its network profile

## Why

io-free's `NetConnect` asks a `NetConnectTo`, an endpoint and a `NetProfile` (io-free cairn/log/2026-12-05-connect-profiles.md, 2026-12-05-connect-to-struct.md), so an application host serving several backends opens each connection with the TLS and proxy of its own configuration (io-pim cairn/changes/backends-with-their-own-network, ruled by the owner on 2026-12-05).

## What

- `ImapSessionOpenOptions::profile`, `NetProfile(0)` by default, asked by `imap_session_connect` with the endpoint; the pim backend's configuration carries it through `session`.
- The std client answers the connect with its host's settings for that profile.
