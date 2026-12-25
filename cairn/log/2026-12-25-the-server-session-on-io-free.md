---
cairn: log
change: the-server-session-on-io-free
landed: 2026-12-25
---

# The server session on io-free

`ImapServerSession` was the last hand-written state machine of the crate. It is now one coroutine, `serve`, like io-smtp's server session, and the authentication coroutines run io-sasl's mechanisms, themselves ported, through a pump.

- A push goes through an interrupted read, the convention of the client's IDLE: the host fails the pending read with `NetError::Interrupted`, the session asks what to write and reads again.
- The host's requests carry what it read from the session between two resumes (the extensions turned on), a running session lending its state to no one.

Checked against io-imap 0.12.0 as published: 300,000 random sessions (pipelining, literals, SASL, IDLE, STARTTLS, interrupted reads, partial answers, BYE) gave the same requests in the same order, the same bytes and the same final state.

Capability moved: server-session.
