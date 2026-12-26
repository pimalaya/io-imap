---
cairn: delta
change: connect-and-write-deadlines
---

## ADDED Requirements

## MODIFIED Requirements

### Requirement: The std client bounds its reads

The std client SHALL fail a read with `TimedOut` once `ImapClientStdConnectOptions::read_timeout` (60 s by default) passed without a byte, when the command asked no deadline of its own, the connection then lost. The same timeout SHALL bound, as the connect and write timeouts of the client's `NetHost`, the connect (through a proxy or not), the TLS handshake of the connect and of STARTTLS, and each socket write, a timeout passing failing with `TimedOut`, the connection lost. The timeout SHALL apply to each socket operation (the TCP connect to each resolved address, each read or write of a proxy or TLS handshake, each write), not to the connect or the command as a whole. The name resolution and the connect of a Unix-domain socket wait for ever.

#### Scenario: A silent server

- **GIVEN** a server going silent after its greeting, and a read timeout of 200 ms
- **WHEN** a NOOP runs
- **THEN** it fails within a second, the connection lost

#### Scenario: A server that never answers the ClientHello

- **GIVEN** an `imaps://` server accepting the connection and sending nothing, and a read timeout of 200 ms
- **WHEN** the client connects
- **THEN** the connect fails with the session's `Net(TimedOut)` within 2 s

#### Scenario: A server that stops reading

- **GIVEN** a server answering the APPEND continuation request then reading nothing, and a read timeout of 200 ms
- **WHEN** a 64 MiB message is appended
- **THEN** the APPEND fails with `Net(TimedOut)` within 2 s, the connection lost

## REMOVED Requirements
