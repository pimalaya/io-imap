---
cairn: change
id: connect-and-write-deadlines
status: landed
created: 2026-12-06
---

# The read deadline bounds the connect, the handshake and writes

## Why

`ImapClientStdConnectOptions::read_timeout` bounded reads only: pimalaya-stream's `NetHost` ran the TCP connect, the proxy handshake and the TLS handshake with no deadline, and its writes waited for ever. A server accepting the connection and never answering the ClientHello blocked `ImapClientStd::connect`, and a server that stops reading blocked a large APPEND, past the documented deadline. The same defect was proven in io-managesieve, io-http and io-oauth by the reviews of 2026-12-06; pimalaya-stream now takes a connect and a write timeout (its change connect-and-write-deadlines).

## What

- `ImapClientStd::connect` gives its `NetHost` the read timeout as connect and write timeouts: the TCP connect (through a proxy or not), the TLS handshake of `imaps://` and of STARTTLS, and each socket write fail with `TimedOut` once it passed, the connection lost. Each socket operation has the whole timeout, not the connect as a whole; the name resolution and the connect of a Unix-domain socket still wait for ever.
- The docs of `read_timeout` and the CHANGELOG line say so.

## Consumers

Himalaya's IMAP host builds its own `NetHost` and follows in its own repository.
