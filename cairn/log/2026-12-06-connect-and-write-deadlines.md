---
cairn: log
change: connect-and-write-deadlines
landed: 2026-12-06
---

# The read deadline bounds the connect, the handshake and writes

`ImapClientStdConnectOptions::read_timeout` bounded reads only: pimalaya-stream's `NetHost` ran the TCP connect, the proxy handshake and the TLS handshake with no deadline, and its writes waited for ever, so a server never answering the ClientHello blocked `ImapClientStd::connect` and a server that stops reading blocked a large APPEND, past the documented deadline. `ImapClientStd::connect` now gives its `NetHost` the read timeout as connect and write timeouts (pimalaya-stream's change connect-and-write-deadlines): the TCP connect (through a proxy or not), the TLS handshake of `imaps://` and of STARTTLS, and each socket write fail with `TimedOut` once it passed, the connection lost. Each socket operation has the whole timeout, not the connect as a whole; the name resolution and the connect of a Unix-domain socket still wait for ever. The same defect was proven in io-managesieve, io-http and io-oauth by the reviews of 2026-12-06. Himalaya's IMAP host builds its own `NetHost` and follows in its own repository.

Capabilities moved: std-client ("The std client bounds its reads" modified: the connect, the handshakes and writes bounded too; the scenario "A silent server" kept, "A server that never answers the ClientHello" and "A server that stops reading" added).

Verified: `client::tests::a_silent_tls_peer_fails_the_connect_at_the_read_deadline` and `a_peer_not_reading_fails_a_write_at_the_read_deadline` (a 64 MiB APPEND literal), modelled on io-managesieve's review proofs, both failing on the code before (still blocked 2 s past a 200 ms deadline, checked on 2026-12-06); docs of `read_timeout` and CHANGELOG updated.
