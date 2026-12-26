---
cairn: tasks
change: connect-and-write-deadlines
---

- [x] `connect` sets the read timeout as the `NetHost` connect and write timeouts
- [x] `client::tests::a_silent_tls_peer_fails_the_connect_at_the_read_deadline` and `a_peer_not_reading_fails_a_write_at_the_read_deadline` (a 64 MiB APPEND literal), modelled on io-managesieve's review proofs; both fail on the code before (still blocked 2 s past a 200 ms deadline, checked on 2026-12-06)
- [x] Docs of `read_timeout`, CHANGELOG
