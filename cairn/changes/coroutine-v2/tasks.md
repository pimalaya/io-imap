---
cairn: tasks
change: coroutine-v2
---

## A. Read and snapshot

- [x] Owner's rulings: full port; sessions per mailbox deferred
- [ ] Read io-free cairn/spec (vocabulary, driver, buffers), io-smtp's `coroutine-v2` history and its changes flat-io-feasibility and std-client-on-net-host, the prototype ~/code/pimalaya/.night-audit/pushpull/io-imap-flat, io-imap cairn/spec
- [ ] Snapshot master: test names and counts, clippy, feature builds (`--no-default-features`, `client`, `server`, `std`, `scram`)
- [x] Branch `coroutine-v2` from master, this plan committed on it

## B. Core

- [ ] `ImapIo` and the tag request, `imap_send` and the fragmentizer from the read buffer
- [ ] Greeting, capability, login, SASL mechanisms, STARTTLS, session open (connect and start split as io-smtp's)
- [ ] Select, examine, append, their tests

## C. The other coroutines

- [ ] rfc3501 folder, then each extension folder
- [ ] IDLE and the watch, after the prototype

## D. Clients and tests

- [ ] `ImapClient` and `ImapClientAsync` on io-free, `ImapClientStd` on `NetHost`, `new(stream)` dropped
- [ ] tests/scripted, tests/rfc3501 and the others ported, examples, docs, CHANGELOG
- [ ] Whole suite, clippy, docs with broken links denied, feature builds

## E. io-pim backend

- [ ] Feature `pim`, `ImapPimBackend` serving `mail.message.add`, kept session, `NOOP`, `LOGOUT`, failed start closed, refused secret forgotten
- [ ] Tests against a loopback server

## F. Himalaya

- [ ] Adapter on the new client, suite identical
- [ ] Send-and-file through `pim_mail_send`, SMTP sender and IMAP store; `pim_mail_send_check` read before I/O
- [ ] Tests for the rules at risk: copy failing after a send, `--no-save`, the copy's flags, the saved id, a store without the capability, error codes
- [ ] Lines deleted against added

## G. Close

- [ ] Live on the Fastmail test account, on the owner's word
- [ ] Fold into cairn/spec, log, CHANGELOG; report beside io-pim's
