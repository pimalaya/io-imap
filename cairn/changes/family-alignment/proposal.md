---
cairn: change
id: family-alignment
status: landed
created: 2026-12-06
---

# One API shape across the socket crates

## Why

The owner ruled on io-free's change family-alignment (io-free cairn/changes/family-alignment/proposal.md, section "Owner rulings, 2026-12-06"): io-imap, io-smtp and io-managesieve take one shape, so an application implementing their trait pairs on its own host learns one rule. This change applies the rulings that reach io-imap: 3, 3a, 4, 10, 11, 12 and 13.

## What

- Ruling 3: `ImapClientStd::connect` refuses session options naming a network profile other than 0 with the new `ImapClientError::ProfileUnsupported`, before any connection: its `NetHost` holds profile 0 only.
- Ruling 3a: the std client gives its `NetHost` the read timeout with `set_read_timeout` beside the connect and write timeouts, and answers the network requests with `NetHost::answer`; the `timeout.or(read_timeout)` rewrites and the client's own `read_timeout` field go, the streamed bodies reading with the host's timeout too. The `run` docs of both traits say the coroutines read with no deadline of their own and a host sets its own.
- Ruling 4: `Imap` embeds `Net(group io_free::net_group)` beside `Tag(ImapTagNext)`: `ImapYield::Net(NetYield)` and `ImapOutput::Net(NetOutput)` replace the `Read`, `Write`, `Connect` and `TlsUpgrade` variants, and the vocabulary now holds `NetClose` too. The std client's own vocabularies (the streamed bodies', the watch's) embed the group as well. `ImapIo` and `ImapSessionIo` keep naming the requests the coroutines ask. A vocabulary with a group entry has no generated `forward` method nor `Relay` impl: a layer forwards with `NetYield::forward` and `ImapTagNext::forward`.
- Ruling 10: the `client` module, its trait pair, `ImapClientError`, `IO` and `HANDLE` compile under the `client` feature, without std; `ImapClientStd`, its options, `connect`, its own methods (the watch, the streamed bodies) and `IMAP_READ_TIMEOUT` stay under `std`. `ImapClientError::Io(io::Error)` stays, under `std`: the caller's sinks and sources of the std client's streamed bodies and the watch worker fail with a std `io::Error`, which no no_std build has, and the std client is what returns it.
- Ruling 11: one `authenticate(Sasl, opts)` trait method, over a new coroutine `rfc3501::authenticate::imap_authenticate` running the mechanism the credentials name, replaces `auth_anonymous`, `auth_login`, `auth_plain`, `auth_oauthbearer`, `auth_xoauth2` and `auth_scram_sha256`; `login` stays the LOGIN command and takes its password as `&SecretString`. The session runs its SASL step through the same coroutine, LOGIN credentials still sending the LOGIN command there.
- Ruling 12: the mailbox watch's own sleep (`watch_sleep`) stays: pimalaya-stream's `TimeHost::interruptible` does not reproduce it exactly (see "Not done").
- Ruling 13: the scripted host of src/coroutine/script.rs takes the family's shape: `Scripted`, running coroutines one after the other and counting tags across them, under `script` and `run`, and a canned read larger than the free space of the buffer handed over in several reads.

## Not done

`watch_sleep` and `TimeHost::sleep` (pimalaya-stream src/time.rs, interruptible) differ in three ways, so the watch keeps its own: `watch_sleep` returns `Ok` from a zero sleep and from a sleep whose flag was raised during its last step, where `TimeHost` returns `TimeInterrupted` in both cases (it looks at the flag before deciding the sleep is over); and `watch_sleep` counts its steps down, the oversleep of each step adding up, where `TimeHost` sleeps to a deadline on the monotonic clock. The watch's clock (`start.elapsed()`) equals `TimeHost::now` of a host created at the same instant. Moving onto `TimeHost` would end a polling watch one command earlier at shutdown and keep its interval exact: a behaviour change for the owner to rule on, not an alignment.

## Consumers

Himalaya's IMAP host (src/imap/host.rs) and pim backend answer the vocabulary and call the authentication methods: they follow in their own repository. io-imap's pim backend follows in this change.
