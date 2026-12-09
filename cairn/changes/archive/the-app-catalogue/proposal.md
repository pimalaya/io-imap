---
cairn: change
id: the-app-catalogue
status: landed
created: 2026-12-09
---

# The app catalogue

## Why

io-free's change the-app-catalogue (io-free cairn/changes/the-app-catalogue, owner rulings of 2026-12-09) moves the mechanics around the coroutines into the application: one `app!` catalogue per application, its modules serving what the coroutines ask, and libraries extending io-free's runners instead of shipping clients. Phase 4 of its plan ports every protocol crate.

io-imap was behind io-free master too: it built against 840cad1, before the modules by concern and the named request params. Its std client, src/client/std.rs (934 lines), built its own host on pimalaya-stream from `tls` and `proxy` options, pumped its coroutines through two private vocabularies and three hand-written loops, kept a `lost` flag, and streamed bodies through a private `BodyHost`; src/client/connect.rs prepared the connect (profile and ALPN checks, a SCRAM nonce drawn with rand).

## What

- Follow io-free master: `net::connect`, `net::tls` paths, the named `NetReadParams` and `NetWriteParams` in every host of the docs, tests, examples and fuzz targets.
- Remove the std client, its connect preparation, the `std` and `connect` features, the pimalaya-stream and rand dependencies, `client::IO`, `client::HANDLE`, the `ImapClient` and `ImapClientAsync` traits, and the `Io`, `AlpnConflict`, `ProfileUnsupported` and `Transport` variants of `ImapClientError`.
- Generate three pairs of extension traits with `io_free::run_traits!`, one per capability bound, so an application imports what its catalogue serves: `ImapRun`/`ImapRunAsync` (`ImapClientIo`: the session's requests and `NetClose`), `ImapBodyRun`/`ImapBodyRunAsync` (`ImapMessageBodyIo`), `ImapWatchRun`/`ImapWatchRunAsync` (`ImapMailboxWatchIo`). The methods are named after the coroutines (`imap_mailbox_list`), the arguments those of the old client but the session.
- `client::ImapSession`, the no_std session state passed from command to command: the handle, `pre_authenticated`, the lost flag (`ImapSession::run` refuses a lost session unwritten and loses it on a failure telling a lost connection, `NetOutOfStep` included). `imap_session_open` closes the stream of a session failing to start.
- `ImapTagNext` becomes a slot of its own, served by `tag::ImapTags` (`A1`, `A2`...).
- The body requests and the new `ImapMessageBodyRead` route to the `body::ImapMessageBody` slot. `body::ImapMessageBodies<S>` serves it over an `ImapMessageBodySink`, answering `ImapMessageBodyStream` and `ImapMessageBodyWrite` through a front coroutine that reads and writes the stream through the catalogue's net module.
- The watch requests route to the `watch::ImapMailboxWatch` slot, served by an application's module.
- Coroutines untouched, but the `Route` impls the macro of the body requests gains.

### The body sink: a module, not a lent value

A command of `run_traits!` only reaches its runner's `run`: it cannot lend a value to a module. A sink lent as `&mut dyn` would be served by a layer inside the run, pumping the command over a vocabulary of its own and forwarding the network requests down. A forwarded read moves its bytes into the layer's buffer, which dies with the run: the bytes read past the response (an unsolicited EXISTS) would be lost, and every read copied once more. A module of the catalogue answers where every other request is answered, on the catalogue's buffers, so the body requests became a slot, and the application sets the module's sink before a command. `ImapMessageBodyStream` asks the socket itself, which only the net module holds: the body module answers it with a front coroutine reading the stream through the net module and handing each chunk to its sink as an `ImapMessageBodyChunk`; `ImapMessageBodyWrite` likewise asks its sink `ImapMessageBodyRead`, a new request, and writes what it reads.

## Not ported

- The watch stream of the std client (`ImapMailboxWatchStream`: a worker thread, a channel, a shutdown flag polled every `shutdown_poll`): runtime-specific. An application runs `imap_mailbox_watch` on a catalogue of its own thread, its watch module forwarding the events, and ends it by interrupting the read or the sleep through its modules (io-free-hosts' `TimeHostStd::interruptible`).
- The SCRAM nonce drawn for credentials carrying none: a no_std command has no randomness, and the trait bound would ask a random module of every catalogue. The caller draws it, as the pim backend does, and the open refuses an empty one with `EmptyNonce` before connecting.
- The deadlines and the profile check: the net module's.

## Consumers

Every application using the std client: himalaya, neverest, carillon, sirup, android, linux. They move at phase 6 of io-free's plan.
