---
cairn: spec
capability: testing
---

# Testing

## Requirements

### Requirement: The scripted host

The scripted host of tests/scripted/mod.rs SHALL take the shape io-smtp's takes: the steps `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade` and `Fail`; `script` returning the output of a coroutine, `run` returning it with the bytes left unread and the tags given, and `Scripted`, running coroutines one after the other over one read buffer and one tag count. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes. Beside it, `Host` SHALL answer each read with the next canned chunk then with the end of the stream and record every write (`replay`), and tests/scripted/stream.rs SHALL script the body requests of the streamed APPEND and FETCHes. The commands SHALL run on test catalogues, `blocking` (`app!`) and `futures` (`app_async!`), over scripted modules: a net module answering each read with the next canned chunk (tests/scripted/net.rs), a body sink, a watch module, a clock interrupting every sleep and a random module drawing tags `A1`, `A2` and so on and any other bytes 0, 1, 2 and so on (tests/scripted/random.rs, through `scripted::draw`, a draw of `IMAP_TAG_LEN` octets being a tag's); `Scripted`, `Host` and the stream host answer the random requests the same way; `replies` builds the blocking one with a session on `HANDLE`. A test SHALL never reach a real server: the live tests, ignored by default and run by CI only, run on a catalogue over the net, env, random and time modules of io-net-std, io-env-std, io-random-std and io-time-std (tests/common/mod.rs).

### Requirement: Tests through the public API live in tests/

A test going through the public API SHALL live in tests/, grouped by topic into a few test binaries; src/ SHALL keep only the unit tests of private items.

#### Scenario: A test of a private helper

- **GIVEN** a test calling a private function, such as the COPYUID reading of a non-standard code
- **WHEN** the tests move
- **THEN** it stays in the `mod tests` of its module, and the API does not widen for it
