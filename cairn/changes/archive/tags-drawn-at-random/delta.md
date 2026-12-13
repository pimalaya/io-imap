---
cairn: delta
change: tags-drawn-at-random
---

## ADDED Requirements

### Requirement: Command tags are drawn

Before each tagged command, a coroutine SHALL draw its tag: it asks the host `coroutine::IMAP_TAG_LEN` (8) random octets with io-free's `RandomBytes` and builds the command from `A` followed by those octets read as a big-endian integer, in decimal, a typed `Tag` that can be neither missing nor invalid. No coroutine, module nor catalogue SHALL keep a tag count: RFC 3501 §2.2.1 asks a different tag for each command of a connection, and two draws of 64 bits never meet in practice.

A host giving no octets, or fewer than asked, SHALL fail the command before a byte of it is written, the random error as its source, giving no status and losing no connection: `send::ImapSendError::Random` on the command exchange, and the `Random` variant of `ImapStartTlsError`, `ImapMessageFetchStreamError` and `ImapMessageFetchStreamBatchError` for the exchanges drawing their tag themselves.

#### Scenario: Chained command

- **GIVEN** an AUTHENTICATE completing on the bytes it read, and a CAPABILITY chained after it
- **WHEN** the exchange of the CAPABILITY starts
- **THEN** it draws its tag instead of reading those bytes as its tag

#### Scenario: The form of a tag

- **WHEN** the host answers the draw with eight octets `0xff`
- **THEN** the tag is `A18446744073709551615`

#### Scenario: A tag never drawn

- **GIVEN** a session whose random module has no source
- **WHEN** a NOOP runs on it
- **THEN** it fails reading `IMAP NOOP failed`, `Draw IMAP command tag error`, `No secure source of random bytes on the host`, nothing is written, the session is kept, and the next NOOP, its tag drawn, runs

## MODIFIED Requirements

### Requirement: Coroutines on io-free

Every client coroutine SHALL be an `async fn` over a vocabulary bound by the requests it yields (network reads and writes, and the random octets of each tag and of a SCRAM nonce left empty), with no transport nor source of randomness of its own. `coroutine::ImapIo` (the reads, the writes and io-free's `RandomIo`, whatever the features) SHALL bound the commands, AUTHENTICATE and its mechanisms included, `coroutine::ImapSessionIo` (`ImapIo`, the connect and the TLS upgrade) the session opening.

#### Scenario: One host for IMAP and SMTP

- **GIVEN** an application vocabulary embedding io-free's network group and its random request
- **WHEN** an IMAP and an SMTP coroutine run over it
- **THEN** one host answers both

### Requirement: One vocabulary over io-free's network group

`coroutine::Imap` SHALL embed io-free's network group (`Net(group io_free::net_group)`) beside io-free's `RandomBytes` (`Random`), for a host or a test pumping the coroutines by hand. The coroutines SHALL stay bounded by `ImapIo` and `ImapSessionIo`, never by `Imap`, so that they run on an application's catalogue. The docs of `ImapRun` SHALL say that the commands read with no deadline of their own, the catalogue's net module bounding each read.

#### Scenario: A coroutine on a catalogue

- **GIVEN** an application's catalogue holding a net module and a random module
- **WHEN** a command runs on it
- **THEN** its coroutine runs over the catalogue's vocabulary, not over `Imap`

### Requirement: The commands extend the catalogue's runners

#### Scenario: A session on a catalogue

- **GIVEN** a catalogue whose net module answers a greeting then a NOOP
- **WHEN** the application opens a session and runs `imap_noop` on it
- **THEN** the session runs on the stream the net module connected, and the NOOP is tagged from the random module

### Requirement: The scripted host

The scripted host of tests/scripted/mod.rs SHALL take the shape io-smtp's takes: the steps `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade` and `Fail`; `script` returning the output of a coroutine, `run` returning it with the bytes left unread and the tags given, and `Scripted`, running coroutines one after the other over one read buffer and one tag count. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes. Beside it, `Host` SHALL answer each read with the next canned chunk then with the end of the stream and record every write (`replay`), and tests/scripted/stream.rs SHALL script the body requests of the streamed APPEND and FETCHes. The commands SHALL run on test catalogues, `blocking` (`app!`) and `futures` (`app_async!`), over scripted modules: a net module answering each read with the next canned chunk (tests/scripted/net.rs), a body sink, a watch module, a clock interrupting every sleep and a random module drawing tags `A1`, `A2` and so on and any other bytes 0, 1, 2 and so on (tests/scripted/random.rs, through `scripted::draw`, a draw of `IMAP_TAG_LEN` octets being a tag's); `Scripted`, `Host` and the stream host answer the random requests the same way; `replies` builds the blocking one with a session on `HANDLE`. A test SHALL never reach a real server: the live tests, ignored by default and run by CI only, run on a catalogue over io-free-hosts' net and random modules (tests/common/mod.rs).

## REMOVED Requirements

### Requirement: Command tags come from the caller

Replaced by "Command tags are drawn".

### Requirement: Tags come from the tag module

`ImapTagNext`, its slot and `tag::ImapTags` are gone: no catalogue names a tag module.
