---
cairn: delta
change: family-alignment
---

## ADDED Requirements

### Requirement: Only the network profile the std client holds

`ImapClientStd::connect` SHALL fail with `ImapClientError::ProfileUnsupported`, naming the profile, when `session.profile` is not `NetProfile(0)`, before opening any socket: its `NetHost` holds the TLS and proxy of its options as profile 0 only. The error SHALL NOT tell a lost connection.

#### Scenario: Profile 3

- **GIVEN** session options naming `NetProfile(3)`
- **WHEN** `connect` runs against a listening socket
- **THEN** it fails with `ProfileUnsupported(NetProfile(3))`, reading `IMAP network profile 3 unsupported: the std client connects with profile 0 only`, and the socket accepted no connection

### Requirement: One vocabulary over io-free's network group

`coroutine::Imap` SHALL embed io-free's network group (`Net(group io_free::net_group)`) beside the tag request, so that pimalaya-stream's `NetHost::answer` answers the network requests whole, and `ImapClientStd` SHALL answer them with it, but the reads of the mailbox watch, which it answers itself to look at its shutdown flag. The coroutines SHALL stay bounded by `ImapIo` and `ImapSessionIo`, never by `Imap`. The `run` docs of `ImapClient` and `ImapClientAsync` SHALL say that the commands read with no deadline of their own, a host setting its own.

#### Scenario: A close asked through run

- **GIVEN** an `ImapClientStd` connected to a server
- **WHEN** a coroutine closing its stream runs through `run`
- **THEN** the server reads the end of the stream, and the next command fails with an error telling a lost connection

### Requirement: One AUTHENTICATE over every framed mechanism

`rfc3501::authenticate::imap_authenticate` SHALL run the AUTHENTICATE coroutine of the mechanism the credentials (io-sasl's `Sasl`) name, with `ImapAuthenticateOptions`, LOGIN credentials running `AUTHENTICATE LOGIN`, and SHALL fail with `ImapAuthenticateError::UnsupportedMechanism`, naming it, before anything is written, for a mechanism this crate does not frame. It SHALL be the only SASL method of the client traits, `authenticate(sasl, opts)`, beside the LOGIN command, `login(user, password, opts)`, whose password is a `SecretString`. `imap_session_open` SHALL send the LOGIN command for LOGIN credentials and run `imap_authenticate` for the others, lifting its errors to its own variants.

#### Scenario: LOGIN credentials

- **GIVEN** LOGIN credentials for `alice`
- **WHEN** `imap_authenticate` runs without an initial response
- **THEN** it writes `A1 AUTHENTICATE LOGIN`, then the user name and the password each in answer to its challenge

### Requirement: The scripted host

The scripted host of src/coroutine/script.rs SHALL take the shape io-smtp's and io-managesieve's take: the steps `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade` and `Fail`; `script` returning the output of a coroutine, `run` returning it with the bytes left unread and the tags given, and `Scripted`, running coroutines one after the other over one read buffer and one tag count, which a test implements the client traits on. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes.

## MODIFIED Requirements

### Requirement: The bare core is no_std

Building io-imap without default features enables no `std` feature in its dependency tree, with the `client`, `server` and `scram` features as without them. The `client` feature SHALL gate the client traits, `ImapClientError`, `IO` and `HANDLE` as well, so that a host of its own implements them without std. Only the `std` feature pulls std, with pimalaya-stream, the imap-types tag generator the std client answers tags with, the rand dependency that draws a SCRAM nonce, the std client and its own methods, and the `Io` variant of `ImapClientError`, which carries a std `io::Error` of the caller's sinks and sources.

#### Scenario: Bare build

- **WHEN** io-imap is built with `--no-default-features`
- **THEN** no dependency has its `std` feature enabled

#### Scenario: Coroutines and server session

- **WHEN** io-imap is built with `--no-default-features --features client,server`
- **THEN** no dependency has its `std` feature enabled

#### Scenario: SCRAM alone

- **WHEN** io-imap is built with `--no-default-features --features scram`
- **THEN** its dependency tree holds no rand

### Requirement: The std client bounds its reads

The std client SHALL fail a read with `TimedOut` once `ImapClientStdConnectOptions::read_timeout` (60 s by default), the read timeout of its `NetHost` (`set_read_timeout`), passed without a byte, when the command asked no deadline of its own, the connection then lost; the reads of a streamed body SHALL wait the same. The same timeout SHALL bound, as the connect and write timeouts of the client's `NetHost`, the connect (through a proxy or not), the TLS handshake of the connect and of STARTTLS, and each socket write, a timeout passing failing with `TimedOut`, the connection lost. The timeout SHALL apply to each socket operation (the TCP connect to each resolved address, each read or write of a proxy or TLS handshake, each write), not to the connect or the command as a whole. The name resolution and the connect of a Unix-domain socket wait for ever.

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
