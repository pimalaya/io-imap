---
cairn: spec
capability: coroutines
---

# Coroutines

## Requirements

### Requirement: Command tags are drawn

Before each tagged command, a coroutine SHALL draw its tag: it asks the host `coroutine::IMAP_TAG_LEN` (8) random octets with io-random's `RandomBytes` and builds the command from `A` followed by those octets read as a big-endian integer, in decimal, a typed `Tag` that can be neither missing nor invalid. No coroutine, module nor catalogue SHALL keep a tag count: RFC 3501 §2.2.1 asks a different tag for each command of a connection, and two draws of 64 bits never meet in practice.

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

### Requirement: The bare core is no_std

io-imap SHALL be no_std whatever its features, and SHALL enable no `std` feature in its dependency tree, with or without the `client`, `server`, `scram`, `pim` and `url` features. The `client` feature SHALL gate the coroutines and the commands (the extension traits, `ImapSession`, `ImapClientError`, the tag and body modules); no feature pulls std, a host, a TLS provider or a source of randomness.

#### Scenario: Bare build

- **WHEN** io-imap is built with `--no-default-features`
- **THEN** no dependency has its `std` feature enabled

#### Scenario: Coroutines and server session

- **WHEN** io-imap is built with `--no-default-features --features client,server`
- **THEN** no dependency has its `std` feature enabled

#### Scenario: SCRAM alone

- **WHEN** io-imap is built with `--no-default-features --features scram`
- **THEN** its dependency tree holds no rand

### Requirement: An exchange ends on its own command's completion

A send, and each FETCH body stream, ends only on the tagged completion carrying the tag of the command it belongs to: the tag it was answered with, or the tag of the command a continuation or IDLE DONE belongs to. A tagged completion with another tag is skipped, whether it decodes as it is or only once its 8-bit text is read as `?`.

#### Scenario: Foreign completion first

- **WHEN** a send for the command tagged `A1` reads `B9 NO not yours`, then `A1 OK`
- **THEN** it keeps reading after `B9`, and completes with the `A1 OK` status

#### Scenario: Foreign completion holding 8-bit text

- **WHEN** a send for the command tagged `A1` reads `B9 NO [NONEXISTENT] Mailbox doesn't exist: Été`, then `A1 OK`
- **THEN** it keeps reading after `B9`, and completes with the `A1 OK` status

#### Scenario: Foreign completion before a streamed body

- **WHEN** a FETCH body stream for the command tagged `A1` reads `B9 OK stale`
- **THEN** it asks for another read instead of completing without a body

### Requirement: A completion holding 8-bit text is read

A tagged completion of the command that fails to decode only for the 8-bit bytes of its text, which IMAP4rev1 keeps ASCII but servers send (Dovecot echoes a UTF-8 mailbox name in a `NO`), SHALL be decoded again with each such byte read as `?`, and end the exchange with its status, in a send and in the FETCH body streams alike. An untagged response that does not decode SHALL be skipped, and so SHALL a line of no kind, such as the rest of a response cut by a newline: failing there would leave the rest of the answer to the next command. A line starting with `+` SHALL count as a continuation request whatever its text, the server waiting for what it asked.

#### Scenario: Dovecot names a missing mailbox

- **WHEN** a send for the command tagged `A1` reads `A1 NO [NONEXISTENT] Mailbox doesn't exist: Été`
- **THEN** it completes with the `NO` status and the text `Mailbox doesn't exist: ??t??`

### Requirement: A synchronising literal waits for its continuation request

A send SHALL write a synchronising literal only after decoding a command continuation request read since the line announcing that literal was written (RFC 3501 sections 4.3 and 7.5). Bytes holding no continuation request (an untagged response, a completion of another command, part of a line) SHALL leave the literal unsent and the send reading. One continuation request releases one literal. A tagged completion of the command, or a BYE, read in place of the continuation request ends the exchange with the literal unsent.

#### Scenario: Untagged line first

- **WHEN** a send wrote `A1 APPEND INBOX {2}` and reads `* OK [ALERT] mailbox almost full`
- **THEN** it asks for another read, and writes the literal once it reads `+ go`

#### Scenario: Continuation request split across reads

- **WHEN** a send wrote `A1 APPEND INBOX {2}` and reads `+ g`, then `o` and the line end
- **THEN** it writes the literal after the second read only, and completes with the `A1 OK` status read next

#### Scenario: Refusal split across reads

- **WHEN** a send wrote `A1 APPEND INBOX {2}` and reads `A1 NO [OVERQUOTA] quota exc`, then `eeded` and the line end
- **THEN** it completes with the `NO` status and never writes the literal

### Requirement: An exchange collects responses within a budget

A send SHALL collect the untagged data and status responses read before its completion within a budget of responses and of summed wire octets, and fail with `ResponseTooLong` on the first response past either bound. The default budget is 16,777,216 responses and 1 GiB. CAPABILITY, ID, LOGIN and every AUTHENTICATE exchange, the commands sent before authentication, SHALL use a budget of 1024 responses and 1 MiB. The raw passthrough SHALL capture at most `max_response_len` octets, 1 GiB by default.

#### Scenario: Endless untagged run before authentication

- **WHEN** a CAPABILITY exchange reads 2000 `* 1 EXISTS` lines and no tagged completion
- **THEN** it fails with `ResponseTooLong` carrying the budget of 1024 responses and 1 MiB

#### Scenario: Budget filled exactly

- **WHEN** a send with a budget of 2 responses and 24 octets reads `* 1 EXISTS`, `* 2 EXISTS`, then its `OK`
- **THEN** it completes with both responses

### Requirement: The raw passthrough returns the responses as received

`imap_raw` SHALL return every response read until the tagged completion of every command sent, in the order received, one entry per response framed as every exchange frames them, each holding its exact octets: its lines with their CRLF and its literals as sent. A line inside a literal SHALL NOT start a response. A response past `ImapRawOptions::max_message_len` octets (100 MiB by default) SHALL fail the exchange with `MessageTooLong`. `imap_raw_tags` SHALL refuse, without I/O, the batches `imap_raw` refuses before writing.

#### Scenario: Latin-1 literal

- **WHEN** a raw `A1 FETCH 1 BODY[]` reads `* 1 FETCH (BODY[] {4}\r\nab\xe9c)\r\n`, then `A1 OK done\r\n`
- **THEN** it returns those two responses, the octet `0xe9` kept

#### Scenario: Body line spelling a completion

- **WHEN** a raw `A1 FETCH 1 BODY[]` reads a 21-octet literal of seven `0xe9` octets, CRLF and `A1 NO forged`, then `A1 OK done`
- **THEN** it returns two responses, the literal whole in the first, and `A1 OK done` as the second

#### Scenario: Response past the read limit

- **WHEN** a raw exchange reads a response past `max_message_len` octets
- **THEN** it fails with `MessageTooLong`

### Requirement: A LOGOUT ends on its completion, not on its BYE

An untagged BYE ends an exchange at once, the server closing the session, except for LOGOUT, whose BYE precedes its tagged completion (RFC 3501 section 6.1.3): a LOGOUT send SHALL read on to that completion, and the LOGOUT succeeds as well when the stream ends or fails after the BYE.

#### Scenario: BYE and completion in two reads

- **WHEN** a LOGOUT tagged `A1` reads `* BYE bye`, then `A1 OK LOGOUT completed` in a second read
- **THEN** it asks for the second read and completes with success

#### Scenario: Stream closed after the BYE

- **WHEN** a LOGOUT reads `* BYE bye`, then the end of the stream or a failed read
- **THEN** it completes with success

### Requirement: Bytes read past a completion stay with the connection

Every exchange SHALL consume the responses of its own command only, up to its tagged completion, a BYE (but for a LOGOUT) or a continuation request, leaving the bytes past it in the host's read buffer, where the next exchange on the stream reads them; a LOGOUT takes a BYE already read past its completion. Before writing a tagged command, an exchange SHALL take the whole responses already in the buffer: the untagged ones join it, while a completion or a continuation request, which cannot answer a command not yet sent, is skipped. STARTTLS SHALL discard the whole lines read past the greeting before its command.

#### Scenario: BYE behind the completion

- **WHEN** a FETCH body stream reads `A1 OK done` followed by `* BYE bye` in the same read
- **THEN** it completes, and the host's buffer holds `* BYE bye`

#### Scenario: A continuation request read early

- **GIVEN** a NOOP whose completion came with `+ go` in the same read
- **WHEN** an APPEND of a synchronising literal follows
- **THEN** it writes its line and waits for a continuation request read after it before writing the literal

#### Scenario: A completion read early

- **GIVEN** a NOOP whose completion came with `A2 OK early` in the same read
- **WHEN** the next command is tagged `A2`
- **THEN** it reads on, and completes on the `A2` completion read after its line

### Requirement: A refused command reports its response code

The error of a command refused with NO or BAD SHALL carry the kind, the response code and the text of that completion, for every command but STARTTLS, whose reply is read without a codec. The blocking client's error SHALL give access to it without matching on the command, including for a command refused while opening a session, running a watch or sorting client-side. `ImapStatusError::code_bytes` SHALL spell the response code as on the wire, without its brackets.

#### Scenario: APPEND to a missing mailbox

- **WHEN** an APPEND completes with `NO [TRYCREATE] mailbox does not exist`
- **THEN** its error holds the kind `NO`, the code `TRYCREATE` and the text `mailbox does not exist`, and displays as `IMAP APPEND failed: NO mailbox does not exist`

#### Scenario: Authentication refused while opening a session

- **WHEN** the AUTHENTICATE PLAIN of a session being opened completes with `NO [ALERT] account disabled`
- **THEN** the client error gives the kind `NO`, the code `ALERT` and the text `account disabled`

#### Scenario: Code spelled as sent

- **WHEN** a command completes with `NO [COPYUID 7 1:3 4:6] refused`
- **THEN** `code_bytes` of its error is `COPYUID 7 1:3 4:6`

### Requirement: A skipped response is kept

A send SHALL keep the raw bytes of every response of no tag it skipped for not decoding, in its output, counted against its budget. A `FETCH` response recovered in part (message-fetch, "A FETCH line keeps the items that decode") SHALL NOT be skipped.

#### Scenario: Undecodable FLAGS line

- **WHEN** a send reads `* FLAGS (OIB-Seen-[Gmail]/All Mail)`, then its `OK`
- **THEN** it completes, and its output holds that line as skipped

### Requirement: NOOP and CHECK return the mailbox updates

NOOP and CHECK SHALL return what the server reports of the selected mailbox with their response: the EXISTS and RECENT counts, the expunged sequence numbers in the order sent, the vanished UID ranges and the FETCH data.

#### Scenario: Two expunges and a new message

- **WHEN** a NOOP reads `* 3 EXPUNGE`, `* 3 EXPUNGE`, `* 5 EXISTS`, then its `OK`
- **THEN** it returns the expunged sequence numbers 3 and 3, and 5 messages

### Requirement: A bound SCRAM exchange runs under the PLUS name

The SCRAM-SHA-256 coroutine SHALL announce `SCRAM-SHA-256-PLUS` when its credentials carry a channel binding, and `SCRAM-SHA-256` otherwise.

#### Scenario: Bound credentials

- **WHEN** the credentials carry a `tls-exporter` binding
- **THEN** the command written is `AUTHENTICATE SCRAM-SHA-256-PLUS`

### Requirement: STARTTLS completes on OK only

The STARTTLS coroutine SHALL complete with success only on a tagged `OK`, fail with `No` or `Bad` carrying the server's text on any other tagged reply, and fail with `Bye` when the greeting is a BYE.

#### Scenario: TLS refused

- **WHEN** the server answers `A1 NO TLS not available`
- **THEN** the coroutine fails with `No` and the text `TLS not available`

#### Scenario: BYE greeting

- **WHEN** the server greets with `* BYE overloaded`
- **THEN** the coroutine fails with `Bye` and the text `overloaded` without writing STARTTLS

### Requirement: A refused mechanism cancels its AUTHENTICATE exchange

An AUTHENTICATE coroutine whose mechanism refuses a challenge SHALL send the `*` cancellation under the tag of the exchange (RFC 3501 section 6.2.2), read the tagged reply, then fail with the error of the mechanism, whatever the reply and when the stream ends before it. A mechanism error raised before the command is written, or once the tagged completion is read, fails at once.

#### Scenario: Challenge after the credentials went inline

- **WHEN** an AUTHENTICATE PLAIN tagged `A1` sent its credentials inline and reads `+ `
- **THEN** it writes `*`, reads `A1 BAD AUTHENTICATE cancelled`, and fails with the mechanism's `UnexpectedChallenge`

#### Scenario: Cancellation left unanswered

- **WHEN** the stream ends after the `*` is written
- **THEN** the coroutine fails with the error of the mechanism, not with the end of stream

### Requirement: A command returning data returns what its response held beside it

FETCH over a sequence set, STORE, SEARCH, SORT, THREAD, STATUS, LIST, LSUB, EXPUNGE, UID EXPUNGE, SELECT, EXAMINE, NOOP and CHECK SHALL complete with an output holding their result, the texts of the `ALERT` response codes read in the untagged status responses and in the completion, the untagged responses skipped for not decoding, and the `FETCH` responses recovered in part. The client-side SORT SHALL add up those of its SEARCH and of each of its FETCH commands. The mailbox watcher SHALL take a snapshot as complete only when nothing was skipped and no response recovered in part failed `UID`, `FLAGS` or `MODSEQ`.

#### Scenario: One FETCH line does not decode

- **WHEN** a FETCH reads `* 1 FETCH (FLAGS (\Seen))`, `* 2 FETCH (FLAGS (OIB-Seen-[Gmail]/All Mail))`, `* OK [ALERT] quota almost reached`, then its `OK`
- **THEN** its output holds the data of message 1, message 2 in `partial` with `FLAGS` failed, and the alert `quota almost reached`

#### Scenario: Client-side SORT

- **WHEN** the SEARCH of a client-side SORT skips one line and its FETCH another
- **THEN** the output of the SORT holds both lines as skipped

### Requirement: A literal is written uncopied

A send SHALL drop the command once it is encoded, and write each literal in write requests of its own, never appended to a line nor a line to it: up to io-net's `NET_WRITE_CHUNK` octets, the literal moved out of the encoded command as the payload of one request; past it, copied one chunk at a time. A buffered APPEND SHALL borrow its message (`&[u8]`) and SHALL add no more than one copy of it to the heap, the one its encoder makes, its caller keeping the message.

#### Scenario: Synchronising literal

- **WHEN** an APPEND of `hi` tagged `A1` reads `+ go`
- **THEN** it writes `hi`, then the line end in a second write

#### Scenario: Non-synchronising literal

- **WHEN** an APPEND of `hi` with a non-synchronising literal is given its tag
- **THEN** it writes the line ending in `{2+}`, `hi`, then the line end, in three writes and without reading

#### Scenario: Peak of a buffered APPEND

- **WHEN** a buffered APPEND of 8 MiB, lent by a caller keeping it, runs to its completion
- **THEN** the heap grows by less than 12 MiB at its peak

### Requirement: An error carries the first octets of a response

The errors holding a response that did not decode or exceeded its bound, in a send, the greeting and IDLE, SHALL carry its first 1024 octets at most.

#### Scenario: Undecodable line of 64 KiB

- **WHEN** a send reads a tagged line of 64 KiB that does not decode
- **THEN** it fails with `DecodingFailure` holding the first 1024 octets of the line

### Requirement: URL errors show scheme, host and port only

The errors of `ImapSessionTransport::from_url` SHALL hold and print the scheme, host and port of the URL, never its userinfo, path or query.

#### Scenario: Unsupported scheme with credentials

- **WHEN** `https://alice:hunter2@example.org:8443/inbox?token=abc` is read
- **THEN** the error reads ``IMAP URL `https://example.org:8443` has unsupported scheme `https` (expected `imap`, `imaps` or `unix`)``

### Requirement: A SCRAM client nonce left empty is drawn

`imap_auth_scram_sha256` SHALL draw a client nonce left empty before anything is written: 18 bytes asked of the host with io-random's `RandomBytes`, in standard base64 (24 characters), whatever runs the coroutine (`imap_authenticate`, the session opening, the commands, a host pumping it by hand). A host failing to give them SHALL fail the exchange with `ImapAuthScramSha256Error::Random`, nothing written and the connection kept. A nonce given SHALL be sent untouched; one shorter than 18 bytes, or holding a comma or a byte outside printable ASCII, SHALL fail with the `InvalidNonce` error of the mechanism before anything is written. An empty nonce SHALL never reach the wire, and SHALL never be refused.

#### Scenario: Empty nonce

- **GIVEN** a host answering random bytes 0, 1, 2 and so on
- **WHEN** the coroutine runs with credentials whose nonce is empty
- **THEN** it asks 18 random bytes, and its client-first-message carries `r=AAECAwQFBgcICQoLDA0ODxAR`

#### Scenario: Short nonce

- **WHEN** the coroutine runs with credentials whose nonce holds 17 bytes
- **THEN** it fails with `InvalidNonce`, and nothing is written

#### Scenario: No random bytes

- **GIVEN** a host failing every random request
- **WHEN** a session is opened with SCRAM credentials whose nonce is empty
- **THEN** it fails with `AuthScramSha256(Random)` once greeted, no AUTHENTICATE written

### Requirement: A SCRAM iteration count is bounded

The SCRAM-SHA-256 coroutine SHALL refuse a server-first-message whose iteration count lies outside the bounds of its options, 4096 to five million by default, before deriving a key: it cancels the exchange and fails with the `IterationCountTooLow` or `IterationCountTooHigh` error of the mechanism. `ImapAuthenticateOptions` and `ImapSessionOpenOptions` SHALL carry them to the coroutine as `scram_min_iterations` and `scram_max_iterations`, which is how the `imap_session_open` command takes them. Both fields exist whatever the features, so that a feature enabled elsewhere in a build adds no field to a literal.

#### Scenario: Count above the ceiling

- **WHEN** the options set a ceiling of 8192 and the server announces `i=8193`
- **THEN** the coroutine writes `*`, reads the tagged reply, and fails with `IterationCountTooHigh`

#### Scenario: Ceiling set on the session

- **WHEN** a session opened with a ceiling of 8192 authenticates with SCRAM-SHA-256 and the server announces `i=8193`
- **THEN** the session writes `*`, reads the tagged reply, and fails with `IterationCountTooHigh`

### Requirement: PLAIN and SCRAM credentials are prepared

AUTHENTICATE PLAIN and SCRAM-SHA-256 SHALL send, or derive from, the SASLprep form (RFC 4013) of their credentials in every build, and fail with the `Preparation` error of the mechanism on a credential holding a prohibited code point.

#### Scenario: Password altered by preparation

- **WHEN** an AUTHENTICATE PLAIN is given a password holding a soft hyphen (U+00AD)
- **THEN** the password goes out without it

### Requirement: Coroutines on io-free

Every client coroutine SHALL be an `async fn` over a vocabulary bound by the requests it yields (network reads and writes, and the random octets of each tag and of a SCRAM nonce left empty), with no transport nor source of randomness of its own. `coroutine::ImapIo` (the reads, the writes and io-random's `RandomIo`, whatever the features) SHALL bound the commands, AUTHENTICATE and its mechanisms included, `coroutine::ImapSessionIo` (`ImapIo`, the connect and the TLS upgrade) the session opening.

#### Scenario: One host for IMAP and SMTP

- **GIVEN** an application vocabulary embedding io-net's network group and io-random's request
- **WHEN** an IMAP and an SMTP coroutine run over it
- **THEN** one host answers both

### Requirement: STARTTLS refuses an injection itself

The STARTTLS coroutine SHALL fail with `Injection` when bytes follow its tagged OK, leaving them unread, so that no caller upgrades the stream past them.

#### Scenario: Plaintext behind the OK

- **GIVEN** a server answering `A1 OK begin TLS` followed by `* injected` in the same read
- **WHEN** the coroutine reads the answer
- **THEN** it fails with `Injection`, and `* injected` stays unread in the host's buffer

### Requirement: A response is bounded by the budget

A response SHALL be framed in the host's read buffer, its literals included, and SHALL fail the exchange with `MessageTooLong` once it grows past the `message` bound of the exchange's budget, 100 MiB by default and 1 MiB before authentication. The greeting SHALL be bounded as the commands sent before authentication.

#### Scenario: A literal announced past the bound

- **GIVEN** a budget of 32 octets per response
- **WHEN** a response announces a literal of 99999999999999999999 octets
- **THEN** the exchange fails with `MessageTooLong` before holding more than the bound and a read

### Requirement: STARTTLS needs a host name

Opening a session with STARTTLS over a local socket SHALL fail with `StartTlsOverUnix` before connecting, as over TLS it fails with `StartTlsOverTls`.

### Requirement: The session connects with its network profile

`imap_session_connect` SHALL ask the connection with a `NetConnectTo` holding the endpoint of its transport and the `NetProfile` of its options, `NetProfile(0)` by default.

#### Scenario: A profile of its own

- **GIVEN** session options naming profile 3
- **WHEN** the session connects
- **THEN** the connect request names profile 3

### Requirement: One vocabulary over io-net's network group

`coroutine::Imap` SHALL embed io-net's network group (`Net(group io_net::net_group)`) beside io-random's `RandomBytes` (`Random`), for a host or a test pumping the coroutines by hand. The coroutines SHALL stay bounded by `ImapIo` and `ImapSessionIo`, never by `Imap`, so that they run on an application's catalogue. The docs of `ImapRun` SHALL say that the commands read with no deadline of their own, the catalogue's net module bounding each read.

#### Scenario: A coroutine on a catalogue

- **GIVEN** an application's catalogue holding a net module and a random module
- **WHEN** a command runs on it
- **THEN** its coroutine runs over the catalogue's vocabulary, not over `Imap`

### Requirement: One AUTHENTICATE over every framed mechanism

`rfc3501::authenticate::imap_authenticate` SHALL run the AUTHENTICATE coroutine of the mechanism the credentials (io-sasl's `Sasl`) name, with `ImapAuthenticateOptions`, LOGIN credentials running `AUTHENTICATE LOGIN`, and SHALL fail with `ImapAuthenticateError::UnsupportedMechanism`, naming it, before anything is written, for a mechanism this crate does not frame. It SHALL be the only SASL command of `ImapRun`, `imap_authenticate(session, sasl, opts)`, beside the LOGIN command, `imap_login(session, user, password, opts)`, whose password is a `SecretString`. `imap_session_open` SHALL send the LOGIN command for LOGIN credentials and run `imap_authenticate` for the others, lifting its errors to its own variants.

#### Scenario: LOGIN credentials

- **GIVEN** LOGIN credentials for `alice`
- **WHEN** `imap_authenticate` runs without an initial response
- **THEN** it writes `A1 AUTHENTICATE LOGIN`, then the user name and the password each in answer to its challenge

### Requirement: Each error message says its own level

Every error SHALL be written by hand, with its own `Display` and `Error`. A `Display` SHALL NOT print the error it wraps, which `source()` returns, so each message of a chain says one level once; a variant holding only a cause opaque to the caller (a status text, a parser's message) MAY print it.

#### Scenario: A SELECT timing out

- **WHEN** a SELECT fails on a read timeout
- **THEN** the chain reads `IMAP SELECT failed`, `IMAP command failed`, `Network request timed out`

### Requirement: One error for the commands with no failure of their own

A command with no failure of its own (ID, APPEND and its APPENDUID twin, CHECK, CLOSE, COPY, CREATE, DELETE, EXAMINE, EXPUNGE, LIST, LSUB, NOOP, RENAME, SEARCH, SELECT, STATUS, STORE, SUBSCRIBE, UNSUBSCRIBE, UNSELECT, UID EXPUNGE, ENABLE, MOVE) SHALL fail with `send::ImapCommandError`, written by hand: a struct holding `command`, the name of the command as its message prints it, and `failure`, a `send::ImapCommandFailure`, one of `No` and `Bad` (the status of the completion, in a box that keeps the error small), `Bye` (the text of the BYE), `MissingTagged` and `Send` (the exchange that failed). It SHALL read `IMAP <COMMAND> failed`, followed by `: NO <text>`, `: BAD <text>`, `: BYE <text>` or `: server did not return a tagged response`, and alone for `Send`, whose send error is its source. `command` SHALL be the keyword of the command, `UID EXPUNGE` for a UID EXPUNGE and `AUTHENTICATE <MECHANISM>` for an AUTHENTICATE. Those commands SHALL run on one crate-private step, `send::imap_send_ok` or `imap_send_ok_with`, which sends, names the command and turns its failed exchange, its BYE, its missing completion, its NO or its BAD into the failure, in that order: no other code SHALL build the common error for them.

A command with a failure of its own SHALL declare its own error, written by hand the same way. It SHALL hold the common error in one `Command` variant, printing its message and returning its source, when it runs on the command exchange (CAPABILITY, FETCH, THREAD, SORT, LOGIN, LOGOUT, IDLE, the streamed APPEND, the six AUTHENTICATE mechanisms), and SHALL keep its own variants when it reads the stream itself (the two streamed FETCHes, STARTTLS, the greeting, the raw command).

The ID chained after a LOGIN or an AUTHENTICATE SHALL fail in the `Command` variant of the authentication's error, its `command` reading `ID`: it answers its status and its BYE as any command.

An error holding the common error in two variants SHALL NOT let it convert into the second one: the SEARCH of a client-side SORT is mapped to `Search`, and `ImapMailboxWatchError` converts from neither its EXAMINE nor its ENABLE, each mapped where it runs.

#### Scenario: A refused UID EXPUNGE

- **WHEN** a UID EXPUNGE completes with `NO [TRYCREATE] refused`
- **THEN** its error reads `IMAP UID EXPUNGE failed: NO refused`, alone in its chain, and gives the kind `NO`

#### Scenario: A NOOP reading the end of the stream

- **WHEN** a NOOP reads the end of the stream in place of its completion
- **THEN** the chain reads `IMAP NOOP failed`, `Reached unexpected EOF on IMAP stream`

#### Scenario: An ID refused after a login

- **GIVEN** a LOGIN, or an AUTHENTICATE PLAIN, chaining an ID
- **WHEN** the authentication completes with OK and the ID with `NO refused`
- **THEN** it fails with the `Command` variant, whose `command` is `ID`, reading `IMAP ID failed: NO refused` and giving the kind `NO`

#### Scenario: A SEARCH refused in a client-side sort

- **WHEN** the SEARCH of a client-side SORT completes with `NO [CANNOT] refused`
- **THEN** the SORT fails with the `Search` variant, reading `IMAP SEARCH failed: NO refused`

#### Scenario: An ENABLE refused in a watch

- **WHEN** the ENABLE of a watch completes with `NO [CANNOT] not now`
- **THEN** the watch fails with the `Enable` variant, reading `IMAP ENABLE error` then `IMAP ENABLE failed: NO not now`, its mailbox never told open
