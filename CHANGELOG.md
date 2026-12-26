# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- **BREAKING**: Replaced the `scram` field of `rfc3501::authenticate::ImapAuthenticateOptions` and `session::ImapSessionOpenOptions` with `scram_min_iterations` and `scram_max_iterations`, present whatever the features.

  The `scram` feature added a field, so enabling it anywhere in a build broke a literal naming every field. `scram: SaslScramOptions { max_iterations: Some(n), .. }` becomes `scram_max_iterations: Some(n)`.
- **BREAKING**: Ported `server::ImapServerSession` onto io-free: `serve(io, handle)` runs a whole connection over the bound `ImapServerIo`, in place of `resume` with `ImapServerArg`. The bytes on the wire are unchanged.

  `ImapServerYield` is now the request sum of the `ImapServer` vocabulary, `ImapServerOutput` its answers: `Command` holds the command and the extensions turned on, `WantsResponse` becomes `CommandNext`, `StartTls` io-net's `TlsAccept`, and `Close` the end of `serve`. A host with something to push interrupts the pending read (`NetError::Interrupted`) and answers `Push`. The `server` feature pulls io-free and io-net.

- **BREAKING**: Follows io-sasl's port onto io-free; the authentication coroutines ask the same requests and write the same bytes.
- **BREAKING**: Changed the answer to `ImapServerLogin` and `ImapServerAuthenticate` from a `bool` to `server::ImapServerVerdict`: `Accept`, `Reject` (NO with AUTHENTICATIONFAILED, the former `false`), `No` with a code and a text of the host, such as UNAVAILABLE, and `Bye`, which ends the session.
- **BREAKING**: Removed the `ServerId` variant of `ImapLoginError`, `ImapAuthAnonymousError`, `ImapAuthLoginError`, `ImapAuthPlainError`, `ImapAuthOauthbearerError`, `ImapAuthXoauth2Error` and `ImapAuthScramSha256Error`: the ID chained after an authentication (`auto_id`) fails in their `Command` variant, whose `command` reads `ID`. Its NO or BAD now gives its status, and its BYE loses the connection, where both were hidden before; the messages are unchanged.
- **BREAKING**: Removed the client: `ImapClientStd` and its own methods, `ImapMailboxWatchStream` and its options, `client::connect::ImapClientConnectOptions`, `ImapClientConnect` and `IMAP_READ_TIMEOUT`, the `ImapClient` and `ImapClientAsync` traits, `client::IO` and `client::HANDLE`. The crate builds no host: an application declares its catalogue with io-free's `app!`, its net and random modules from io-net-std and io-random-std among its modules, and runs the commands of `client::ImapRun` (blocking) or `client::ImapRunAsync` (`Send` futures) on it, passing the `client::ImapSession` the open gave from command to command. `ImapClientStd::connect(&url, opts)` is `app.imap_session_open(&ImapSessionTransport::from_url(&url)?, sasl, opts.session)`, giving the session and the capabilities; the TLS, the proxy and the deadlines are the net module's view, and a SCRAM nonce left empty is drawn from the random module as the std client drew it (below). Each command is named after its coroutine and takes the session first: `client.noop()` is `app.imap_noop(&mut session)`, `list` is `imap_mailbox_list`, `select_qresync` is `imap_mailbox_select_qresync`, `uid_expunge` is `imap_message_expunge_uid`, `id` is `imap_server_id`, `enable` is `imap_extension_enable`, `greeting` is `imap_greeting_get`, `capability` is `imap_capability_get`, `starttls` is `imap_start_tls`, and so on; `status` takes a `Vec` of item names. The streamed commands are `client::ImapBodyRun` (`fetch_body_stream` is `imap_message_fetch_stream(&mut session, id, opts)`, `fetch_bodies_stream` is `imap_message_fetch_stream_batch`, `append_stream` is `imap_message_append_stream(&mut session, mailbox, len, opts)`), their bodies moving through the catalogue's `body` module in place of a sink or a source lent to the call. The watch is `client::ImapWatchRun::imap_mailbox_watch`, run on a catalogue of its own thread, its events going to the application's module of the `watch::ImapMailboxWatch` slot; the worker thread, its channel and its shutdown flag are gone. A command on a lost session fails unwritten with `ConnectionLost`, and a stream a dropped run left out of step loses the session.
- **BREAKING**: Removed the `Io`, `AlpnConflict`, `ProfileUnsupported` and `Transport` variants of `ImapClientError`: a sink or a source fails a streamed command with its own error as the source of the network error, and the profile and the ALPN are the net module's.
- **BREAKING**: Routed the body requests to the `body::ImapMessageBody` slot, so that a catalogue serves them; a host pumping the coroutines by hand sees no change.
- **BREAKING**: Followed io-free master: its modules by concern (`NetEndpoint` and `NetProfile` from `io_net::connect`, `NetTlsUpgrade` from `io_net::tls`) and its named request params (a host reads `NetReadParams` and `NetWriteParams` by name).
- **BREAKING**: Made `rfc7677::auth_scram_sha_256::imap_auth_scram_sha256` draw a client nonce left empty from the host's random bytes before anything is written, where it refused it with `EmptyNonce`, which is gone: 18 bytes asked with io-random's `RandomBytes`, in base64 (24 characters), as the `pim` backend draws its own. A nonce given is sent untouched, and one too short still fails with the mechanism's `InvalidNonce`. `ImapAuthScramSha256Error::Random` carries the host's failure, nothing written and the connection kept.

  The SCRAM coroutine asks it whatever the features, and every command draws its tag from it (below), so `coroutine::ImapIo` includes io-random's `RandomIo`, `coroutine::ImapSessionIo` and `client::ImapRunIo` with it, and `coroutine::Imap` holds `Random(RandomBytes)`: a host pumping the coroutines by hand answers `ImapYield::Random(len)` (a match with no wildcard adds the arm), a layer forwards it with `RandomBytes::forward`, and an application catalogue running `ImapRun` names a random module (`random: io_random_std;`, from io-random-std). `session::imap_session_open` and the `imap_session_open` command no longer refuse an empty nonce before connecting: the session opens and its AUTHENTICATE carries a drawn nonce, as the std client's did.
- Raised the minimum supported Rust version to 1.92, the single MSRV of the Pimalaya io-* family: the async commands failed to compile on 1.89 to 1.91 (E0308, "one type is more general than the other").
- **BREAKING**: Ported the client onto [io-free](https://github.com/pimalaya/io-free). Every coroutine is now an `async fn(io, handle, ...)` asking requests of a vocabulary (network reads and writes, random octets for command tags) that a host answers, in place of `ImapCoroutine::resume` with a `Fragmentizer` and the `WantsTag`, `WantsRead`, `WantsWrite` yields. `ImapFooBar::new(..)` becomes `imap_foo_bar(io, handle, ..)` (`ImapNoop` is `imap_noop`, `ImapMessageFetch` is `imap_message_fetch`, `ImapSessionOpen` is `imap_session_open`, and so on); options and outputs keep their names, and so do the errors but those of the commands with no failure of their own (see `send::ImapCommandError` below). `coroutine::Imap` is the vocabulary of the commands, `ImapIo` and `ImapSessionIo` the bounds a host's own vocabulary meets.
- **BREAKING**: Embedded io-free's whole network group in `coroutine::Imap` (`Net(group io_net::net_group)`) beside `Random(RandomBytes)`. `ImapYield::Read`, `Write`, `Connect` and `TlsUpgrade` become `ImapYield::Net(NetYield::Read(..))` and so on, `ImapOutput` likewise (`ImapOutput::Net(NetOutput::Write(..))`), and the vocabulary asks `NetClose` too, so a host's match answers `NetYield::Close`. A host on pimalaya-stream answers the whole group with `NetHost::answer(ask, answer)` in one arm, beside its random arm. A vocabulary holding a group has no generated `ImapYield::forward` nor `Relay` impl: a layer writes `ImapYield::Net(ask) => ask.forward(io, answer)` and `ImapYield::Random(len) => RandomBytes::forward(io, len, answer)`, its own vocabulary yielding `NetClose` as well.
- **BREAKING**: Renamed `send::ImapOutput<T>` to `send::ImapCommandOutput<T>`, `coroutine::ImapOutput` being the output sum of the `Imap` vocabulary. `ImapSend::command`, `new` and `receive` became `send::imap_send` (and `imap_send_with` taking a budget), `imap_send_message` and `imap_receive`.
- **BREAKING**: Drew the command tags: each command draws its own from 8 random octets of the host's (`coroutine::IMAP_TAG_LEN`), `A` followed by their decimal as a big-endian integer, and no tag count is kept anywhere, so the `MissingTag` and `InvalidTag` variants of the command errors are gone (`ImapRawError::MissingTag` stays: it refuses a raw command line carrying no tag), and so is `MessageIsPoisoned`. A host giving no octets fails the command before a byte is written, the connection kept, with the new `Random` variant of `send::ImapSendError`, `ImapStartTlsError`, `ImapMessageFetchStreamError` and `ImapMessageFetchStreamBatchError`, the random error as its source.
- **BREAKING**: Framed the responses in the host's read buffer: the bytes past a completion stay there for the next command, which takes the untagged data among them; a completion or a continuation request read before a command was written answers nothing. `ImapSendBudget` gains `message`, the bound on one response (100 MiB, 1 MiB before authentication), failing with `MessageTooLong` as soon as a response reaches it.
- **BREAKING**: Wrote every error by hand and dropped the `thiserror` dependency. Each `Display` now says its own level once and a wrapped error is reached through `source()` only, so `IMAP SELECT failed: IMAP network request failed` becomes `IMAP SELECT failed`, then `IMAP command failed`, then the network error; a NO or BAD keeps its status text. An application prints the whole chain by walking `source()`, and a caller matching on the message text follows the new wording.
- **BREAKING**: Split `imap_session_open` into `imap_session_connect`, then `imap_session_start` on the handle it gave. STARTTLS over a local socket fails with `StartTlsOverUnix`, a host failure is `ImapSessionOpenError::Net`, and `InvalidLoginCredentials` is now `Login(ImapLoginError::InvalidCredentials)`.
- **BREAKING**: Made STARTTLS fail with `ImapStartTlsError::Injection` itself when bytes follow its tagged OK, leaving them unread, instead of returning them; `ImapSessionOpenError::StartTls` is built through `From`, an injection still being `StartTlsInjection`.
- **BREAKING**: Added `alpn` and `profile` to `ImapSessionOpenOptions`: the ALPN protocols offered on the TLS session, and the io-free `NetProfile` the session connects with (`NetProfile(0)` by default), which an application host maps to the TLS and proxy of this session's own configuration. A caller building the options as a struct literal adds the fields or `..Default::default()`.
- **BREAKING**: Split IDLE into steps, `imap_idle_start`, `imap_idle_wait` and `imap_idle_done`, and `imap_idle` handing events through `ImapIdleEmit`; the coroutine owns no clock nor stop flag, a host ends it by interrupting its read.
- **BREAKING**: Made `imap_mailbox_watch` borrow its state (`&mut Option<ImapMailboxWatchState>`) in place of `resume_from` and `state()`, emit an `ImapMailboxWatchEvent` (the mailbox opened, then each batch of changes) through io-free's `Emits`, mapped to the caller's event by its last argument, and poll on the host's clock (`ImapMailboxWatchOptions::poll` is the interval).
- **BREAKING**: Moved the bodies of the streamed APPEND and FETCHes through host requests, `ImapMessageBodyWrite`, `ImapMessageBodyStream`, `ImapMessageBodyChunk`, `ImapMessageBodyStart` and `ImapMessageBodyEnd`. RAW ends on the completion of its last command, bounded by `ImapRawOptions`.
- **BREAKING**: Replaced the errors of the commands with no failure of their own with `send::ImapCommandError`: a struct holding `command`, the name its message prints (`SELECT`, `UID EXPUNGE`), and `failure`, a `send::ImapCommandFailure` (`No` and `Bad` holding the status in a box, `Bye`, `MissingTagged`, `Send`). `ImapNoopError`, `ImapServerIdError`, `ImapExtensionEnableError`, `ImapMailboxListError`, `ImapMailboxLsubError`, `ImapMailboxStatusError`, `ImapMailboxCreateError`, `ImapMailboxDeleteError`, `ImapMailboxRenameError`, `ImapMailboxSubscribeError`, `ImapMailboxUnsubscribeError`, `ImapMailboxSelectError`, `ImapMailboxExamineError`, `ImapMailboxCloseError`, `ImapMailboxUnselectError`, `ImapMailboxCheckError`, `ImapMailboxExpungeError`, `ImapMessageExpungeUidError`, `ImapMessageSearchError`, `ImapMessageStoreError`, `ImapMessageCopyError`, `ImapMessageMoveError`, `ImapMessageAppendError` and `rfc4315::appenduid::ImapAppendUidError` are gone; the messages and their sources are the same.

  `ImapMailboxSelectError::No(status)` becomes `ImapCommandError { command: "SELECT", failure: ImapCommandFailure::No(status) }`, the status read through its box, and `ImapCommandError::status` gives the one of a NO or a BAD.
- **BREAKING**: Replaced the `No`, `Bad`, `Bye`, `MissingTagged` and `Send` variants of `ImapCapabilityGetError`, `ImapMessageFetchError`, `ImapMessageThreadError`, `ImapMessageSortError`, `ImapMessageAppendStreamError`, `ImapIdleError`, `ImapLoginError`, `ImapLogoutError` and the six `ImapAuth*Error` with one `Command(ImapCommandError)`. The `ServerId` variant of LOGIN and of the mechanisms, `ImapMessageSortError::Search`, and `ImapMailboxWatchError::Examine` and `Enable` hold an `ImapCommandError` too; the errors of the streamed FETCHes, of STARTTLS, of the greeting and of the raw command keep their variants.

  No command error converts from `ImapSendError` any more, nor `ImapMailboxWatchError` from the errors of its EXAMINE and ENABLE. An IDLE whose DONE gets no completion reads `IMAP IDLE failed: server did not return a tagged response`, its `to DONE` gone.
- **BREAKING**: Replaced the 23 variants of `ImapClientError` holding the errors of those commands (`Noop`, `ServerId`, `ExtensionEnable`, the `Mailbox*` ones but `MailboxWatch`, `MessageExpungeUid`, `MessageSearch`, `MessageStore`, `MessageCopy`, `MessageMove`, `MessageAppend`) with `ImapClientError::Command(ImapCommandError)`; `status()` and `is_connection_lost()` answer as before.

  `ImapClientError::MessageAppend(ImapMessageAppendError::No(status))` becomes `ImapClientError::Command(ImapCommandError { command: "APPEND", failure: ImapCommandFailure::No(status) })`.
- **BREAKING**: Changed `rfc3501::append::imap_message_append` to borrow its message, `&[u8]` in place of the `Vec<u8>` `ImapMessageAppend::new` took.

  A caller keeping its message holds two copies of it through a buffered APPEND, its own and the encoder's: `imap_message_append` copies it no more, nor does the `pim` backend.
- **BREAKING**: Replaced the six `auth_*` commands of the client (`auth_anonymous`, `auth_login`, `auth_plain`, `auth_oauthbearer`, `auth_xoauth2`, `auth_scram_sha256`) with one AUTHENTICATE taking io-sasl's `Sasl` and `rfc3501::authenticate::ImapAuthenticateOptions` (`initial_request`, `ensure_capabilities`, `auto_id`, `scram`), now `ImapRun::imap_authenticate(session, sasl, opts)`, LOGIN credentials running `AUTHENTICATE LOGIN`. The six `ImapClientError::Auth*` variants become `ImapClientError::Authenticate(ImapAuthenticateError)`, its variants `Anonymous`, `Login`, `Plain`, `Oauthbearer`, `Xoauth2` and `ScramSha256` holding the same errors; `status()` and `is_connection_lost()` read them as before. `ImapSessionOpenError` keeps its variants.
- **BREAKING**: Changed the LOGIN command to take the password as `&SecretString`: `client.login("alice", "secret", opts)` becomes `app.imap_login(&mut session, "alice", &SecretString::from("secret"), opts)`.
- **BREAKING**: Removed `watch::ImapMailboxWatchError::MissingHighestModSeq`: a QRESYNC watch on a mailbox naming no HIGHESTMODSEQ no longer fails (see Fixed), so nothing builds it.
- **BREAKING**: Split the `pim` module by concern: `ImapPimSasl` moves to `pim::sasl`, `ImapPimInputError` to `pim::message_add`; `ImapPimBackend`, `ImapPimConfig` and `ImapPimVocab` stay in `pim`.
- **BREAKING**: Moved `ImapClientError` to `client::error`.
- **BREAKING**: Moved onto io-net, io-random and io-time, io-free holding no request since its split of 2026-12-13: the coroutines ask the requests of those crates, whose types come from `io_net`, `io_random` and `io_time` instead of `io_free::net`, `io_free::random` and `io_free::time` (`io_net::NetError`, `io_net::NetRead`, `io_net::NetClose`, `io_net::connect::NetEndpoint` and `NetProfile`, `io_random::RandomBytes`, `RandomIo` and `RandomError`, `io_time::TimeNow` and `TimeSleep` in the public signatures and bounds), `Handle` and `ReadView` from `io_free::buffer`. `coroutine::Imap` embeds `Net(group io_net::net_group)`. The body requests (`ImapMessageBodyStart`, `ImapMessageBodyChunk`, `ImapMessageBodyStream`, `ImapMessageBodyEnd`, `ImapMessageBodyWrite`, `body::ImapMessageBodyRead`) implement `io_free::vocab::Fallible` with `NetError` as their error in place of `NetFallible`, so a host fails them with `answer.fail::<ImapMessageBodyRead>(err)` as before; a body goes to the stream in writes of at most `io_net::NET_WRITE_CHUNK` octets, which was `io_free::io::WRITE_CHUNK`. A catalogue names its modules from io-net-std, io-env-std, io-random-std and io-time-std (`net: io_net_std;`, `random: io_random_std;`) instead of io-free-hosts, and closes a stream with `app.run(|io| io.close(handle))` (io-net's `NetAsk` in scope) where it called `App::close`, which is gone. The `client` feature pulls io-net, io-random and io-time beside io-free.
- **BREAKING**: Moved `ImapPimBackend::message_file` into io-pim's `PimMessageAdd::message_file`, which `ImapPimBackend` overrides: the copy of a message just sent is appended as before, a failed UID lookup leaving its id unknown.
- **BREAKING**: Implemented io-pim's capabilities on `pim::ImapPimConfig`, the binding holding no session: `type Session` is `ImapSession`, which the caller lends to every capability (`&mut ImapSession`), and `PimSessionOpen` opens it with the password or token given in clear (`session_open(io, secret)`), keeps it with `NOOP` and closes it with `LOGOUT` then its stream. A capability on a lost session fails without opening another. `config.mailbox_list(io, &mut session, &params)` replaces `backend.mailbox_list(io, counts)`.
- **BREAKING**: Made every capability of the binding take io-pim's params struct and give its output struct: `PimMailboxListParams`, `PimMailboxCreateParams`, `PimMailboxRenameParams`, `PimMailboxDeleteParams`, `PimEnvelopeListParams`, `PimEnvelopeSearchParams`, `PimMessageGetParams`, `PimMessageAddParams`, `PimMessageFileParams`, `PimMessageCopyParams` (copy and move) and `PimFlagWriteParams` in, `PimMailboxCreated`, `PimMailboxRenamed`, `PimMailboxDeleted`, `PimMessageAdded` and `PimFlagged` out, in place of positional arguments and tuples. `PimFlagged::spellings` gives each flag as written.
- **BREAKING**: Built the binding on io-pim's `Send` capability traits: every future of the binding is `Send`, a caller bounding on the local variants (`PimMailboxListLocal` and the like) getting them for free.
- **BREAKING**: Coded a refused authentication `secret` (`PimErrorCode::Secret`): a NO to LOGIN or to the AUTHENTICATE of a mechanism, or the error challenge of OAUTHBEARER and XOAUTH2, fails `session_open` so coded, the stream closed, where the backend yielded `PimSecretForget`.
- Made the `pim` feature enable `scram`: a build with `pim` alone failed on the SCRAM-SHA-256 refusal the binding matches.
- Changed the `pim` envelope search to read the day of io-pim's `PimSearchDay`, which replaced `NaiveDate` in `PimSearchFilter::Date`, `AfterDate` and `BeforeDate`; the server search is unchanged.
- Cut the capability notes to 50 characters, naming no application and no RFC.
- Changed the `pim` envelope of a message whose `FLAGS` spell one flag twice (`\Seen` and `$seen`, or a keyword in two cases) to keep the last spelling, where it kept the first.
- Changed the closing of a session by `pim::ImapPimConfig` to wait 5 seconds at most on a server saying nothing after `LOGOUT`, past which it fails, the stream closed all the same, and to take a refusal of `LOGOUT` as an answer. A server that takes the command and never answers it held a program closing its session for as long as its host waits on a read. A host taking no deadline (io-net's `NetTimeoutRefused`) still waits as long as it does for any read.

### Added

- Added `server::ImapServerHost`, the slot of what only the host of a server session decides: io-free's `app!` and `app_async!` hold a session with a net module and a module serving it.

- Added io-pim's sync to `pim::ImapPimConfig` (`PimSync`): a mailbox listed page by page, as what changed since a checkpoint (QRESYNC) or whole, and its bodies streamed.
- **BREAKING**: Added `ImapSessionOpenOptions::qresync`, off by default, which enables QRESYNC once the session is authenticated on a server advertising it, `ImapSessionData::qresync`, whether the server enabled it, and `ImapSessionOpenError::Enable`.
- Added `client::ImapSession::qresync` and `client::ImapSession::selected`, the mailbox the `pim` binding selected.
- Added the `ImapClientError` behind a failure of the `pim` binding as the origin of its `PimError`.
- Added io-pim's watch to `pim::ImapPimConfig`: one mailbox, over IDLE or a poll every `poll`, any other set of collections refused `unsupported`. The cursor `watch::ImapMailboxWatchState` is kept when the connection is lost or the server asks to wait, and taken away on any other failure; a lost connection is coded `disconnected`.
- Added `pim::imap_pim_envelope`, the io-pim envelope of one `FETCH` row the envelope listing and search give, for an application printing the envelopes of its own `FETCH`.
- Added `client::ImapRun` and `client::ImapRunAsync`, io-free's `Run` and `RunAsync` extended with the session and its commands by `run_traits!`, for every catalogue answering a session's requests and `NetClose` (`client::ImapRunIo`); `client::ImapBodyRun` and `ImapBodyRunAsync`, the streamed FETCHes and APPEND, for a catalogue with a body module; `client::ImapWatchRun` and `ImapWatchRunAsync`, the mailbox watch, for a catalogue with a clock and a watch module.
- Added `client::ImapSession`, the stream a session runs on, `pre_authenticated` and whether a command lost it, and `ImapSession::run`, running a coroutine of the crate on it. `imap_session_open` closes the stream of a session failing to start.
- Added the `body` module: `ImapMessageBody`, the slot and group of the body requests, `ImapMessageBodyRead`, the next octets of a message to append, `ImapMessageBodyIo`, `ImapMessageBodySink` and `ImapMessageBodies<S>`, the module serving the slot over a sink, which moves a body on a stream through the catalogue's net module.
- Added `watch::ImapMailboxWatch`, the slot and group of `ImapMailboxWatchEmit` and `ImapMailboxWatchOpen`.
- **BREAKING**: Added `ImapClientError::ConnectionLost`, and the refusal of every command after a lost connection.

  A command failing after its write can leave the rest of its response on the stream, and its late untagged data then landed in the next command's result. Once a command failed with an error whose `is_connection_lost` is true, its `ImapSession` refuses every command, streamed ones and the watch included, unwritten. A match on the error adds the variant.
- Added `rfc3501::authenticate::imap_authenticate`, `ImapAuthenticateOptions` and `ImapAuthenticateError`: one coroutine running the AUTHENTICATE exchange of the mechanism the io-sasl credentials name, `UnsupportedMechanism` naming one this crate does not frame before anything is written.
- Added the `pim` feature: `pim::ImapPimBackend`, an io-pim backend serving `mail.message.add` with APPEND, its id the UID of APPENDUID, its session kept between additions and checked with NOOP, ended with LOGOUT, its secret asked of the host (io-pim's `PimSecretGet`) when a session opens, its handle closed when a session fails to start, and the host told (`PimSecretForget`) when the server refuses the secret. `ImapPimBackend::with_session` adds on a session the application opened and lent: no `NOOP` on it, left open when the backend closes, dropped without being closed when it fails.
- **BREAKING**: Added io-random's `RandomBytes` to what `pim::ImapPimVocab` asks, whatever the features: the vocabulary of an application running `ImapPimBackend` holds it, and its host answers it.

  `ImapPimSasl::ScramSha256` asks its client nonce of the host, 18 random bytes written in base64, and needs the `scram` feature only. A host without a source of random bytes fails the addition before any connection.
- Added `rfc3501::raw::imap_raw_tags`, the tags of a raw batch, failing as `imap_raw` does before writing: the check `ImapRaw::new` made without I/O.
- Added to the `pim` feature the declarations of io-pim's `apps-only-declare`: `ImapPimBackend` implements `PimCapabilities` (the rows of what IMAP serves of the contract, each with its level and note, as an application's `--help` prints them), `PimSession` (the session opened before a command, kept alive with `NOOP`, told lost once a failure left it out of step) and, with the contract's `Unsupported` defaults, `PimSubmit`, `PimVacationGet` and `PimVacationSet`, so that io-pim's `pim_backends!` delegates every capability to it.

### Removed

- **BREAKING**: Removed the `std` and `connect` features, and the pimalaya-stream and rand dependencies: the crate is no_std whatever the features, and enables imap-types' `tag_generator` no more. The defaults are `["client", "scram", "url"]`.
- **BREAKING**: Removed the `client::default_alpn` and `client::default_port` re-exports: `session::default_alpn` and `session::default_port` stay.
- **BREAKING**: Removed the `rustls-ring`, `rustls-aws`, `native-tls` and `vendored` features, and the `anyhow` dependency: the TLS provider is the one of the catalogue's net module.
- **BREAKING**: Removed `pim::ImapPimBackend` and its `session` method, and the binding's secret requests: no `PimSecretGet` is asked of the host and no `PimSecretForget` told, io-pim's endpoint resolving and forgetting the secret.

### Fixed

- Fixed the QRESYNC mailbox watch on a mailbox with no resync point: a mailbox never written answers `HIGHESTMODSEQ 0`, which imap-types reads as no HIGHESTMODSEQ, and one keeping no modification sequences answers `NOMODSEQ`; the watch failed with `MissingHighestModSeq` on every retry. It now re-reads the whole mailbox with `EXAMINE (CONDSTORE)` until the server names a HIGHESTMODSEQ after a complete re-read, then resyncs from it with QRESYNC. A resumed state whose resync point is `0` is re-read the same way, where the watch sent `QRESYNC (uidvalidity 1)`, and a QRESYNC answered with `NOMODSEQ` drops the point and re-reads the mailbox, where the watch kept asking QRESYNC.
- Fixed `imap_message_fetch` merging two messages under one sequence number when an EXPUNGE or a VANISHED (without `EARLIER`) comes between FETCH lines, as RFC 3501 §7.4.1 allows during a `UID FETCH`: it now drops the message removed and renumbers the messages read before it, a UID vanished twice counting once, so its data is keyed by the numbers the mailbox has once the reply ended, at a cost of O(e² + v·r + n log(e + r)) for n lines, e EXPUNGE and v VANISHED responses carrying r UID ranges. What it cannot place goes to `skipped`, re-encoded: a line whose `UID` items disagree, a line naming another UID than the message under its number, a line without `UID` before a VANISHED, and the EXPUNGE and VANISHED responses when they do not fit together (a VANISHED naming more UIDs below a message than messages before it, or one reply holding both), every line then keeping its number. The local SORT fallback joins its FETCH chunks by UID in UID mode, so a renumbered chunk no longer hides a message of another, and keeps the items of a message two chunks read. The watch's re-read reports a reply across a VANISHED in full again, counts one with a skipped line as incomplete, and leaves out a line recovered in part by its UID.
- Fixed `ImapClientError::is_connection_lost` after an error leaving the stream inside a response: it is true for `MessageTooLong`, `ResponseTooLong`, the failures of a FETCH body stream other than NO and BAD, a streamed APPEND whose source ran short, any network failure of the host (a read deadline passed included) and `ConnectionLost`.
- Fixed a LOGOUT reading a BYE past its completion: it takes the BYE, and completes when the stream fails after it.
- Fixed a line of no kind (the rest of a response a newline cut) failing the command that read it while the session was still called sound, so the next command read the rest of the answer: it is skipped and kept in `skipped`, as an untagged response is. A continuation request counts as one whatever its text, 8-bit octets included, where the literal was never sent and the next command went out as its content. A response that does not decode while idling now loses the session, the IDLE still running.

### Security

- Fixed a client making the server session hold `max_command_len` octets (64 MiB by default) before it authenticates, by chaining literals each within the limit: until then a command, lines and literals together, holds four times `max_line_len` at most (256 KiB by default).

## [0.12.0] - 2026-11-19

### Changed

- **BREAKING**: Changed the io-sasl dependency to 0.3.
- Renamed the `client` cargo feature to `std` (BREAKING): it gates the std runtime, `client::ImapClientStd` and the imap-types tag generator, as `client` did. Consumers enabling it change their dependency line:

  ```toml
  # before
  io-imap = { version = "0.11", default-features = false, features = ["client"] }
  # after
  io-imap = { version = "0.12", default-features = false, features = ["std"] }
  ```

- Gated the I/O-free client coroutines (`coroutine`, `send`, `session`, `watch`, `sasl` and every `rfc*` module) behind a new `client` feature, on by default (BREAKING). The types and the `codec`/`types` re-exports stay always compiled. Consumers using the coroutines with `default-features = false` add the feature:

  ```toml
  # before
  io-imap = { version = "0.11", default-features = false }
  # after
  io-imap = { version = "0.12", default-features = false, features = ["client"] }
  ```

  The default set is now `["client", "rustls-ring", "scram"]`; `rustls-ring`, `rustls-aws` and `native-tls` pull `std` and `client`, and `scram` pulls `client`.

- Took io-sasl without its default features: `client` enables `io-sasl/client` and `server` enables `io-sasl/server`. chrono, mime-rs and base64-codec are optional, pulled by `client`.

- Changed `rfc3501::raw::ImapRaw`, `ImapClient::raw` and `ImapClientAsync::raw` to return `Vec<Vec<u8>>`, one entry per response with its exact octets, instead of a `String` decoded lossily (BREAKING). An 8-bit literal was altered and no longer held its announced octet count. `concat()` on the result gives the reply as read; `String::from_utf8_lossy` gives the old text.

### Added

- Added the `server` feature and the `server` module: `server::ImapServerSession`, an I/O-free IMAP server session over one client connection. It frames lines and literals (synchronising, LITERAL+ and LITERAL-) under line, literal and command limits, tracks the connection state, answers CAPABILITY, LOGOUT, STARTTLS, ENABLE and IDLE itself, runs LOGIN and AUTHENTICATE (PLAIN and LOGIN, with SASL-IR) up to the caller's verdict, and hands every other command to the caller:

  ```toml
  io-imap = { version = "0.12", default-features = false, features = ["server"] }
  ```

- Added `send::ImapStatusError::code_bytes`, the response code of a refusal as spelled on the wire, without its brackets.

- Added `rfc3501::raw::ImapRawError::MessageTooLong`: a raw response past the `Fragmentizer` size limit fails instead of coming back truncated.

- Added the `server` fuzz target, feeding arbitrary client bytes to the session.

## [0.11.2] - 2026-11-15

### Fixed

- Fixed `watch::ImapMailboxWatch` taking the QRESYNC path on any `OK` to its ENABLE: it takes it only when the server's ENABLED lists QRESYNC, and watches the whole mailbox otherwise.

  Against a server answering a bare `OK`, every resync read nothing and moved past the change, so arrivals, flag changes and expunges were lost.

- Fixed `rfc5256::sort::ImapMessageSort` sorting by `DATE` a message whose `Date:` names a wrong day-of-week at its internal date: the day-of-week is ignored, so it sorts at the date it shows.

## [0.11.1] - 2026-11-15

### Added

- Added `watch::ImapMailboxWatch::opened`, true once the watch's EXAMINE succeeded.

- Added `client::ImapMailboxWatchStream::opened` and `client::ImapMailboxWatchStream::wait_opened`, the same for the blocking watch.

  `wait_opened` returns `Disconnected` when the worker ended without opening the mailbox, its error waiting on the stream.

### Fixed

- Fixed `rfc3501::fetch::ImapMessageFetchFirst` returning the other items of the requested message when one of them did not decode.

  It fails with `MissingData` again, as before 0.11.0.

## [0.11.0] - 2026-11-15

### Added

- Added `send::ImapFetchPartial`, a FETCH response whose items decoded only in part.

- Added `send::ImapFetchFailedItem`, an item of a FETCH response that did not decode, its name and its raw bytes.

### Changed

- **BREAKING**: Changed the mime-rs dependency to 0.2.
- **BREAKING**: Added `partial` to `send::ImapOutput` and `send::ImapSendOutput`, the FETCH responses recovered in part.

  A caller building or matching these structs exhaustively must name the new field.

### Fixed

- Fixed an untagged FETCH response that does not decode losing every item of its message.

  Its items are decoded one by one: those that decode join the data under its sequence number, the others are named in `partial`. A line whose top level does not scan stays in `skipped`.

## [0.10.0] - 2026-11-13

### Changed

- **BREAKING**: Changed the pimalaya-stream dependency to 0.4.

  Its `tls::Tls` moved the trusted certificate from `cert` to `server`, and gained `client`, the certificate presented when the server asks for one (mutual TLS).

## [0.9.0] - 2026-11-13

### Added

- Added `send::ImapSendBudget`, the bounds on the untagged responses one exchange collects, set through `send::ImapSend::budget`.

  16,777,216 responses and 1 GiB by default; `ImapSendBudget::PRE_AUTH` (1024 responses, 1 MiB) for CAPABILITY, ID, LOGIN and AUTHENTICATE.

- Added `rfc3501::raw::ImapRaw::max_response_len`, 1 GiB by default.

- Added `rfc3501::fetch_stream::ImapMessageFetchStreamOptions`.

  Its `max_literal_len` (100 MiB by default) and `size` bound the body a server may announce.

- Added `watch::ImapMailboxWatchState`, handed out by `watch::ImapMailboxWatch::state` and taken back through `watch::ImapMailboxWatchOptions::resume_from`.

  A watch that lost its connection is resumed on a new one and emits what changed meanwhile, instead of taking a silent new baseline.

- Added `client::ImapMailboxWatchStream::into_state` and `client::ImapMailboxWatchStreamOptions::resume_from`, the same for the blocking watch.

- Added `send::ImapStatusError`, the kind, response code and text of a NO or BAD completion, and `client::ImapClientError::status` to read it.

- Added `client::ImapClientError::is_connection_lost`.

  True when the stream failed or ended, or the server closed the session with a BYE.

- Added `send::ImapSendOutput::skipped`, the untagged responses skipped for not decoding.

- Added `send::ImapSendOutput::alerts`, the texts of the `ALERT` response codes of an exchange.

- Added `send::ImapOutput`, the result of a command with the alerts and the skipped responses of its response.

- Added `read_only` and `no_mod_seq` to `rfc3501::select::ImapMailboxSelectData`.

- Added `rfc3501::updates::ImapMailboxUpdates`, the unsolicited EXISTS, RECENT, EXPUNGE, VANISHED and FETCH data of a response.

- Added the `No`, `Bad` and `Bye` variants to `rfc3501::starttls::ImapStartTlsError`.

- Added the `EmptyNonce` variant to `rfc7677::auth_scram_sha_256::ImapAuthScramSha256Error`.

- Added `scram` to `rfc7677::auth_scram_sha_256::ImapAuthScramSha256Options` and `session::ImapSessionOpenOptions`, the `SaslScramOptions` of io-sasl.

  Its `min_iterations` (4096 by default) and `max_iterations` (five million by default) bound the iteration count a SCRAM server may announce. `client::ImapClientStd::connect` takes it through its session options.

### Changed

- Added a dependency on [mime-rs](https://crates.io/crates/mime-rs) 0.1 for decoding RFC 2047 subjects.

- **BREAKING**: Changed the io-sasl dependency to 0.2.

  Its error enums, carried by the `Mechanism` variant of the AUTHENTICATE errors, gained variants.

- **BREAKING**: Changed AUTHENTICATE PLAIN and SCRAM-SHA-256 to prepare their credentials with SASLprep, which io-sasl 0.1 did under a feature this crate left off.

  A password that SASLprep alters is sent, or derived from, in its prepared form. A credential holding a prohibited code point fails with the `Preparation` error of the mechanism.

- **BREAKING**: Changed the `No` and `Bad` variants of every command error but `rfc3501::starttls::ImapStartTlsError` to carry a `send::ImapStatusError` instead of the text.

  The response code reaches the caller. The error messages are unchanged.

- **BREAKING**: Changed FETCH, STORE, SEARCH, SORT, THREAD, STATUS, LIST, LSUB, EXPUNGE, UID EXPUNGE, SELECT and EXAMINE to return their result in a `send::ImapOutput`, the coroutines and the client methods alike.

  The result moves to its `data` field. `rfc3501::fetch::ImapMessageFetchFirst` and `rfc3501::store::ImapMessageStoreSilent` are unchanged.

- **BREAKING**: Changed `rfc3501::noop::ImapNoop` and `rfc3501::check::ImapMailboxCheck` to return a `send::ImapOutput` of `rfc3501::updates::ImapMailboxUpdates` instead of `()`.

- **BREAKING**: Changed `watch::ImapMailboxWatchOptions` and `client::ImapMailboxWatchStreamOptions` to no longer be `Copy`, as they carry the state to resume from.

- **BREAKING**: Changed `send::ImapSend` to yield each literal as a write of its own, uncopied.

  A buffered APPEND writes its command line, its message, then the line end, in three writes. Its peak drops from three more copies of the message to one.

- **BREAKING**: Changed `send::ImapSendOutput` and `send::ImapSendResult` to no longer be generic over the encoder.

- **BREAKING**: Changed `send::ImapSend::receive` to take the tag alone.

- **BREAKING**: Changed the `DecodingFailure`, `MessageIsPoisoned` and `MessageTooLong` variants of `send::ImapSendError`, `rfc3501::greeting::ImapGreetingGetError` and `rfc2177::idle::ImapIdleError` to carry the first 1024 octets of the response instead of all of it.

- **BREAKING**: Changed `rfc7677::auth_scram_sha_256::ImapAuthScramSha256::new` to return a `Result`, refusing an empty client nonce.

- **BREAKING**: Changed the `UrlMissingHost` and `UrlUnsupportedScheme` variants of `session::ImapSessionOpenError` to hold and print the scheme, host and port of the URL instead of the whole URL.

- Changed the `scram` feature to no longer enable the rand dependency, which the three TLS features enable instead, without its default features.

  A build with `scram` alone has no dependency on std again.

- Changed `rfc3501::append::ImapMessageAppend` and `rfc4315::appenduid::ImapAppendUid` to trace the name of their command instead of the whole message.

- **BREAKING**: Changed `rfc3501::copy::ImapCopyUid` to a struct keeping the two COPYUID sets as inclusive UID ranges, in the order of the code.

  `pairs` iterates over the `(source, destination)` UIDs and `count` gives their number. COPY and MOVE return `Option<ImapCopyUid>`.

- **BREAKING**: Changed `rfc3501::fetch_stream::ImapMessageFetchStream::new` to take `(id, opts)`, the `uid` flag moving into its options.

### Fixed

- Fixed COPY and MOVE sorting the two COPYUID sets independently, which lost the pairing of source and destination UIDs.

- Fixed a tagged completion whose text holds 8-bit bytes (Dovecot echoing a UTF-8 mailbox name in a `NO`) failing the whole exchange as a decoding error: it is decoded again with those bytes read as `?`, and skipped when it belongs to another command.

- Fixed `rfc3501::fetch_stream::ImapMessageFetchStream` and `rfc3501::fetch_stream_batch::ImapMessageFetchStreamBatch` ending on the tagged completion of another command, which read as a missing message.

  They end on their own completion, and read it when its text holds 8-bit bytes.

- Fixed the two FETCH body streams dropping the bytes read past their completion: they go back to the fragmentizer.

- Fixed `rfc3501::logout::ImapLogout` failing when the BYE and the tagged completion arrive in two reads.

- Fixed `rfc3501::fetch::ImapMessageFetchFirst` returning the data of another message when the server adds its FETCH to the response.

- Fixed the client-side SORT fallback returning a message the search did not match when the server adds its FETCH to the response.

- Fixed `client::ImapClientStd` never flushing its stream after a write.

- Fixed the six AUTHENTICATE coroutines leaving their exchange open when the mechanism refuses a challenge: they send the `*` cancellation and read its reply before failing with the mechanism error.

- Fixed `rfc7677::auth_scram_sha_256::ImapAuthScramSha256` announcing `SCRAM-SHA-256` for credentials carrying a channel binding: they run under `SCRAM-SHA-256-PLUS`.

- Fixed `rfc3501::starttls::ImapStartTls` completing with success on a tagged `NO` or `BAD`, and reading past a `BYE` greeting.

- Fixed `rfc2177::idle::ImapIdle` dropping the bytes it is resumed with once `done` is set or its refresh timer has run out: the notification they held was lost.

- Fixed `rfc2177::idle::ImapIdle` dropping the data read between `DONE` and its completion: it is yielded as an event, so a watch whose IDLE is refreshed while a message arrives resyncs.

- Fixed `rfc2177::idle::ImapIdle` reporting a BYE as an empty event then an EOF: it fails with `ImapIdleError::Bye`.

- Fixed `rfc2177::idle::ImapIdle` failing on an untagged response that does not decode: it is skipped, as a command skips it.

- Fixed `watch::ImapMailboxWatch` ending its IDLE and re-reading the mailbox on any server line, a keepalive included: it wakes on EXISTS, EXPUNGE, FETCH and VANISHED only.

- Fixed `watch::ImapMailboxWatch` fetching its baseline by sequence number, which a strict server refuses on an empty mailbox: it sends `UID FETCH 1:* (UID FLAGS)`.

- Fixed `client::ImapMailboxWatchStream` hanging on close or drop when its events are not drained.

- Fixed `watch::ImapMailboxWatch` reporting a message as removed when its line was skipped for not decoding: a whole-mailbox re-read that skipped a line removes nothing, and a QRESYNC reply that skipped one keeps its resync point.

- Fixed `rfc3501::list::ImapMailboxList` and `rfc3501::lsub::ImapMailboxLsub` sending the pattern unencoded: it now goes out in modified UTF-7, the wildcards kept, as a quoted string, which iCloud requires for LSUB.

- Fixed the client-side SORT fallback of `rfc5256::sort::ImapMessageSort` to follow RFC 5256: `FROM`, `TO` and `CC` sort by the first address's mailbox instead of being ignored, `SUBJECT` by the base subject (encoded words decoded, reply and forward prefixes stripped, case ignored) instead of the raw bytes, `DATE` falls back to the internal date, and ties keep the sequence order, `REVERSE` included.

### Security

- Fixed `send::ImapSend` writing a synchronising literal before the server's continuation request.

  The literal goes out only once a `+` line is decoded, so a command refused before its literal (an APPEND over quota) no longer sends it to a server reading command lines.

- Fixed an exchange collecting untagged responses without bound while waiting for its completion.

  Past its budget `send::ImapSend` fails with the new `ResponseTooLong` error, as does `rfc3501::raw::ImapRaw` past `max_response_len`.

- Fixed COPY and MOVE expanding a COPYUID set into one entry per UID.

  A server announcing `1:4294967295` made the client allocate about 16 GiB per set. The sets are kept as ranges, and a COPYUID whose sets differ in length is dropped.

- Fixed `rfc3501::fetch_stream::ImapMessageFetchStream` streaming a body of any announced length: past its bound it fails with the new `LiteralTooLong` error.

- Fixed `rfc3501::fetch_stream_batch::ImapMessageFetchStreamBatch` streaming the body of one UID any number of times: a repeat fails with the new `UidRepeated` error.

- Fixed `client::ImapClientStd::append_stream` announcing a length over 4 GiB truncated to 32 bits while streaming all of it: it fails with the new `client::ImapClientError::MessageTooLong` before writing.

- Fixed the client-side SORT fallback taking quadratic time on a subject made of bracketed blobs.

- Fixed `client::ImapClientStd::set_stream` keeping the bytes buffered from the previous stream, which were parsed in front of what the new one delivers: the fragmentizer is emptied, its size limit kept.

- Fixed the `Debug` of `coroutine::ImapYield` and `session::ImapSessionOpenYield` printing the bytes of a write, credentials included: it prints their length.

- Fixed the URL errors of `session::ImapSessionTransport::from_url` printing the whole URL, userinfo included.

- Fixed `rfc7677::auth_scram_sha_256::ImapAuthScramSha256` accepting an empty client nonce, which any server nonce extends.

- Fixed `rfc7677::auth_scram_sha_256::ImapAuthScramSha256` accepting a client nonce shorter than 18 bytes, or holding a comma or a byte outside printable ASCII.

  Its first resume fails with the `InvalidNonce` error of the mechanism, before anything is written.

- Fixed `rfc7677::auth_scram_sha_256::ImapAuthScramSha256` deriving its key for whatever iteration count the server announced.

  A count outside the bounds of the `scram` options cancels the exchange and fails with the `IterationCountTooLow` or `IterationCountTooHigh` error of the mechanism, before the derivation runs.

### Removed

- **BREAKING**: Removed `rfc3501::logout::ImapLogoutError::MissingTagged`: a LOGOUT whose BYE is followed by the end of the stream succeeds.

- **BREAKING**: Removed `send::ImapSendOutput::message`, the echo of the command sent.

## [0.8.1] - 2026-11-03

### Changed

- Changed the minimum Rust version to 1.89.

- Replaced the base64 crate with [base64-codec](https://crates.io/crates/base64-codec) for the modified UTF-7 mailbox names.

  imap-codec still depends on the base64 crate.

- Changed the io-sasl requirement to 0.1.1, which replaced the base64 crate with base64-codec.

### Security

- Raised the pimalaya-stream requirement to 0.3.1, fixing RUSTSEC-2026-0346 to RUSTSEC-2026-0349.

  It requires rustls 0.23.46.

## [0.8.0] - 2026-11-03

### Added

- Added `rfc3501::fetch_stream_batch::ImapMessageFetchStreamBatchOptions`.

  Its `max_literal_len` (100 MiB by default) and per-UID `sizes` bound the bodies a server may announce, failing with the new `LiteralTooLong` error.

- Added `client::ImapClientStd::tags`, the generator answering every `WantsTag` on the connection.
- Added `send::ImapSendOutput::tag`, the tag of the command the exchange belongs to.

### Changed

- **BREAKING**: Changed every coroutine to ask its caller for command tags through the new `coroutine::ImapYield::WantsTag`.

  Every yield type carries the variant, and a resume loop answers it with the tag bytes. A missing or invalid tag fails with `MissingTag` or `InvalidTag`.

- **BREAKING**: Changed `send::ImapSend::new` and `send::ImapSend::receive` to take the tag of the command whose completion ends the exchange.
- **BREAKING**: Changed `rfc3501::select::ImapMailboxSelectData::vanished_earlier` to inclusive UID ranges.
- **BREAKING**: Changed `rfc3501::fetch_stream_batch::ImapMessageFetchStreamBatch::new` to take `(sequence_set, opts)`, the `uid` flag moving into its options.

### Fixed

- Fixed bare builds pulling std through imap-codec's `tag_generator` feature, now enabled by `client` only ([pimalaya/io-imap#4](https://github.com/pimalaya/io-imap/issues/4)).
- Fixed the build against abnf-core 0.6.1.

  imap-codec 2.0.0-alpha.9 relied on nom features abnf-core no longer enables. io-imap now requires imap-codec 2.0.0-alpha.10, which requests them itself.

- Fixed FETCH responses with a `NIL` body parameter value being dropped as undecodable ([pimalaya/himalaya#649](https://github.com/pimalaya/himalaya/issues/649)).

  Mail.ru sends `("boundary" NIL)`, which imap-codec 2.0.0-alpha.10 reads as an empty string.

- Fixed a tagged completion of another command ending an exchange and lending it its status: it is now skipped.
- Fixed SELECT and EXAMINE expanding a `VANISHED (EARLIER)` set into one entry per UID.

  A server announcing `1:4294967295` made the client allocate about 16 GiB. The set is now kept as ranges.

- Fixed `rfc3501::greeting::ImapGreetingGet` panicking on a greeting carrying a literal.

  Anyone on the path of a plaintext connection could send one. It now fails with `DecodingFailure`.

- Fixed the FETCH body streams and `rfc3501::starttls::ImapStartTls` buffering an endless response line.

  Lines are scanned incrementally and capped (1 MiB, 64 KiB before STARTTLS), failing with the new `LineTooLong` errors.

- Fixed LOGIN, AUTHENTICATE and raw commands logging credentials at trace level.

  Authentication commands now log only their name, raw batches only their command count.

- Fixed `rfc3501::copy::ImapMessageCopy` and `rfc6851::r#move::ImapMessageMove` dropping a COPYUID whose UIDVALIDITY is `0` ([pimalaya/himalaya#781](https://github.com/pimalaya/himalaya/issues/781)).

  Mailo sends `OK [COPYUID 0 1582 22704]`, which RFC 4315 forbids. Its UID sets are now read, the UIDVALIDITY returned as `0`.

- Fixed `client::ImapClientAsync::login` failing to compile on rustc 1.88 to 1.91 (E0308).

  Its default body now boxes the future instead of awaiting in an async block.

### Removed

- Removed the docs/ folder, replaced by cairn/.

## [0.7.1] - 2026-10-01

### Fixed

- Fixed `rfc3501::search::ImapMessageSearch` sending `CHARSET UTF-8` with ASCII criteria ([pimalaya/himalaya#769](https://github.com/pimalaya/himalaya/issues/769)).

  Outlook rejects that charset with `NO`, failing every search. It is now sent only for non-ASCII criteria, and the SORT fallback inherits the fix.

## [0.7.0] - 2026-09-29

### Added

- Added `ImapClientStdConnectOptions`, whose `proxy` field tunnels the connection through a SOCKS5 or HTTP proxy.

### Changed

- **BREAKING**: Changed `ImapClientStd::connect` to take `(url, opts)`.

  The TLS configuration, the SASL mechanism and the session options moved into `ImapClientStdConnectOptions`.

## [0.6.1] - 2026-09-26

### Fixed

- Fixed `rfc3501::search::ImapMessageSearch` sending no charset ([pimalaya/io-imap#3](https://github.com/pimalaya/io-imap/issues/3)).

  It now always sends `CHARSET UTF-8`, as SORT and THREAD do, since Gmail rejects non-ASCII criteria without it.

## [0.6.0] - 2026-08-22

### Added

- Added `watch::ImapMailboxWatchOptions::idle_timeout`, also on `client::ImapMailboxWatchStreamOptions`.

  A caller whose server keeps quiet connections open can re-issue IDLE up to every 29 minutes (RFC 2177 §3) instead of every 29 seconds, which `None` keeps.

### Changed

- **BREAKING**: Changed `watch::ImapMailboxWatch::new` to take `ImapMailboxWatchOptions`, which can select polling instead of IDLE.

  A polling watch yields the new `ImapMailboxWatchYield::WantsWait`, so the caller owns the wait. `client::ImapMailboxWatchStreamOptions` gained the matching `poll` interval.

- **BREAKING**: Changed `watch::ImapMailboxWatch` to no longer require QRESYNC.

  Without it, the watch re-reads the whole mailbox on every wake and diffs locally into the same events. `new` now returns `Self`, and `ImapMailboxWatchError::QresyncUnsupported` is gone.

- **BREAKING**: Changed `client::ImapClientStd::watch_mailbox` to take `ImapMailboxWatchStreamOptions`.

  Its `shutdown_poll` field (five seconds by default) is the worst-case latency of `close` against a silent server.

### Fixed

- Fixed the mailbox watch emitting deltas after the mailbox was recreated under the same name.

  It now ends with `ImapMailboxWatchError::UidValidityChanged` when UIDVALIDITY changes.

## [0.5.0] - 2026-08-15

### Added

- Added the `session::ImapSessionOpen` coroutine, covering everything from an address to an authenticated session.

  It yields transport requests (`WantsTcpConnect`, `WantsTlsConnect`, `WantsUnixConnect`, `WantsTlsUpgrade`) that a caller on any runtime answers with its own sockets.

- Added the `client::ImapClient` and `client::ImapClientAsync` traits.

  Implementors write one `run` method and inherit forty-odd commands. `ImapClientAsync` returns `impl Future + Send`, while `ImapClient` has no `Send` bound, for thread-affine clients such as a JNI bridge.

- Added `session::ImapSessionOpenOptions::sasl_ir`.

  It forces the RFC 4959 initial response on or off for servers such as Coremail, which advertise `SASL-IR` yet reject it. `None` follows the capability.

- Added the `url` cargo feature, gating `session::ImapSessionTransport::from_url`.

  The TLS features enable it, and a consumer bringing its own TLS can parse IMAP URLs without the std client.

- Added `client::ImapStream::stop_retrying`, making a transport return "not ready" failures instead of retrying them.

### Changed

- **BREAKING**: Changed `sasl::auth_login::ImapAuthLogin` to wrap io-sasl's LOGIN mechanism.

  The wire bytes are unchanged. `ImapAuthLoginError` gained `Mechanism` and lost `UnexpectedContinuationRequest`.

- **BREAKING**: Changed `sasl::auth_plain::ImapAuthPlain` to wrap io-sasl's PLAIN mechanism.

  Its error changed as LOGIN's did. A tagged `OK` now completes the exchange only when the credentials went inline, and fails with `UnexpectedOk` otherwise.

- **BREAKING**: Changed `sasl::auth_anonymous::ImapAuthAnonymous` to wrap io-sasl's ANONYMOUS mechanism.

  `ImapAuthAnonymousError` gained `Mechanism` and lost `UnexpectedContinuationRequest`.

- **BREAKING**: Changed `sasl::auth_xoauth2::ImapAuthXoauth2` to wrap io-sasl's XOAUTH2 mechanism.

  `ImapAuthXoauth2Error` gained `Mechanism` and lost `UnexpectedStatus`. The error JSON is still reported as `NoWithError`.

- **BREAKING**: Changed `rfc7628::auth_oauthbearer::ImapAuthOauthbearer` to wrap io-sasl's OAUTHBEARER mechanism.

  It changed as XOAUTH2 did, answering the error challenge with the `%x01` of RFC 7628 §3.2.3.

- **BREAKING**: Changed `rfc7677::auth_scram_sha_256::ImapAuthScramSha256` to wrap io-sasl's SCRAM-SHA-256 mechanism.

  `ImapAuthScramSha256Error` replaced its eleven RFC 5802 variants with a single `Mechanism`.

- **BREAKING**: Changed `ImapAuthScramSha256::new` to take a single `SaslScramCreds`.

  The credentials carry the client nonce, so the coroutine draws no randomness, and the channel binding selecting `SCRAM-SHA-256-PLUS`.

- **BREAKING**: Changed the SASL vocabulary to io-sasl's `Sasl` and `SaslMechanism`.

  Credential structs gained a `Creds` suffix (`SaslPlainCreds`, `SaslLoginCreds`, ...). `ImapSessionOpenError` gained `UnsupportedMechanism` and lost `ScramSha256NotEnabled`.

- **BREAKING**: Moved the command methods from `ImapClientStd` to the `ImapClient` trait.

  Callers add `use io_imap::client::ImapClient;`. `impl AsRef` arguments became `&str` and `&[u8]`, and `status` takes a `Cow<'static, [StatusDataItemName]>`.

- **BREAKING**: Renamed `client::ImapClientStdError` to `client::ImapClientError`.

  It serves both client traits, and its new `Transport` variant boxes errors from transports whose I/O is not `std::io`.

- **BREAKING**: Replaced the trailing `ImapClientStd::connect` parameters with `session::ImapSessionOpenOptions`.

  `connect(url, tls, starttls, sasl, auto_id)` became `connect(url, tls, sasl, opts)`.

- **BREAKING**: Bumped pimalaya-stream to 0.3.

  `client::ImapStream` is now implemented for its renamed `stream::Stream`, which arms a one-minute read deadline at connect time.

- **BREAKING**: Changed `ImapClient::greeting` to return the whole `ImapGreetingOk`.

  Callers append `.capability`, and it also reports `pre_authenticated`.

- Moved `hmac`, `pbkdf2` and `sha2` to dev-dependencies, the SCRAM crypto now living in io-sasl.
- Made pimalaya-stream optional, enabled by the TLS provider features, so only the std client depends on it.
- Moved `default_alpn` and `default_port` into the `session` module, still re-exported from `client`.
- Raised the minimum supported Rust version from 1.87 to 1.88, following pimalaya-stream.

### Fixed

- Fixed SCRAM-SHA-256 accepting a tagged `OK` in place of the server-final-message.

  The server signature was never verified. The mechanism now refuses it with `ServerSignatureNotVerified`.

- Fixed `EAGAIN` ending an exchange on macOS ([pimalaya/himalaya#731](https://github.com/pimalaya/himalaya/issues/731), [pimalaya/himalaya#732](https://github.com/pimalaya/himalaya/issues/732)).

  pimalaya-stream now retries such failures for a minute. The watch worker opts out, its read timeout being a shutdown poll.

- Fixed the handshake and the streamed FETCH and APPEND spinning on a closed connection: they now fail with `UnexpectedEof`.
- Fixed `ImapSessionOpen` discarding bytes trailing the STARTTLS response.

  RFC 3501 §6.2.1 forbids them, as they signal injected plaintext. The upgrade now fails with `ImapSessionOpenError::StartTlsInjection`.

- Fixed the build with the `client` feature alone.

## [0.4.0] - 2026-08-07

### Added

- Added `rfc3501::fetch_stream_batch::ImapMessageFetchStreamBatch` and `ImapClientStd::fetch_bodies_stream`.

  They stream the bodies of a whole sequence set with one `UID FETCH <set> (UID BODY.PEEK[])`, each body to its own sink. A body without a parseable `UID` fails with `UidMissing`.

- Added `rfc3501::capability::available_auth_mechanisms`.

  It maps advertised capabilities to the usable `SaslMechanism`s, most preferred first and `LOGIN` last unless `LOGINDISABLED`.

- Added `rfc4315::expunge_uid::ImapMessageExpungeUid` and `ImapClientStd::uid_expunge`.

  `UID EXPUNGE` removes only the `\Deleted` messages in the given set. It requires UIDPLUS.

### Changed

- **BREAKING**: Changed `ImapRaw` into a byte-verbatim batch passthrough.

  `ImapRaw::new` and `ImapClientStd::raw` send their bytes as-is, so callers tag and terminate each command. `ImapRaw::new` is now fallible.

- **BREAKING**: Changed `ImapStream` to require `set_read_timeout`.

  The blanket `ImapStream` impl is gone, so custom transports implement the trait by hand.

- Made pimalaya-stream a required dependency, pulled with no features.

### Fixed

- Fixed commands failing after 5 seconds of server silence.

  `ImapClientStd::connect` no longer sets a per-read timeout, which broke slow SEARCH, SORT and large mailboxes.

## [0.3.1] - 2026-07-25

### Added

- Added `unix://` support to `ImapClientStd::connect`, reaching a local socket proxy such as sirup.
- Added PREAUTH handling to `ImapClientStd::connect`.

  A `PREAUTH` greeting skips the SASL step, recorded in the new `ImapClientStd::pre_authenticated` field.

- Added `tag::set_tag_prefix`, setting a global tag prefix to avoid conflicts between io-imap instances.
- Added `default_port`, returning 993 for `imaps` and 143 otherwise.

### Fixed

- Fixed the std client spinning on a closed connection: a zero-length read now returns `UnexpectedEof`.

## [0.3.0] - 2026-07-25

### Fixed

- Fixed `ImapMessageMove` losing the COPYUID returned in an untagged `OK`.

  RFC 6851 §4.4 servers such as Fastmail send it before the EXPUNGE. Both places are now read, tagged first.

- Fixed the SORT fallback ordering `SortKey::Date` by weekday name.

  Dates are now parsed to instants, honouring the offset. Absent or unparsable dates sort first.

- Fixed `ImapMailboxWatch` opening the mailbox with SELECT.

  It now uses read-only EXAMINE, never resetting `\Recent`. The `ImapMailboxWatchError` `Select*` variants became `Examine*`.

## [0.2.0] - 2026-07-15

### Added

- Added a client-side SORT fallback via `ImapMessageSortOptions::fallback`.

  The coroutine SEARCHes, FETCHes the sort keys in chunks of 255 and sorts locally. From, To, Cc and Display fall back to Date.

- Added `ImapMessageFetchStream` and `ImapClientStd::fetch_body_stream`.

  They stream one message body into a caller `Write` sink. A short body fails with `ShortBody`, and a missing id completes with an empty sink.

- Added `ImapMessageAppendStream` and `ImapClientStd::append_stream`.

  They pump the message from any `Read` source of known length to the socket. A short source fails with `ShortMessage`.

- Added `ImapMessageAppendOptions::non_sync`, sending a non-synchronising literal (`{N+}`) without waiting for the continuation.
- Added `ImapSend::receive`, parsing a response whose request was written out of band.

### Changed

- Bumped pimalaya-stream to 0.1.
- Changed coroutine logging to the shared Pimalaya convention: a `debug` on state changes, usually followed by a `trace` with the data.
- Changed the `ImapClientStd` methods to take their coroutine options struct last.
- Renamed `SendImapCommand`, `SendImapCommandOk`, `SendImapCommandError` and `SendImapCommandResult` to `ImapSend`, `ImapSendOutput`, `ImapSendError` and `ImapSendResult`.

  `ImapSendResult::Ok` now boxes its `ImapSendOutput`.

- Renamed `SelectData` and `SelectFetch` to `ImapMailboxSelectData` and `ImapMailboxSelectFetch`.
- Renamed `ImapMailboxSort*` to `ImapMessageSort*`, matching `ImapMessageThread`.
- Changed `ImapMessageAppend::new` to take the message as `Vec<u8>`.

  `ImapClientStd::append` takes `&[u8]`, and both APPEND coroutines share `ImapMessageAppendOptions`.

## [0.1.0] - 2026-06-03

### Added

- Added the `ImapCoroutine` trait mirroring `core::ops::Coroutine`, with its `ImapCoroutineState` and the shared `ImapYield`.
- Added the `imap_try!` macro, the coroutine equivalent of `?`.
- Added the I/O-free IDLE coroutine (RFC 2177).

  It yields an `ImapIdleEvent` per unilateral untagged batch, and refreshes every 29 seconds by default.

- Added the I/O-free ID coroutine (RFC 2971).
- Added the I/O-free IMAP4rev1 coroutines (RFC 3501).

  They cover greeting, capability, login, logout, STARTTLS, list, lsub, status, create, delete, rename, subscribe, unsubscribe, select, examine, close, check, expunge, fetch, search, store, copy, append and noop.

- Added the I/O-free UNSELECT coroutine (RFC 3691).
- Added the I/O-free APPENDUID coroutine (RFC 4315), returning only the APPENDUID pair.
- Added the I/O-free ENABLE coroutine (RFC 5161).
- Added the I/O-free SORT and THREAD coroutines (RFC 5256).
- Added the I/O-free MOVE coroutine (RFC 6851), surfacing the optional COPYUID.
- Added the I/O-free ANONYMOUS, LOGIN, PLAIN and XOAUTH2 SASL coroutines, each with non-IR and SASL-IR (RFC 4959) flows.
- Added the I/O-free OAUTHBEARER SASL coroutine (RFC 7628).
- Added the I/O-free SCRAM-SHA-256 SASL coroutine (RFC 7677), behind the `scram` cargo feature.
- Added the optional `auto_id` field on every auth and login coroutine.

  It chains an RFC 2971 ID right after authentication, as mail.qq.com and Fastmail require.

- Added the `ImapMailboxWatch` composite coroutine.

  It chains ENABLE QRESYNC, SELECT (CONDSTORE), a baseline FETCH, IDLE and QRESYNC delta pulls into UID-keyed events.

- Added the `client` cargo feature and `ImapClientStd::new`, a blocking client over any `Read + Write` stream.
- Added `ImapClientStd::watch_mailbox`, running `ImapMailboxWatch` on a worker thread behind a bounded channel.
- Added the `rustls-ring` cargo feature (default), enabling `ImapClientStd::connect` with rustls and ring.
- Added the `rustls-aws` cargo feature, the same full client with the aws-lc-rs crypto provider.
- Added the `native-tls` cargo feature, the same full client with the platform TLS.
- Added the `vendored` cargo feature, compiling the TLS dependencies in vendored mode.

[Unreleased]: https://github.com/pimalaya/io-imap/compare/v0.12.0..HEAD
[0.12.0]: https://github.com/pimalaya/io-imap/compare/v0.11.2..v0.12.0
[0.11.2]: https://github.com/pimalaya/io-imap/compare/v0.11.1..v0.11.2
[0.11.1]: https://github.com/pimalaya/io-imap/compare/v0.11.0..v0.11.1
[0.11.0]: https://github.com/pimalaya/io-imap/compare/v0.10.0..v0.11.0
[0.10.0]: https://github.com/pimalaya/io-imap/compare/v0.9.0..v0.10.0
[0.9.0]: https://github.com/pimalaya/io-imap/compare/v0.8.1..v0.9.0
[0.8.1]: https://github.com/pimalaya/io-imap/compare/v0.8.0..v0.8.1
[0.8.0]: https://github.com/pimalaya/io-imap/compare/v0.7.1..v0.8.0
[0.7.1]: https://github.com/pimalaya/io-imap/compare/v0.7.0..v0.7.1
[0.7.0]: https://github.com/pimalaya/io-imap/compare/v0.6.1..v0.7.0
[0.6.1]: https://github.com/pimalaya/io-imap/compare/v0.6.0..v0.6.1
[0.6.0]: https://github.com/pimalaya/io-imap/compare/v0.5.0..v0.6.0
[0.5.0]: https://github.com/pimalaya/io-imap/compare/v0.4.0..v0.5.0
[0.4.0]: https://github.com/pimalaya/io-imap/compare/v0.3.1..v0.4.0
[0.3.1]: https://github.com/pimalaya/io-imap/compare/v0.3.0..v0.3.1
[0.3.0]: https://github.com/pimalaya/io-imap/compare/v0.2.0..v0.3.0
[0.2.0]: https://github.com/pimalaya/io-imap/compare/v0.1.0..v0.2.0
[0.1.0]: https://github.com/pimalaya/io-imap/compare/root..v0.1.0
