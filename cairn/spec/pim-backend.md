---
cairn: spec
capability: pim-backend
---

# io-pim binding

## Requirements

### Requirement: The binding is the configuration

With the `pim` feature, `ImapPimConfig` (its transport, its `ImapSessionOpenOptions`, an optional io-pim `PimSasl` and `sort_fallback`) SHALL implement io-pim's `PimBackend` with `type Session = ImapSession`, keeping the session between calls (`KEEP` left true), `PimSessionOpen`, `PimCapabilities` and every capability trait in its `Send` variant, each future `Send`. Each capability SHALL take `&self`, the `ImapSession` its caller lends (`&mut`) and the params struct of the capability (`PimMailboxListParams`, `PimEnvelopeSearchParams`, `PimMessageAddParams` and the like), and SHALL give the output struct of the capability (`PimMailboxes`, `PimMailboxCreated`, `PimMessageAdded`, `PimFlagged` and the like). The binding SHALL hold no session and ask its host no secret. `PimCapabilities::CAPABILITIES` SHALL declare the mailbox, envelope, search, message and flag capabilities it serves, each with its level and note, `vacation` refused with its reason and `submit` left out; `PimSubmit`, `PimVacationGet` and `PimVacationSet` SHALL keep io-pim's defaults, answering `Unsupported`.

#### Scenario: A capability on the session lent

- **GIVEN** an `ImapPimConfig` and an `ImapSession` its caller opened
- **WHEN** `mailbox_list` runs with `PimMailboxListParams { counts: false, aliases: &[] }`
- **THEN** its `LIST` is written on the stream of that session, no connection is asked, and the `PimMailboxes` given lists no alias

### Requirement: The session opens with the secret in clear

`PimSessionOpen::session_open(io, secret)` SHALL connect to the configured transport, then start the session with the credentials `PimSasl::creds` builds from `secret`, given in clear, its host and its port; over a unix socket, or without `sasl`, it SHALL authenticate with none. A start failing SHALL close the stream it connected, and SHALL fail coded `secret` when the server refused the credentials: a NO to LOGIN or to the AUTHENTICATE of LOGIN, PLAIN, OAUTHBEARER, XOAUTH2 or SCRAM-SHA-256, or the error challenge of OAUTHBEARER or XOAUTH2. Any other failure of the connect or the start SHALL be coded `session`. The session opened SHALL keep the capabilities the start read.

#### Scenario: The secret given in clear

- **GIVEN** a configuration over TCP authenticating with PLAIN as `me`
- **WHEN** `session_open` runs with the secret `pass` against a server advertising `AUTH=PLAIN`
- **THEN** the lines written are the connect, `A1 AUTHENTICATE PLAIN` and `AG1lAHBhc3M=`, and the session's `handles` is its one stream

#### Scenario: Credentials refused

- **GIVEN** the same configuration
- **WHEN** the server answers the AUTHENTICATE with `NO [AUTHENTICATIONFAILED]`
- **THEN** `session_open` fails coded `secret` and the stream is closed

#### Scenario: A start failing otherwise

- **GIVEN** the same configuration
- **WHEN** the server answers the AUTHENTICATE with BAD, or the stream ends before the greeting
- **THEN** `session_open` fails coded `session` and the stream is closed

### Requirement: The session is kept, told lost and closed

`ImapSession` SHALL implement io-pim's `PimSession`: `is_lost` true once a command lost the connection, `handles` its one stream. `session_keep` SHALL send `NOOP`, a failure coded `session`. `session_close` SHALL send `LOGOUT` unless the session is lost, read to its completion or to the end of the stream, whatever the server says, waiting 5 seconds at most for each read, or as long as the host waits on any read when it takes no deadline (io-net's `NetTimeoutRefused`), then close its stream in any case, failing with the `LOGOUT` failure first, else the close's, coded `session`. A capability run on a lost session SHALL fail without writing a line nor asking a connection: the binding never reopens a session.

#### Scenario: A session closed

- **GIVEN** an open session
- **WHEN** `session_close` runs
- **THEN** the lines written are `A1 LOGOUT` then the close of the stream

#### Scenario: A lost session

- **GIVEN** a session a command lost
- **WHEN** `mailbox_list` runs on it, then `session_close`
- **THEN** the listing fails with no line written and no connection asked, and the close only closes the stream

### Requirement: A message added and a copy filed

`message_add` SHALL `APPEND` the bytes `PimMessageAddParams::message` borrows, copying none itself, to the mailbox named, a role other than the inbox resolved off the listing, with the flags given; its id SHALL be the UID `APPENDUID` names (RFC 4315), else the highest UID a `UID SEARCH HEADER Message-ID` finds in that mailbox, a failed search failing the addition. `message_file` SHALL do the same for the copy of a message just sent, a failed search leaving its id unknown (`PimMessageAdded { id: None }`) instead of failing.

#### Scenario: The id APPENDUID names, else the one searched

- **GIVEN** a server answering the APPEND with `[APPENDUID 9 42]`, then a second APPEND with no APPENDUID and a search finding 4, 12 and 7
- **WHEN** `message_add` adds a message to `INBOX` twice
- **THEN** the first id is `42`, the second `12`, its last line `UID SEARCH HEADER Message-ID <m@x>`

#### Scenario: A UID lookup failing

- **GIVEN** a server storing the message without APPENDUID and refusing the search
- **WHEN** `message_add`, then `message_file`, run
- **THEN** the addition fails coded `backend`, and the copy is filed with no id

### Requirement: A flag write spells its flags

`flag_write` SHALL `UID STORE` the flags of `PimFlagWriteParams` as given, and its `PimFlagged` SHALL hold, beside the count of messages written and the error of each other, the spelling of each flag given (`spellings`).

#### Scenario: Flags written as given

- **GIVEN** the flags `\seen`, `$junk` and `Work`
- **WHEN** `flag_write` adds them to UID 1 of `INBOX`
- **THEN** the line written is `UID STORE 1 +FLAGS (\Seen $junk Work)`, the count is 1 and the spellings are `\seen`, `$junk` and `Work`

### Requirement: The envelope of a FETCH row

`pim::imap_pim_envelope` SHALL give the io-pim envelope of one `FETCH` row, the one the envelope listing and search give: its id the `UID`, else the sequence number; its subject and display names decoded as a message's header (io-pim's `pim_header_decode`); its date, `Message-ID` and `In-Reply-To` read with io-pim's header readers; the markers of a group (a `NIL` host, RFC 3501 section 7.4.2) left out of its addresses; its flags as io-pim's `pim_flags` keeps them, `\Recent` dropped and a flag spelled twice keeping its last spelling; its size the `RFC822.SIZE`; `hasAttachment` read off the `BODYSTRUCTURE` by io-pim's part rule, `None` without one.

#### Scenario: A flag spelled twice

- **GIVEN** the row `* 1 FETCH (FLAGS (\Seen Work \Recent $seen work))`
- **WHEN** `imap_pim_envelope` reads it
- **THEN** its id is `1` and its flags are `$seen` then `work`

### Requirement: SCRAM with the pim feature

The `pim` feature SHALL enable `scram`, so that the binding builds without the default features. A configuration authenticating with `PimSasl::ScramSha256` SHALL hand the session an empty client nonce, which the AUTHENTICATE draws from its host's random bytes at each `session_open` (`imap_auth_scram_sha256`); a host failing to give them SHALL fail the open coded `session`, its stream closed.

#### Scenario: A build with pim alone

- **GIVEN** a build with `--no-default-features --features pim`
- **WHEN** the crate compiles
- **THEN** it compiles, the SCRAM-SHA-256 refusal matched by `session_open` being in scope

### Requirement: The binding watches a mailbox

`ImapPimConfig` SHALL implement io-pim's `PimWatch` with `type Cursor = ImapMailboxWatchState`, its options' `idle_timeout` taken from `PimWatchParams::idle` and its poll interval from `PimWatchParams::poll`. Given other than one collection of the mail domain, it SHALL fail coded `unsupported`, a session having one mailbox selected at a time. Without IDLE on the server and without a poll interval, it SHALL fail coded `unsupported`. It SHALL emit `PimEvent::Session(Watching)` for the opening and `PimEvent::Changes` for each batch, naming the mailbox as the params do, keyed by UID, flags as `PimFlag::from_raw` of their IMAP spelling. An interrupted wait or command SHALL end it with `PimWatchEnd::Interrupted`, the only end it gives, the session marked lost after an interrupted IDLE; a failure the network caused SHALL be coded `disconnected`. A failure coded `disconnected`, `rate-limited` or `busy` SHALL keep the cursor, any other SHALL take it away. A session connect or start the network failed SHALL be coded `disconnected` rather than `session`.

#### Scenario: No IDLE and no poll

- **GIVEN** a session whose capabilities lack `IDLE`
- **WHEN** `watch` runs without a poll interval
- **THEN** it fails coded `unsupported` without writing a line

#### Scenario: A refusal while watching

- **GIVEN** a watch resumed from a cursor
- **WHEN** the server answers its EXAMINE `NO [NOPERM]`
- **THEN** it fails coded `permission-denied` and the cursor is gone

### Requirement: The session enables QRESYNC on demand

With `ImapSessionOpenOptions::qresync`, off by default, a session opening on a server advertising QRESYNC SHALL send `ENABLE CONDSTORE QRESYNC` once authenticated, before any mailbox is selected, and `qresync` SHALL be true only when the `ENABLED` response names it (RFC 5161): a server advertising it and answering a bare OK did not enable it. A refused ENABLE SHALL fail the opening (`ImapSessionOpenError::Enable`). `ImapSession` SHALL keep `qresync` and the mailbox the binding selected (`selected`), forgotten by every command that selects or closes one, and before a select is answered.

#### Scenario: Advertised, not enabled

- **GIVEN** a server advertising QRESYNC
- **WHEN** it answers the ENABLE with a bare OK
- **THEN** the session opens with `qresync` false

### Requirement: The binding lists a mailbox for a sync

`ImapPimConfig` SHALL implement io-pim's `PimSync` for the mail domain, any other coded `unsupported`. A checkpoint SHALL be the UIDVALIDITY and the HIGHESTMODSEQ of the mailbox, 12 octets.

- A delta SHALL be a `SELECT` with the QRESYNC parameter, the ids it says vanished being gone; without QRESYNC enabled or a modseq in the checkpoint it SHALL be the first page of a round.
- A round SHALL search the UIDs once, list them newest first, close on what arrived while it ran, and resume from its cursor on another session. A scope SHALL become `SINCE` and `BEFORE`, every UID of the mailbox then coming with the last page.
- A message the caller holds SHALL be listed with its flags alone, any other with its header fields, its size and its attachment mark.
- A UIDVALIDITY other than the checkpoint's SHALL answer `Renumbered`, whatever the listing.
- A row that does not decode SHALL fail the page, a delta's excepted: a message whose `UID` or `FLAGS` did not decode SHALL be left out of it, and such a row, or a `FETCH` or a `VANISHED` skipped whole, SHALL leave its page with no checkpoint, so that the next delta asks from the one the caller holds.

#### Scenario: Nothing changed

- **GIVEN** a checkpoint and a server with QRESYNC enabled
- **WHEN** a delta is asked on a mailbox that did not move
- **THEN** one `SELECT` is written, no `FETCH`, and the page is empty

#### Scenario: A change that does not decode

- **GIVEN** a message whose flags changed to one that is no atom
- **WHEN** a delta is asked
- **THEN** the page leaves the message out, holds the other changes and states no checkpoint

#### Scenario: A round resumed

- **GIVEN** a cursor of a round cut on another session
- **WHEN** the next page is asked
- **THEN** the UIDs are searched again and only those the round did not list are read

### Requirement: Bodies are streamed for a sync

`fetch` SHALL read a batch with one `UID FETCH`, on the mailbox selected already when it is the one asked, each body handed over in pieces through io-pim's `PimSyncBody` requests under the UID its own row names. A UID the server says it no longer holds SHALL be answered gone. A failure in the middle of a response SHALL mark the session lost.

#### Scenario: Two batches of one mailbox

- **GIVEN** a session whose last select was `INBOX`
- **WHEN** `fetch` reads two batches of it
- **THEN** no `SELECT` is written

### Requirement: A failure keeps its origin

A failure the binding builds from a command or an opening SHALL keep its `ImapClientError` as the origin of the `PimError`, so that a caller tells what the code does not.

#### Scenario: A refused sign-in

- **WHEN** the server refuses the credentials
- **THEN** the error is coded `secret` and its origin is the login's or the AUTHENTICATE's error
