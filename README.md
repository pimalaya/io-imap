# I/O IMAP [![Documentation](https://img.shields.io/docsrs/io-imap?style=flat&logo=docs.rs&logoColor=white)](https://docs.rs/io-imap/latest/io_imap) [![Matrix](https://img.shields.io/badge/chat-%23pimalaya-blue?style=flat&logo=matrix&logoColor=white)](https://matrix.to/#/#pimalaya:matrix.org) [![Mastodon](https://img.shields.io/badge/news-%40pimalaya-blue?style=flat&logo=mastodon&logoColor=white)](https://fosstodon.org/@pimalaya) [![Sponsor](https://img.shields.io/badge/sponsor-pink?style=flat&logo=github-sponsors&logoColor=white)](https://pimalaya.org/sponsor/)

IMAP client and server library for Rust

This library is composed of 2 layers, all no_std, and an I/O-free server session:

- Low-level **I/O-free** coroutines (`client` feature, enabled by default): `async fn`s on [io-free](https://github.com/pimalaya/io-free) containing the whole IMAP logic, asking their host to read, write and connect ([io-net](https://github.com/pimalaya/io-net)), to draw the random octets of each tag ([io-random](https://github.com/pimalaya/io-random)) and, for the mailbox watch, the time ([io-time](https://github.com/pimalaya/io-time))
- High-level **commands** (`client` feature): `ImapRun` and `ImapRunAsync`, io-free's runners extended with the IMAP commands, called on the application's `app!` catalogue, with `ImapBodyRun` for the streamed bodies and `ImapWatchRun` for the mailbox watch; the sockets, TLS and proxy belong to its net module, the random bytes of a SCRAM nonce left empty to its random module ([io-net-std](https://github.com/pimalaya/io-net-std) and [io-random-std](https://github.com/pimalaya/io-random-std) ship them)
- **I/O-free server session** (`server` feature): framing, limits, state tracking, LOGIN, AUTHENTICATE, ENABLE and IDLE handled, every other command handed to your own store

## Table of contents

- [Features](#features)
- [RFC coverage](#rfc-coverage)
- [Usage](#usage)
- [Examples](#examples)
- [AI policy](https://github.com/pimalaya/.github/blob/master/AI_POLICY.md)
- [License](#license)
- [Social](#social)
- [Contributing](./CONTRIBUTING.md)
- [Sponsoring](#sponsoring)

## Features

- **I/O-free coroutines**: no_std `async fn`s on io-free, run by any blocking or async host.
- **IMAP4rev1 command set**: mailboxes, messages, flags and searches over a full session.
- **Push notifications**: watch a mailbox with IDLE and receive live change events.
- **Incremental resync**: pull only what changed since the last sync with CONDSTORE and QRESYNC.
- **Streaming transfers**: message bodies flow between socket and storage, never held in memory whole.
- **SASL authentication**: PLAIN, LOGIN, XOAUTH2, OAUTHBEARER, SCRAM-SHA-256 and ANONYMOUS.
- **Commands on any runtime**: blocking or async, the same commands run on the application's catalogue, whatever its net module.

> [!TIP]
> I/O IMAP is written in [Rust](https://www.rust-lang.org/) and uses [cargo features](https://doc.rust-lang.org/cargo/reference/features.html) to gate backend support. The default feature set is declared in [Cargo.toml](./Cargo.toml) or on [docs.rs](https://docs.rs/crate/io-imap/latest/features).

## RFC coverage

| RFC    | What is covered                                                                                                                            |
|--------|--------------------------------------------------------------------------------------------------------------------------------------------|
| [2177] | IDLE: real-time mailbox change notifications pushed by the server                                                                          |
| [2971] | ID: client and server identification exchange, required by some providers before authentication                                            |
| [3501] | IMAP4rev1: greeting, capability, login and logout, mailbox listing, creation, renaming and subscription, selection and examination, fetch, store, search, copy, append, expunge, noop and STARTTLS |
| [3691] | UNSELECT: discard the selected mailbox without expunging deleted messages                                                                  |
| [4315] | UIDPLUS: APPENDUID and COPYUID response codes carrying the UIDs assigned by append, copy and move                                          |
| [4959] | SASL-IR: initial client response inline with the authentication command, saving a round-trip                                               |
| [5161] | ENABLE: explicit activation of server capabilities                                                                                         |
| [5256] | SORT and THREAD: server-side message sorting and threading, with a client-side sorting fallback for servers lacking the extension          |
| [6851] | MOVE: atomic message move between mailboxes                                                                                                |
| [7162] | CONDSTORE and QRESYNC: incremental resync through mod-sequences and vanished message reporting on select and examine                       |
| [7628] | OAUTHBEARER: OAuth 2.0 bearer token authentication, next to the pre-standard XOAUTH2                                                       |
| [7677] | SCRAM-SHA-256: salted challenge-response authentication                                                                                    |

[2177]: https://www.rfc-editor.org/rfc/rfc2177
[2971]: https://www.rfc-editor.org/rfc/rfc2971
[3501]: https://www.rfc-editor.org/rfc/rfc3501
[3691]: https://www.rfc-editor.org/rfc/rfc3691
[4315]: https://www.rfc-editor.org/rfc/rfc4315
[4959]: https://www.rfc-editor.org/rfc/rfc4959
[5161]: https://www.rfc-editor.org/rfc/rfc5161
[5256]: https://www.rfc-editor.org/rfc/rfc5256
[6851]: https://www.rfc-editor.org/rfc/rfc6851
[7162]: https://www.rfc-editor.org/rfc/rfc7162
[7628]: https://www.rfc-editor.org/rfc/rfc7628
[7677]: https://www.rfc-editor.org/rfc/rfc7677

## Usage

An application declares its catalogue once with io-free's `app!`, a net and a random module among its modules (the random module draws the tag of each command), then opens a session and runs the commands of `ImapRun` on it, passing the session from command to command:

```rust,ignore
use io_free::app;
use io_imap::{client::ImapRun, session::ImapSessionTransport};

app! {
    net: io_net_std;
    env: io_env_std;
    random: io_random_std;
}

let mut app = App::new(&config);
let transport = ImapSessionTransport::from_url(&url)?;
let (mut session, capabilities) = app.imap_session_open(&transport, Some(sasl), opts)?;

let listing = app.imap_mailbox_list(&mut session, reference, pattern)?;
app.imap_mailbox_select(&mut session, Mailbox::Inbox, Default::default())?;
app.imap_logout(&mut session)?;
```

A catalogue naming a `body` module (`io_imap::body::ImapMessageBodies` over a sink of yours) runs the streamed FETCHes and APPEND of `ImapBodyRun`; one naming a time module and a watch module of yours runs the mailbox watch of `ImapWatchRun`. An async catalogue (`app_async!`) runs the same commands through `ImapRunAsync`, each a `Send` future.

The IMAP types are those of imap-codec and imap-types, re-exported as `io_imap::codec` and `io_imap::types`. Both are pre-releases whose alphas can break one another: name them through these modules only, and keep a lock file.

See documentation at [docs.rs](https://docs.rs/io-imap/latest/io_imap).

## Examples

See complete examples at [./examples](./examples).

Have also a look at real-world projects built on top of this library:

- [Himalaya CLI](https://github.com/pimalaya/himalaya): CLI to manage emails
- [Himalaya TUI](https://github.com/pimalaya/himalaya-tui): TUI to manage emails
- [Neverest](https://github.com/pimalaya/neverest): CLI to synchronize emails
- [Carillon](https://github.com/pimalaya/carillon): CLI to watch PIM collection changes and fire hooks on every event
- [Sirup](https://github.com/pimalaya/sirup): CLI to spawn pre-authenticated IMAP/SMTP sessions and expose them via Unix sockets
- [Pimalaya Android](https://github.com/pimalaya/android): Android app to manage your personal information

## License

This project is licensed under either of:

- [MIT license](LICENSE-MIT)
- [Apache License, Version 2.0](LICENSE-APACHE)

## Social

- Chat on [Matrix](https://matrix.to/#/#pimalaya:matrix.org)
- News on [Mastodon](https://fosstodon.org/@pimalaya) or [RSS](https://fosstodon.org/@pimalaya.rss)
- Mail at [pimalaya.org@posteo.net](mailto:pimalaya.org@posteo.net)

## Sponsoring

[![nlnet](https://nlnet.nl/logo/banner-160x60.png)](https://nlnet.nl/)

Special thanks to the [NLnet foundation](https://nlnet.nl/) and the [European Commission](https://www.ngi.eu/) that have been financially supporting the project for years:

- 2022 → 2023: [NGI Assure](https://nlnet.nl/project/Himalaya/)
- 2023 → 2024: [NGI Zero Entrust](https://nlnet.nl/project/Pimalaya/)
- 2024 → 2026: [NGI Zero Core](https://nlnet.nl/project/Pimalaya-PIM/)
- 2026 → 2027: [NGI Zero Commons Fund](https://nlnet.nl/project/Pimalaya-pimdir/)

This program is part of Pimalaya, free software funded entirely by grants and donations. If you find it useful, consider [sponsoring](https://pimalaya.org/sponsor/) its development:

[![GitHub](https://img.shields.io/badge/-GitHub%20Sponsors-fafbfc?logo=GitHub%20Sponsors)](https://github.com/sponsors/soywod)
[![Ko-fi](https://img.shields.io/badge/-Ko--fi-ff5e5a?logo=Ko-fi&logoColor=ffffff)](https://ko-fi.com/pimalaya)
[![Buy Me a Coffee](https://img.shields.io/badge/-Buy%20Me%20a%20Coffee-ffdd00?logo=Buy%20Me%20A%20Coffee&logoColor=000000)](https://www.buymeacoffee.com/pimalaya)
[![Liberapay](https://img.shields.io/badge/-Liberapay-f6c915?logo=Liberapay&logoColor=222222)](https://liberapay.com/pimalaya)
[![thanks.dev](https://img.shields.io/badge/-thanks.dev-000000?logo=data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iMjQuMDk3IiBoZWlnaHQ9IjE3LjU5NyIgY2xhc3M9InctMzYgbWwtMiBsZzpteC0wIHByaW50Om14LTAgcHJpbnQ6aW52ZXJ0IiB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciPjxwYXRoIGQ9Ik05Ljc4MyAxNy41OTdINy4zOThjLTEuMTY4IDAtMi4wOTItLjI5Ny0yLjc3My0uODktLjY4LS41OTMtMS4wMi0xLjQ2Mi0xLjAyLTIuNjA2di0xLjM0NmMwLTEuMDE4LS4yMjctMS43NS0uNjc4LTIuMTk1LS40NTItLjQ0Ni0xLjIzMi0uNjY5LTIuMzQtLjY2OUgwVjcuNzA1aC41ODdjMS4xMDggMCAxLjg4OC0uMjIyIDIuMzQtLjY2OC40NTEtLjQ0Ni42NzctMS4xNzcuNjc3LTIuMTk1VjMuNDk2YzAtMS4xNDQuMzQtMi4wMTMgMS4wMjEtMi42MDZDNS4zMDUuMjk3IDYuMjMgMCA3LjM5OCAwaDIuMzg1djEuOTg3aC0uOTg1Yy0uMzYxIDAtLjY4OC4wMjctLjk4LjA4MmExLjcxOSAxLjcxOSAwIDAgMC0uNzM2LjMwN2MtLjIwNS4xNTYtLjM1OC4zODQtLjQ2LjY4Mi0uMTAzLjI5OC0uMTU0LjY4Mi0uMTU0IDEuMTUxVjUuMjNjMCAuODY3LS4yNDkgMS41ODYtLjc0NSAyLjE1NS0uNDk3LjU2OS0xLjE1OCAxLjAwNC0xLjk4MyAxLjMwNXYuMjE3Yy44MjUuMyAxLjQ4Ni43MzYgMS45ODMgMS4zMDUuNDk2LjU3Ljc0NSAxLjI4Ny43NDUgMi4xNTR2MS4wMjFjMCAuNDcuMDUxLjg1NC4xNTMgMS4xNTIuMTAzLjI5OC4yNTYuNTI1LjQ2MS42ODIuMTkzLjE1Ny40MzcuMjYuNzMyLjMxMi4yOTUuMDUuNjIzLjA3Ni45ODQuMDc2aC45ODVabTE0LjMxNC03LjcwNmgtLjU4OGMtMS4xMDggMC0xLjg4OC4yMjMtMi4zNC42NjktLjQ1LjQ0NS0uNjc3IDEuMTc3LS42NzcgMi4xOTVWMTQuMWMwIDEuMTQ0LS4zNCAyLjAxMy0xLjAyIDIuNjA2LS42OC41OTMtMS42MDUuODktMi43NzQuODloLTIuMzg0di0xLjk4OGguOTg0Yy4zNjIgMCAuNjg4LS4wMjcuOTgtLjA4LjI5Mi0uMDU1LjUzOC0uMTU3LjczNy0uMzA4LjIwNC0uMTU3LjM1OC0uMzg0LjQ2LS42ODIuMTAzLS4yOTguMTU0LS42ODIuMTU0LTEuMTUydi0xLjAyYzAtLjg2OC4yNDgtMS41ODYuNzQ1LTIuMTU1LjQ5Ny0uNTcgMS4xNTgtMS4wMDQgMS45ODMtMS4zMDV2LS4yMTdjLS44MjUtLjMwMS0xLjQ4Ni0uNzM2LTEuOTgzLTEuMzA1LS40OTctLjU3LS43NDUtMS4yODgtLjc0NS0yLjE1NXYtMS4wMmMwLS40Ny0uMDUxLS44NTQtLjE1NC0xLjE1Mi0uMTAyLS4yOTgtLjI1Ni0uNTI2LS40Ni0uNjgyYTEuNzE5IDEuNzE5IDAgMCAwLS43MzctLjMwNyA1LjM5NSA1LjM5NSAwIDAgMC0uOTgtLjA4MmgtLjk4NFYwaDIuMzg0YzEuMTY5IDAgMi4wOTMuMjk3IDIuNzc0Ljg5LjY4LjU5MyAxLjAyIDEuNDYyIDEuMDIgMi42MDZ2MS4zNDZjMCAxLjAxOC4yMjYgMS43NS42NzggMi4xOTUuNDUxLjQ0NiAxLjIzMS42NjggMi4zNC42NjhoLjU4N3oiIGZpbGw9IiNmZmYiLz48L3N2Zz4=)](https://thanks.dev/u/gh/soywod)
[![PayPal](https://img.shields.io/badge/-PayPal-0079c1?logo=PayPal&logoColor=ffffff)](https://www.paypal.com/paypalme/soywod)
