# Contributing guide

Thank you for investing your time in contributing to I/O IMAP.

Whether you are a human or an AI agent, read these in order before touching the code:

1. the [Pimalaya README](https://github.com/pimalaya) for what the project is and how its repositories stack;
2. the [Pimalaya CONTRIBUTING](https://github.com/pimalaya/.github/blob/master/CONTRIBUTING.md) guide, which chains to the shared architecture and guidelines;
3. the inline header documentation, starting with src/lib.rs: it is the architecture document of this crate;
4. the cairn/ folder: the living spec, the change proposals and the dated log.

Everything below documents only what differs from the Pimalaya standards.

## Feature matrix

On top of the standard layers, io-imap gates the SCRAM-SHA-256 mechanism behind the `scram` feature (it enables io-sasl's SCRAM), the io-pim backend behind `pim` and URL parsing behind `url`. The default set is `client`, `scram` and `std`. The crate picks no TLS provider: an application enables one on pimalaya-stream (`rustls-ring`, `rustls-aws` or `native-tls`). Check every layer:

```sh
cargo build --no-default-features                            # types and codec only, no std leak
cargo build --no-default-features --features client          # coroutines, no std leak
cargo build --no-default-features --features server          # server session, no std leak
cargo build --no-default-features --features client,pim      # io-pim backend, no std leak
cargo build --no-default-features --features std             # std client on pimalaya-stream's NetHost
cargo build                                                  # std client + SCRAM-SHA-256
```

## End-to-end tests

Besides the unit and doc tests, four ignored end-to-end test files run the full coroutine flow against real servers. The Stalwart one is self-contained: tests/stalwart.sh spawns a pre-provisioned local instance in a container, then:

```sh
cargo test --test stalwart -- --ignored
```

The Fastmail, Gmail and Outlook ones need real credentials in the environment; see the doc comment of each test file for the OAuth variants:

```sh
FASTMAIL_EMAIL=user@fastmail.com FASTMAIL_APP_PASSWORD=xxx cargo test --test fastmail -- --ignored
GMAIL_EMAIL=user@gmail.com GMAIL_APP_PASSWORD=xxx cargo test --test gmail gmail -- --ignored
IMAP_MICROSOFT_TENANT_ID=xxx IMAP_MICROSOFT_CLIENT_ID=xxx IMAP_MICROSOFT_CLIENT_SECRET=xxx cargo test --test outlook -- --ignored
```
