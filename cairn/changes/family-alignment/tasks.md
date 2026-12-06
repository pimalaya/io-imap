---
cairn: tasks
change: family-alignment
---

- [x] `Imap` embeds io-free's network group; every doc example, test pump and example matches `ImapYield::Net(NetYield::..)`, the hosts answering `Close`
- [x] `ImapClientStd`: `pump`, `pump_bodies` and the watch answer the group with `NetHost::answer` (the watch keeping its interruptible reads); `connect` calls `set_read_timeout`; the `read_timeout` field and the `timeout.or(read_timeout)` rewrites go; the streamed bodies read with the host's timeout
- [x] `ImapClientError::ProfileUnsupported`, refused in `connect` before the ALPN check and any socket; `client::tests::a_profile_other_than_the_default_fails_the_connect_unopened`
- [x] `client::tests::a_connected_client_closes_its_stream_through_run`
- [x] `rfc3501::authenticate::imap_authenticate`, `ImapAuthenticateOptions`, `ImapAuthenticateError`; the session's SASL step on it; `rfc3501::authenticate::tests::login_credentials_run_authenticate_login`, `an_unsupported_mechanism_fails_unwritten`
- [x] `ImapClient::authenticate` replacing the six `auth_*` methods, `ImapClientError::Authenticate` the six `Auth*` variants, `login` taking `&SecretString`; `client::tests::authenticate_runs_sasl_and_login_the_command`; tests/client_async.rs follows
- [x] The `client` module under the `client` feature, the std items and `ImapClientError::Io` gated on `std`, the client tests on `std`; the `run` docs on the read deadline
- [x] The scripted host: `Scripted`, the carry of canned reads larger than the buffer
- [x] `watch_sleep` against `TimeHost`: not reproduced exactly, kept (proposal, "Not done")
- [x] lib.rs and CHANGELOG
