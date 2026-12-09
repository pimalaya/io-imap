---
cairn: tasks
change: the-app-catalogue
---

- [x] Follow io-free master: paths by concern and named params in src, docs, tests, examples, fuzz targets
- [x] `ImapTagNext` routed to a slot of its own, `tag::ImapTags`
- [x] The body slot: `ImapMessageBody`, `ImapMessageBodyRead`, `ImapMessageBodies<S>` and its front coroutine
- [x] The watch slot: `ImapMailboxWatch`
- [x] `ImapSession`, `ImapClientIo`, the three pairs of extension traits
- [x] Std client, connect preparation, `std` and `connect` features, pimalaya-stream and rand removed; `url` joins the defaults
- [x] Tests on scripted catalogues (tests/scripted/net.rs, body.rs, watch.rs, time.rs), pim tests on a loopback net module of their own, live tests on io-free-hosts' net module
- [x] Examples: std_app on io-free-hosts, tokio_session on an `app_async!` catalogue with a tokio net module of its own; the hand-pumped ones ported
- [x] README, src/lib.rs header, CHANGELOG
- [x] Spec folded (commands replacing std-client, coroutines, testing, message-stream, pim-backend), log written
- [x] Gate: fmt, clippy `-D warnings` on all targets (all features, default, none, server), tests (all features, default, none), rustdoc with warnings denied, the layout guard
