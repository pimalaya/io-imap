---
cairn: tasks
change: tags-drawn-at-random
---

- [x] `coroutine::IMAP_TAG_LEN` and `imap_tag_next`, called at the four places asking a tag
- [x] `ImapTagNext`, `tag::ImapTags`, the `tag` module and `ImapAuthenticateIo` removed; `ImapIo` takes `RandomIo`
- [x] `Random` on `ImapSendError`, `ImapStartTlsError`, `ImapMessageFetchStreamError` and `ImapMessageFetchStreamBatchError`, no status, no lost connection
- [x] Test hosts (scripted, stream, random module, watch, IDLE, server peer, pim, append peak, fuzz host) answer a draw of 8 octets with the tag count; live catalogue without its tag line
- [x] Tests: `a_tag_never_drawn_fails_the_command_unwritten`, `a_tag_never_drawn_fails_a_streamed_fetch_unwritten`, `a_tag_never_drawn_fails_starttls_unwritten`, the three `Random` rows of the answers table, `coroutine::tests` (the form of a tag, a short draw)
- [x] Docs: crate header, coroutine module, 40 hand-pumped examples, README, examples/
- [x] Spec folded (coroutines, commands, testing), log, CHANGELOG (the unreleased entries naming `ImapTagNext` and `ImapTags` rewritten, they never shipped)
- [x] Gate: fmt, clippy with warnings denied on all targets and all features and on the default, bare, `server` and `client,scram` sets (the `client` and `client,pim` test targets fail on tests/auth.rs importing `rfc7677` without `scram`, before this change; their library passes), tests with all features (581) and on the default set (541), rustdoc with warnings denied, no `std` feature among the normal dependencies on any set, the fuzz targets checked
