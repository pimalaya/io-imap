---
cairn: log
change: tags-drawn-at-random
landed: 2026-12-13
---

# Tags drawn at random

The owner's ruling of 2026-12-13: each command draws its tag from 8 random octets of the host's (`coroutine::IMAP_TAG_LEN`), `A` followed by their decimal as a big-endian integer, and no tag count is kept anywhere. `ImapTagNext`, `tag::ImapTags`, the `tag` module, `Tag(ImapTagNext)` in `coroutine::Imap` and `ImapAuthenticateIo` are gone; `ImapIo` takes `RandomIo`, so an IMAP catalogue names a net and a random module and no `tag:` line. A draw failing fails the command before a byte is written, the connection kept, through the new `Random` variant of `ImapSendError`, `ImapStartTlsError`, `ImapMessageFetchStreamError` and `ImapMessageFetchStreamBatchError`. The test hosts answer a draw of 8 octets with the tag count, so the scripted replies still read `A1`, `A2`. The unreleased CHANGELOG entries naming `ImapTagNext` and `ImapTags` were rewritten, those types never having shipped. Capabilities moved: coroutines, commands, testing.
