---
cairn: change
id: tags-drawn-at-random
status: landed
created: 2026-12-13
---

# Tags drawn at random

## Why

the-app-catalogue (2026-12-09) made the tag a request of its own, `ImapTagNext`, routed to a slot `tag::ImapTags` filled with a counter (`A1`, `A2`...) kept per catalogue. Every IMAP application then named a line of its own for it (`tag: io_imap::tag;`), the only slot of a protocol crate in their catalogues, and himalaya declared its whole `app!` twice to add that line when IMAP is built.

A counter is only the cheapest way to tell commands apart, and it is the counter alone that needs state kept between commands. RFC 3501 §2.2.1 asks a different tag for each command of a connection, nothing more. Every IMAP application already names a random module, which io-imap asks for a SCRAM nonce left empty.

The owner ruled on 2026-12-13: draw the tag at random, per command.

## What

- `coroutine::imap_tag_next` (crate-private) asks `coroutine::IMAP_TAG_LEN` (8) random octets and makes `A` followed by their decimal as a big-endian integer (`A0` to `A18446744073709551615`). The four places asking `ImapTagNext` (the command exchange, the streamed FETCH, the streamed APPEND, STARTTLS) call it.
- `ImapTagNext`, `tag::ImapTags` and the `tag` module go, and `Tag(ImapTagNext)` leaves `coroutine::Imap`. `ImapIo` takes `RandomIo`, so `ImapAuthenticateIo`, which added only that, goes too.
- A draw failing fails the command before a byte is written, the connection kept: `ImapSendError::Random` on the command exchange (inside `ImapCommandFailure::Send`), and a `Random` variant on `ImapStartTlsError`, `ImapMessageFetchStreamError` and `ImapMessageFetchStreamBatchError`. None gives a status, none loses the connection.
- The test hosts answer a draw of 8 octets with the count of the tags drawn, big-endian, so the tags still read `A1`, `A2`: the 770 scripted replies carrying them stay as they are.
- The examples drawing by hand use getrandom, a new dev-dependency already in the lock through io-free-hosts.

Weighed and left: the counter in `ImapSession`, which fails never and keeps the tests' tags, but changes the signature of every coroutine; a draw adds one failure no host with a secure source meets.
