---
cairn: log
change: borrow-the-message
landed: 2026-12-06
---

# Borrow the message

`imap_message_append` borrows its message (`&[u8]`) and lends it to the literal of the command, where it took a `Vec<u8>` to move in. A caller keeping its message no longer clones it to append: `ImapClient::append` and its async twin pass their slice on without `to_vec` (src/client.rs), and the io-pim backend hands APPEND the bytes of the params, which borrow them since io-pim's change of the same id (src/pim.rs). The codec asked for nothing owned: its `Literal` holds a `Cow`, and the encoder copies the literal into the fragment it yields either way.

With the same change in io-pim and Himalaya, a send with a filed copy holds two copies of the message through its upload, the caller's and the encoder's, where `coroutine-v2` held five (six while the command was being encoded).

Breaking: `imap_message_append` takes `&[u8]`. A caller that gave its `Vec` away now holds it through the upload; none exists in the family.

Capabilities moved: coroutines ("A literal is written uncopied" modified: the buffered APPEND borrows, its peak scenario lends the message), pim-backend ("An io-pim backend" modified: no copy made by the backend).

Verified by tests/append_peak.rs, its caller now keeping the message it lends: on the previous code that caller had to clone it, and the test failed with a peak of 16777384 octets for a message of 8388608. Each suite passes with all features and with the default ones.

Left out, for the owner to rule on: the copy the encoder makes. Removing it takes a buffered APPEND writing the borrowed message itself after the command line the streamed APPEND builds (`header_split`), which changes the behaviour around a mailbox name sent as a literal and around a completion read in place of the continuation request.

Left open: the re-lock on io-pim, once its change is pushed. Until then the tree builds only with a path override to it.
