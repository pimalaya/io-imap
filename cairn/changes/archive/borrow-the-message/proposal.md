---
cairn: change
id: borrow-the-message
status: landed
created: 2026-12-06
---

# Borrow the message

## Why

Sending a message with a filed copy held about five copies of it on `coroutine-v2` (a 25 MB mail held about 125 MB), against two on master. Two of them were made here, for one reason: `imap_message_append` took its message by value (`Vec<u8>`), to move it into the literal of the command. A caller keeping its message had to clone it first: `ImapClient::append`, handed `&[u8]`, called `to_vec` (src/client.rs), and the io-pim backend, handed `&PimMailMessageAddParams`, cloned the message of the params (src/pim.rs). The clone lived until the command was encoded, beside the copy the encoder makes.

The codec asks for no owned bytes: its `Literal` holds a `Cow`, and the encoder copies the literal into the fragment it yields whatever the literal holds. Nothing in an APPEND changes the message.

## Owner ruling, 2026-12-06

Accepted on a prototype over the four repositories (io-pim, io-imap, io-smtp, Himalaya): borrow, since nothing on the path mutates or owns the bytes. io-pim's change of the same id makes the params of `mail.message.add` borrow the message.

## What

1. `imap_message_append` takes `message: &[u8]` and lends it to the literal.
2. `ImapClient::append` and `ImapClientAsync::append` keep their signature and pass the slice on, without `to_vec`.
3. The io-pim backend hands APPEND the bytes of the params, which borrow them since io-pim's change.

## Breaking

`imap_message_append` takes `&[u8]` in place of `Vec<u8>`: a caller owning its message lends it. One that gave its `Vec` away to see it freed once encoded now holds it through the upload; no such caller exists in the family.

## Left out

The copy the encoder makes stays, as on master: one whole copy of the message beside the caller's through the upload. Removing it would take a buffered APPEND that writes the borrowed message itself, after the command line the streamed APPEND already builds, which changes what happens around a mailbox name sent as a literal and a completion read in place of the continuation request. A change of its own, for the owner to rule on.
