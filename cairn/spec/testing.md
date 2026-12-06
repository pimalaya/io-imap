---
cairn: spec
capability: testing
---

# Testing

## Requirements

### Requirement: The scripted host

The scripted host of src/coroutine/script.rs SHALL take the shape io-smtp's and io-managesieve's take: the steps `Write`, `Read`, `ReadForever`, `Connect`, `ConnectWith`, `TlsUpgrade` and `Fail`; `script` returning the output of a coroutine, `run` returning it with the bytes left unread and the tags given, and `Scripted`, running coroutines one after the other over one read buffer and one tag count, which a test implements the client traits on. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes.
