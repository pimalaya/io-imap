---
cairn: log
change: coroutine-v2
landed: 2026-12-05
---

# io-imap on io-free, and an io-pim backend

Ruled by the owner on 2026-12-05 (full port, io-free's glossary, the server keeping its own model, per-session selection deferred), landed on the `coroutine-v2` branch, master untouched.

Every client coroutine is now an `async fn(io, handle, ..)` over a vocabulary (`coroutine::Imap`, bounds `ImapIo` and `ImapSessionIo`), asking network reads and writes and a typed tag (`ImapTagNext`) of its host instead of being resumed with a `Fragmentizer`. Responses are framed in the host's read buffer: bytes past a completion stay there for the next command, which takes the untagged ones among them and skips a completion or a continuation request read before its line was written. STARTTLS refuses an injection itself. IDLE comes in steps and ends on the host's interruption; the watch borrows its state and tells its opening through a request. The std client runs on pimalaya-stream's `NetHost`, with a read timeout of 60 s by default; `new(stream)`, `set_stream` and io-imap's TLS features are gone. The `pim` feature adds `ImapPimBackend`, serving `mail.message.add`. `rfc3501::raw::imap_raw_tags` checks a raw batch without I/O, the check Himalaya made with `ImapRaw::new`.

Capabilities moved: coroutines (added "Coroutines on io-free", "STARTTLS refuses an injection itself", "A response is bounded by the budget", "STARTTLS needs a host name"; modified "Command tags come from the caller", "Bytes read past a completion stay with the connection", "A literal is written uncopied", "An error carries the first octets of a response", "The bare core is no_std", "The raw passthrough returns the responses as received", "A SCRAM exchange needs a client nonce", "A LOGOUT ends on its completion, not on its BYE"; removed "A write shows its length only"), std-client (added "The std client bounds its reads"; modified "The client error tells a lost connection", "The watch stream tells when its mailbox is open"; removed "The blocking client flushes what it writes", "A stream swap starts a new fragmentizer"), mailbox-watch ("IDLE reads what it is resumed with" became "IDLE hands over what each read completes"; modified "Data read while an IDLE ends is an event", "A watch tells when its mailbox is open"), pim-backend (new, "An io-pim backend").

Verified: `cargo test --all-features` 519 passed; clippy on all targets, rustdoc with broken links denied (all features, as docs.rs builds), the builds bare, `client`, `server`, `std`, `scram`, `pim` and their pairs clean, the bare, `client,server`, `scram` and `pim` trees without std; fuzz targets 2 × 20 s each without a crash. 14 tests of master removed or renamed, each in tasks.md. Live: CI run 47557643408 on the owner's word, Fastmail, Stalwart, Gmail and Outlook green. Himalaya's IMAP adapter follows (its change imap-on-io-free), the send-and-file path left out by the owner's ruling A; see report.md.
