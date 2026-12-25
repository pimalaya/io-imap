---
cairn: log
change: the-host-ends-a-server-session
landed: 2026-12-25
---

# The host ends a server session

Pimalaya Server moved its IMAP onto the session, the first host on tokio. Answering credentials with a `bool`, it had to drop the run and write its BYE by hand for a lockout or a connection cap, and it could not say that it was unable to check them. The answer is now `ImapServerVerdict`.

- `No` and `Bye` carry what the host writes, codes included. A BYE stands alone, the command left uncompleted, as the server wrote it before.
- What the host decides has its slot, `ImapServerHost`: no other crate could have added it. A host reacting to its own events while the session reads keeps pumping by hand, a catalogue taking no outside event.
- Left as they are: `ImapServerIdleDone` not asked when IDLE ends on another line than DONE, and the command buffer keeping the size of its largest APPEND.

Capability touched: server-session.
