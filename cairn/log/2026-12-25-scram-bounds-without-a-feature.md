---
cairn: log
change: scram-bounds-without-a-feature
landed: 2026-12-25
---

# SCRAM bounds without a feature

The `scram` feature added a `scram` field to option structs callers build, so a crate enabling it elsewhere in a build broke a literal naming every field. The two bounds are now plain fields, always there, without effect in a build without `scram`.

The test holding a session in a catalogue is gone with it: its module answering for the host was a fake, which the two-level rule bans (io-free, family-two-level-tests, ruling 11). The slot stays, unproven here until an application serves it.

Capability touched: coroutines, server-session.
