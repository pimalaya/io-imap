---
cairn: log
change: capability-notes-cut
landed: 2026-12-20
---

# Capability notes cut

Cut the notes of `ImapPimConfig::CAPABILITIES` to 50 characters, naming no application and no RFC: the substring search (`SUBSTRING`, now also the envelope search note), the `PERMANENTFLAGS` keyword, the instant and Message-ID search, the sender sort, the relevance sort, the mailbox deletion, the vacation, the removal and the trash. The meaning is kept, the RFC references stay in the rustdoc. Capability moved: pim.
