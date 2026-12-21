---
cairn: log
change: pim-envelope-public
landed: 2026-12-20
---

# The envelope of a FETCH row made public

Made the binding's envelope of a `FETCH` row public as `pim::imap_pim_envelope`, so that Himalaya's raw `imap` commands print their own `FETCH` through the one conversion the envelope listing and search use, in place of a copy of their own (owner ruling 2026-12-20). Compared line by line with Himalaya v3's copy (git 7f046588, src/imap/backend.rs), one difference was fixed here: of a flag the `FLAGS` spell twice (`\Seen` and `$seen`, a keyword in two cases), v3 kept the last spelling and the binding the first; it now keeps the last. The header strings still decode through mime-rs's `decode_text`, which trims their ends and reads malformed encoded words otherwise than v3 did, left to a mime-rs change (owner ruling 2026-12-15). Himalaya's tests of its copy (the encoded words, the group markers, the Dovecot `BODYSTRUCTURE` rows) moved here as tests of `imap_pim_envelope`. Capability moved: pim-backend.
