---
cairn: log
change: a-delta-read-in-part-states-no-checkpoint
landed: 2026-12-26
---

# A delta read in part states no checkpoint

A delta of the sync binding read the `SELECT` lines that decode and dropped the others, its checkpoint past them all: a message whose `FLAGS` did not decode was listed with none, so a store cleared its flags, and one skipped whole was never listed again. The other listing commands fail on such a line, as the spec said of every one.

A delta does not fail: a flag that is no atom, which a server may keep for years, would stop its mailbox for good. It does what the mailbox watch does of a QRESYNC reply (mailbox-watch, "An incomplete listing removes nothing"): what it read lands, the message read in part is left out, and no checkpoint is stated. A skipped line telling of no message (`FLAGS`, an unknown response) holds nothing back, else a mailbox with one odd keyword would list from the same checkpoint for ever.

`a_delta_read_in_part_gives_no_checkpoint` failed on the code before.

Capability moved: pim-backend.
