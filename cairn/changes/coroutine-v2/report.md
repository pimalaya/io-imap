---
cairn: change
id: coroutine-v2
part: report
---

# Report, 2026-12-05

## Outcome

The port runs end to end, live included; the send-and-file path of Himalaya stopped on a stop criterion and was dropped by the owner (ruling A).

- io-imap (`coroutine-v2`, none of it on master): every client coroutine on io-free, the std client on pimalaya-stream's `NetHost`, the `pim` feature with `ImapPimBackend`. 519 tests pass with all features; clippy, rustdoc with broken links denied and every feature build clean; the no_std trees hold. CI run 47557643408, on the owner's word to push, ran the live suites green: Fastmail 1, Stalwart 2, Gmail 4, Outlook 3.
- Himalaya (`coroutine-v2`, 0ae0c600, change imap-on-io-free): the IMAP adapter on the new client in 22 added and 13 deleted lines. Its 900 tests pass as on f677c382, and the old and new binaries, run on fresh users of a local Dovecot 2.4 and a local Stalwart 0.16 through 57 commands (unified and `imap` ones, refusals and a wrong password among them), printed the same `--json` and exit codes, but for the `uidValidity` each server assigns and the key order of `imap id`, a `HashMap` already shuffled from run to run on f677c382.

## Stop criteria

| Criterion | Threshold | Measured | |
|---|---|---|---|
| A test of master dropped without a reason in tasks.md | none | 14 of 457 removed or renamed, each with its reason | pass |
| Himalaya's suite, `--json` and error codes differ from f677c382 | none differ | none differ (suite, 57 commands on two servers) | pass |
| Himalaya adds more lines than it deletes for send and file | report | none can be deleted, read before writing (tasks.md of imap-on-io-free) | **tripped**, dropped (ruling A) |
| io-imap client code over master, `pim` apart | +15 % | 17,839 to 14,883 lines, −16.6 % | pass |

## Lines

Client code (src without the server, `pim.rs` and the test modules): 17,839 on master, 14,883 now; its unit tests 10,768 to 8,086.

| Area | Code | Whole files |
|---|---|---|
| B, core | 6,962 → 5,068 | 10,798 → 7,805 |
| C1, mailbox commands | 2,352 → 1,685 | 4,129 → 2,516 |
| C2, message commands | 2,865 → 2,329 | 5,378 → 3,828 |
| C3, streams and RAW | 1,702 → 1,714 | 2,872 → 2,701 |
| C4, IDLE | 476 → 515 | 766 → 1,079 |
| C5, watch | 995 → 929 | 1,708 → 1,877 |
| D, std client and lib | 2,130 → 2,283 | 2,454 → 2,658 |
| E, pim | 0 → 384 | tests/pim.rs 555 |

Whole repository against master: 93 files, +16,064 / −20,238; src without `pim.rs` +12,881 / −18,513; tests, examples and fuzz +2,374 / −1,688.

## Tests

Kept under their names but 14, listed in tasks.md: five removed with what they tested (`MissingTag` and `InvalidTag`, the `Debug` of a write), nine renamed or moved (STARTTLS refusing an injection itself, functions failing before writing instead of constructors, the shared AUTHENTICATE exchange, IDLE ending on the host's interruption). 78 added, among them a regression test for each defect the fresh review found, each failing on the code before its fix.

## Findings

- The fresh review (six agents, one per area) found seven defects, fixed: a stale `+` or completion read before a command answered it, STARTTLS taking an OK read with the greeting, SASL LOGIN accepting an OK before the password, no read deadline in the std client, `is_connection_lost` missing errors that leave the stream mid-response, the watch panicking on a huge `idle_timeout` and spinning on a zero `shutdown_poll`, LOGOUT failing on a BYE after its completion or a failure after its BYE. Six more are left for the owner in tasks.md.
- Himalaya needed `ImapRaw::new`, gone with the port, to refuse a malformed `imap raw` before connecting: `imap_raw_tags` restores it (53fa58d).
- Send and file through io-pim stopped on three facts read in the sources: one `NetHost`, so one TLS and one proxy, serves every backend of a host, and the copy would leave with the `smtp` block's (a CA trusted or a proxy set on the `imap` block only would be ignored); a second IMAP session per send beside the storage one; and no line of Himalaya's own copy path can go while its other stores need it.
- Rootless Docker cannot publish port 143: tests/stalwart.sh ran from a copy on port 14300.

## Left

- The next io-pim round: a host serving several backends, each with its own network settings, before any multi-protocol send goes through the catalogue.
- Himalaya: its change imap-on-io-free to fold and log, its live run on the owner's word; its branch is not pushed.
- The six review findings left for the owner (tasks.md), and `--no-default-features` rustdoc failing on links to gated modules, as on master.
- Merging `coroutine-v2` waits on io-free, io-pim and pimalaya-stream releases: io-imap takes them by git pins.
