---
cairn: log
change: two-level-tests
landed: 2026-12-14
---

# Two-level tests

The tests now stand on two levels (family ruling of 2026-12-14, GUIDELINES tests-002): unit tests in the `mod tests` of src/, driven by hand through the crate driver `Hand` (src/tests.rs), and integration tests in tests/ against Stalwart and the test accounts. Ruling 10 settled question 6: the hand-driven tests of public coroutines stay in tests/ on the shared drivers (`Scripted`, `Host`, the stream driver), which gained `Step::Unavailable`.

Production code changed without changing behaviour: the body of `ImapRun::imap_session_open` became the crate coroutine `imap_client_session_open`, the literal length check of the streamed APPEND `imap_append_literal_len`, the flag check of the io-pim addition `imap_pim_message_input`, and the kept-session policy of the io-pim backend the pure `imap_pim_session_fate`, which `imap_pim_session_open`, `imap_pim_close` and `imap_pim_message_add` follow. Nothing public changed, so no CHANGELOG entry.

Gone: tests/pim.rs whole (a loopback IMAP server on a socket and the tcp, pass and random host modules of its catalogue), the `blocking` catalogue and the body, time and watch modules of tests/scripted/, `replies`, `unread` and `new_buffers`, and the dev-dependencies io-pim and io-process. Tests per binary, all features, before then after: lib 34 to 78, client 30 to 1, pim 14 to 0, rfc3501 121 to 108, extensions 69 to 63, session 15 to 13, messages 100 to 102, replies 29, failures 3, auth 47, server 25, watch 43, append_peak 1, doc 50; ignored live tests fastmail 1 to 3, stalwart 2 to 7. Default features: lib 34 to 66, the rest alike, pim and server 0, stalwart 6. The 19 tests deleted and the 43 moved into src/ are named with their covers in the change's tasks.md.

Written, CI only, never run locally: on Stalwart the LOGIN command, AUTHENTICATE LOGIN and PLAIN with and without the initial response, a refused password, a watch resumed from its state and the io-pim backend (the CI job runs `--features pim`); on Fastmail the client layer over PLAIN and the resumed watch.

Left for the owner, the change staying active: the test seam of src/rfc5256/sort.rs (question 2), tests/client.rs `a_command_future_is_send` and the scripted net and random modules it runs on (question 4), STARTTLS and SCRAM-SHA-256 live (question 6). An IDLE watch live is left too: io-net-std interrupts a pending read only through its deadline. Capabilities moved: testing.
