---
cairn: log
change: pre-merge-review
landed: 2026-12-06
---

# Pre-merge review

The fixes the coherence review of 2026-12-06 asked of io-imap before `coroutine-v2` is squashed into master. Every error is written by hand and thiserror is gone; each `Display` says its own level once and a wrapped error is reached through `source()` only, the `Net` variants no longer repeating the network error's own words (`IMAP command failed` at the exchange). `ImapClientStd` refuses every command after a lost connection with the new `ImapClientError::ConnectionLost`, the streamed bodies and the watch included, since a command failing at its read deadline left its late untagged data to the next command's result; both trait docs ask the same of every `run`. The session refuses the LOGIN command and the PLAIN, LOGIN, OAUTHBEARER and XOAUTH2 mechanisms over plain TCP not upgraded by STARTTLS with `ImapSessionOpenError::CleartextAuth`, unless `ImapSessionOpenOptions::allow_cleartext_auth` is set, as io-managesieve does. `ImapClientStd::watch_mailbox` is now `mailbox_watch`.

io-proxy is pinned on `coroutine-v2`, and the family entries of both lockfiles are re-locked to their pushed heads. CONTRIBUTING.md, the message-fetch and message-sort specs and two test docs no longer name removed features, structs or "master". The CHANGELOG `[Unreleased]` section is folded into final-state entries.

Not done: the MSRV ruling (1.92), refused by the session's permission layer and left to the controller; LOGIN still sent to a server advertising LOGINDISABLED when cleartext is allowed.

Capabilities moved: coroutines ("Each error message says its own level" and "Cleartext credentials" added), std-client ("The client error tells a lost connection" modified, "The std client refuses commands after a lost connection" added, the watch requirement naming `mailbox_watch`), message-fetch and message-sort (the coroutine names).

Verified: `send::tests::a_failure_chain_says_each_level_once`, `client::tests::a_late_response_answers_no_later_command`, `session::tests::plain_over_cleartext_is_refused_and_allowed_on_demand` and `every_mechanism_disclosing_a_credential_is_refused_over_cleartext` added, each failing on the code before this change; `session::tests::a_protected_transport_carries_plain_without_asking` added; every test kept.
