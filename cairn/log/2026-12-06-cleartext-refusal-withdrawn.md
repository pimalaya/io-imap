---
cairn: log
change: pre-merge-review
landed: 2026-12-06
---

# Cleartext refusal withdrawn

The owner withdrew, the same day it landed, the refusal pre-merge-review added to the session: a user who writes `imap://` without STARTTLS chose cleartext, and the library does what the configuration says, as on master. `imap_session_start` sends the LOGIN command and the PLAIN, LOGIN, OAUTHBEARER and XOAUTH2 mechanisms over plain TCP again, whatever the options.

Removed: `ImapSessionOpenError::CleartextAuth`, `ImapSessionOpenOptions::allow_cleartext_auth`, the check in `imap_session_start` with its protected-transport logic, the tests `session::tests::plain_over_cleartext_is_refused_and_allowed_on_demand`, `every_mechanism_disclosing_a_credential_is_refused_over_cleartext` and `a_protected_transport_carries_plain_without_asking`, the opt-ins of the session tests, tests/pim.rs and the live helper of tests/common.rs, and the CHANGELOG entry. Neither variant nor option reached a release.

Capabilities moved: coroutines ("Cleartext credentials" removed).

io-managesieve keeps its own refusal, which predates this migration and follows RFC 5804 section 5.
