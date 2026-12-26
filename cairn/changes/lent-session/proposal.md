---
cairn: change
id: lent-session
status: landed
created: 2026-12-05
---

# The pim backend adds on a lent session

## Why

An application is one io-free host (io-pim cairn/changes/backends-with-their-own-network, owner rulings of 2026-12-05): its own IMAP commands and the catalogue's backends share its network. A send filing its copy through `ImapPimBackend` opened a second session beside the application's, a second login per send; the owner ruled for one session.

## What

`ImapPimBackend::with_session(config, handle)`: the backend adds on the application's session, sends no `NOOP` on it and leaves it open when closed; a lent session failing other than by a refusal is dropped without being closed, the next addition opening the backend's own from `config`.
