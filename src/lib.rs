#![no_std]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! # io-imap
//!
//! I/O-free IMAP client coroutines and server session built on
//! [imap-codec](https://docs.rs/imap-codec): every command exchange is an
//! `async fn` asking its host for reads, writes and random octets instead of
//! performing I/O itself, on the [io-free](io_free) core, so the
//! application's catalogue owns the sockets and runs the coroutine.
//! imap-codec is re-exported as [`codec`], with imap-types as [`types`],
//! so consumers encode and decode with the exact same codec version.
//!
//! The crate is no_std whatever the features, and builds no host: the
//! `client` feature (on by default) gates the coroutines and the commands
//! an application runs on its io-free catalogue ([`client`]); the `server`
//! feature adds the I/O-free server side: the `server` module holds a
//! session framing, checking and answering what a client sends, the
//! mailbox store left to the caller; the `pim` feature binds the client
//! to io-pim's contract ([`pim`]). The types and the codec re-exports are
//! always compiled.
//!
//! ## Layout: one module per RFC
//!
//! Like io-http and io-oauth, the source tree mirrors the specs:
//! [`rfc3501`] (IMAP4rev1 commands), [`rfc2177`] (IDLE), [`rfc2971`]
//! (ID), [`rfc3691`] (UNSELECT), [`rfc4315`] (UIDPLUS), [`rfc5161`]
//! (ENABLE), [`rfc5256`] (SORT and THREAD), [`rfc6851`] (MOVE),
//! [`rfc7628`] (OAUTHBEARER) and `rfc7677` (SCRAM-SHA-256, behind the
//! `scram` feature); the [`sasl`] module holds the RFC-agnostic
//! mechanisms (ANONYMOUS, LOGIN, PLAIN, XOAUTH2). The CONDSTORE and
//! QRESYNC extensions (RFC 7162) have no module of their own: they
//! surface as parameters and response fields of the [`rfc3501`]
//! select, examine and fetch coroutines, and power [`watch`]. Code
//! spanning several RFC modules lives at the crate root: [`send`],
//! [`session`], [`watch`], [`body`], [`client`] and [`coroutine`].
//!
//! Public functions follow the Imap-Target-Verb naming scheme in snake
//! case (`imap_mailbox_create`, `imap_message_fetch_stream`), their
//! types in camel case with Options, Error and Output companions
//! (`ImapMessageFetchError`).
//!
//! ## The coroutine contract
//!
//! The crate runs on [io-free](io_free): every client coroutine is an
//! `async fn` taking an [`Io`](io_free::io::Io) token and the
//! [`Handle`](io_free::buffer::Handle) of the stream it runs on, and
//! asking its host requests instead of performing I/O: network reads and
//! writes ([io-net](io_net)), and random bytes ([io-random](io_random)),
//! which the tag of each command is drawn from, and a SCRAM client nonce
//! left empty; the mailbox watch also asks the host's clock
//! ([io-time](io_time)). The [`coroutine::ImapIo`] and
//! [`coroutine::ImapSessionIo`] bounds name what they ask, so they run
//! over the [`coroutine::Imap`] vocabulary or over any application
//! vocabulary holding those requests: one host answers IMAP and the
//! application's other protocols in one match.
//!
//! Coroutines never draw random bytes themselves, which keeps the core
//! free of std, and keep no state between commands; only raw commands
//! carry the tags their caller wrote. The bytes a host reads stay in its
//! read buffer, lent to the coroutines: an exchange consumes the
//! responses of its own command, and the bytes past them reach the next
//! one on the stream.
//!
//! ## The command exchange
//!
//! Every command goes through one exchange, [`send::imap_send`]: it
//! draws its tag, serialises the command through imap-codec (a
//! synchronising literal waiting for the server's continuation request,
//! each literal written as a request of its own, uncopied), then collects
//! the response: data and untagged status lines accumulate, the tagged
//! completion of its own command, a BYE or a continuation request ends
//! it, and undecodable untagged lines and the tagged completions of other
//! commands are skipped. A FETCH line that does not decode is split into
//! its items by a scanner of its own, each decoded alone: the items that
//! decode join the data, and the others are named in a
//! [`send::ImapFetchPartial`]. What accumulates is bounded by
//! [`send::ImapSendBudget`], tight for the commands sent before
//! authentication. It returns [`send::ImapSendOutput`], or fails with
//! [`send::ImapSendError`]. A command returning data hands it back in a
//! [`send::ImapCommandOutput`], beside the alerts, the skipped lines and
//! the FETCH lines recovered in part of its response. Messages without a
//! tag of their own (SASL continuations, IDLE DONE) go through
//! [`send::imap_send_message`] with the tag of the command they continue,
//! and [`send::imap_receive`] reads the response of a command whose bytes
//! were written apart (the streamed APPEND).
//!
//! A command with no failure of its own fails with
//! [`send::ImapCommandError`], which names the command and holds how it
//! failed, a [`send::ImapCommandFailure`]: a NO or BAD, a BYE, a missing
//! completion, or the exchange. A command with a failure of its own
//! declares an error holding that one in a `Command` variant.
//!
//! ## Authentication
//!
//! Each SASL mechanism is its own coroutine supporting both the non-IR
//! and SASL-IR (RFC 4959) flows, over one AUTHENTICATE exchange shared by
//! all. Every auth and login coroutine offers an optional auto_id
//! chaining an RFC 2971 ID round-trip right after authentication,
//! required by providers such as mail.qq.com and Fastmail. Secrets ride
//! in imap-types `Secret` wrappers, whose `Debug` redacts in release
//! builds only, so this crate formats none: it logs the commands carrying
//! credentials by name, and the requests of its vocabulary have no
//! `Debug`. A host logging the bytes it writes logs the credentials.
//!
//! Which flow to use is decided by [`session`], not by any client: it
//! follows the advertised `SASL-IR` capability unless
//! [`session::ImapSessionOpenOptions::sasl_ir`] overrides it for a
//! server advertising it falsely (Coremail).
//!
//! ## Opening a session
//!
//! [`session::imap_session_open`] covers everything between an address
//! and an authenticated session: the connection, the optional STARTTLS
//! upgrade, the greeting, PREAUTH detection, the SASL-IR policy and the
//! SASL exchange. It asks transport requests (connect this socket,
//! upgrade that one) alongside the usual random, read and write requests, so
//! a host on any runtime answers them with its own sockets and inherits
//! the ordering and the provider quirks. It runs
//! [`session::imap_session_connect`], then [`session::imap_session_start`]
//! on the handle the connection gave, for a host that closes that handle
//! when the start fails.
//!
//! ## Watching a mailbox
//!
//! [`watch::imap_mailbox_watch`] chains ENABLE QRESYNC, EXAMINE
//! (CONDSTORE), a FETCH baseline, then an IDLE wake loop with EXAMINE
//! (QRESYNC) delta pulls, emitting UID-keyed added, changed and removed
//! changes as io-free events, each mapped by its caller to the event it
//! declares (io-pim's watch maps them to its own). Against a server
//! without QRESYNC, or whose
//! ENABLED does not list it, it re-reads the whole mailbox on each wake
//! and diffs the same baseline locally, so the events are the same and
//! only the cost differs. The connection is dedicated; the host ends the
//! watch by interrupting its pending read or sleep. A watch keeps what it
//! knows of the mailbox in a state its caller lends it, and a new watch
//! lent that state emits what changed during an outage.
//!
//! ## The commands
//!
//! The crate ships no client. An application declares its catalogue with
//! io-free's `app!`, a net module and a random module among its modules,
//! and runs the commands of the extension traits of [`client`] on it,
//! blocking or as `Send` futures: [`client::ImapRun`] opens a session and
//! runs its commands, [`client::ImapBodyRun`] streams message bodies
//! through the catalogue's [`body`] module, and
//! [`client::ImapWatchRun`] watches a mailbox, its events
//! ([`watch::ImapMailboxWatchEvent`]) handed to the catalogue's events
//! module.
//!
//! An [`client::ImapSession`] passes from command to command: the stream
//! the session opened, and whether a command lost it, after which every
//! command is refused unwritten. A run dropped mid-command (an async
//! timeout) leaves the stream out of step, which the next command meets
//! as a lost connection.
//!
//! ## Conventions
//!
//! The conventions every Pimalaya repository shares (the sans-I/O
//! coroutine approach, no_std, module and error rules) are described
//! in the [Pimalaya ARCHITECTURE](https://github.com/pimalaya/.github/blob/master/ARCHITECTURE.md)
//! and [GUIDELINES](https://github.com/pimalaya/.github/blob/master/GUIDELINES.md);
//! the Imap-Target-Verb naming above is the org-wide canon, and the
//! [`codec`] / [`types`] root re-exports are its blessed exception for
//! foreign crates the API is built on.
//! Coroutines log through the log crate at two levels: debug carries a
//! short human-readable phrase at state changes, and a trace directly
//! below dumps the data when there is any. Complete runnable programs
//! live in the examples folder, one per layer.

extern crate alloc;

#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod body;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod client;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod coroutine;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod mailboxes;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod messages;
#[cfg(feature = "pim")]
#[cfg_attr(docsrs, doc(cfg(feature = "pim")))]
pub mod pim;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc2177;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc2971;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc3501;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc3691;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc4315;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc5161;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc5256;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc6851;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod rfc7628;
#[cfg(feature = "scram")]
#[cfg_attr(docsrs, doc(cfg(feature = "scram")))]
pub mod rfc7677;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod sasl;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod send;
#[cfg(feature = "server")]
#[cfg_attr(docsrs, doc(cfg(feature = "server")))]
pub mod server;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod session;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod watch;

/// The imap-codec crate this version of io-imap builds on, re-exported
/// so consumers encode and decode with the exact same codec version.
///
/// imap-codec and imap-types are pre-releases whose alphas can break one
/// another: name their types through [`codec`] and [`types`] only, and
/// keep a lock file.
pub use imap_codec as codec;

/// The imap-types crate matching [`codec`], re-exported for the same
/// version-lock reason.
///
/// Coroutine inputs and outputs are made of these types.
pub use imap_codec::imap_types as types;

/// Tests whether a capability list advertises a given capability, written as a
/// [`matches!`]-style variant pattern without the `Capability::` prefix.
///
/// Matches by variant, so payload-carrying capabilities are checked with a
/// wildcard: `has_imap_capability!(caps, Sort(_))` is true for both bare `SORT`
/// and `SORT=DISPLAY`.
///
/// ```
/// use io_imap::has_imap_capability;
/// use io_imap::types::response::Capability;
///
/// let caps = [Capability::Move, Capability::Sort(None)];
/// assert!(has_imap_capability!(caps, Sort(_)));
/// assert!(has_imap_capability!(caps, Move));
/// assert!(!has_imap_capability!(caps, Idle));
/// ```
#[macro_export]
macro_rules! has_imap_capability {
    ($caps:expr, $($variant:tt)+) => {
        $caps
            .iter()
            .any(|capability| matches!(capability, $crate::types::response::Capability::$($variant)+))
    };
}

#[cfg(all(test, feature = "client"))]
mod tests;
