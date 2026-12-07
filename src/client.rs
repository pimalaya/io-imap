//! # IMAP client
//!
//! The client traits [`ImapClient`] and [`ImapClientAsync`]: implement one
//! `run` pumping a coroutine on your transport, inherit every command.
//!
//! [`ImapClientStd`] (`std`) implements them on pimalaya-stream's `NetHost`.
//! Its [`connect`] owns no protocol logic: the order, the scheme table and
//! the SASL dispatch live in [`imap_session_open`], the checks every runtime
//! shares in [`prepare`] (`connect`), so a runtime only pumps.
//!
//! The client keeps no session state: callers retain what they need
//! (capabilities, selected mailbox).
//!
//! [`imap_session_open`]: crate::session::imap_session_open
//! [`ImapClientStd`]: crate::client::std::ImapClientStd
//! [`connect`]: crate::client::std::ImapClientStd::connect
//! [`prepare`]: crate::client::connect::ImapClientConnectOptions::prepare

#[cfg(feature = "connect")]
#[cfg_attr(docsrs, doc(cfg(feature = "connect")))]
pub mod connect;
pub mod error;
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub mod std;

use core::{
    future::Future,
    num::{NonZeroU32, NonZeroU64},
};

use alloc::{borrow::Cow, collections::BTreeMap, vec, vec::Vec};

use imap_codec::imap_types::{
    command::SelectParameter,
    core::Vec1,
    extensions::{
        enable::CapabilityEnable,
        sort::SortCriterion,
        thread::{Thread, ThreadingAlgorithm},
    },
    fetch::{MacroOrMessageDataItemNames, MessageDataItem},
    flag::{Flag, StoreType},
    mailbox::{ListMailbox, Mailbox},
    response::Capability,
    search::SearchKey,
    sequence::SequenceSet,
    status::{StatusDataItem, StatusDataItemName},
};
use io_free::{io::Io, net::Handle};
use io_sasl::mechanism::Sasl;
use secrecy::{ExposeSecret, SecretString};

use crate::{
    client::error::ImapClientError,
    coroutine::*,
    rfc2971::id::*,
    rfc3501::{
        append::*, authenticate::*, capability::*, check::*, close::*, copy::*, create::*,
        delete::*, examine::*, expunge::*, fetch::*, greeting::*, list::*, login::*, logout::*,
        lsub::*, noop::*, raw::*, rename::*, search::*, select::*, starttls::*, status::*,
        store::*, subscribe::*, unsubscribe::*, updates::*,
    },
    rfc3691::unselect::*,
    rfc4315::expunge_uid::*,
    rfc5161::enable::*,
    rfc5256::{sort::*, thread::*},
    rfc6851::r#move::*,
    send::ImapCommandOutput,
};

/// The vocabulary token every client command runs with.
pub const IO: Io<Imap> = Io::new();

/// The handle a client runs its commands on by default, the first one a
/// host gives.
pub const HANDLE: Handle = Handle(0);

/// Emits the [`ImapClient`] and [`ImapClientAsync`] command surfaces
/// from a single list of delegations.
///
/// Both traits carry the same forty-odd one-line bodies, differing only
/// in whether they hand back a value or a future. Writing them twice is
/// how two implementations of one thing drift apart, so the list is
/// written once and expanded twice.
///
/// The invocation opens with `|handle|`, the name its command expressions
/// give the stream they run on: each generated body binds it to
/// `self.handle()` first, hygiene keeping the expressions from naming
/// `self` themselves.
macro_rules! imap_client_commands {
    (
        |$h:ident|
        $(
            $(#[$meta:meta])*
            fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty {
                $coroutine:expr
            }
        )*
    ) => {
        /// Blocking IMAP command surface: implement [`run`] and inherit
        /// every command.
        ///
        /// [`ImapClientStd`] implements it over pimalaya-stream's
        /// `NetHost`; a caller whose transport is its own (a JNI upcall
        /// bridge, a pre-authenticated proxy socket, an in-memory test
        /// double) implements the same one method and gets the rest.
        ///
        /// The commands are coroutines over the [`Imap`] vocabulary on the
        /// stream [`handle`] names, [`HANDLE`] by default. The coroutines
        /// asking more than it holds (the mailbox watch, the streamed
        /// APPEND and FETCHes) are the ones implementations are expected
        /// to wire differently, so they are not defaulted here:
        /// [`ImapClientStd`] has them as methods of its own.
        ///
        /// [`run`] takes any future, as io-free pumps them: a coroutine of
        /// another vocabulary, or a future that is no coroutine at all,
        /// compiles and panics at its first resume. The commands below run
        /// over [`Imap`] only.
        ///
        /// A command failing after its write can leave the rest of its
        /// response on the stream: a late tagged completion is skipped, but
        /// its untagged data would land in the next command's result. An
        /// implementation of [`run`] on its own host must do what
        /// [`ImapClientStd`] does: once a command failed with an error whose
        /// [`is_connection_lost`] is true, refuse every command on that
        /// stream, with [`ImapClientError::ConnectionLost`], until it is
        /// reconnected.
        ///
        /// The trait is not dyn-compatible, because [`run`] is generic.
        ///
        /// [`run`]: Self::run
        /// [`handle`]: Self::handle
        /// [`is_connection_lost`]: ImapClientError::is_connection_lost
        /// [`ImapClientStd`]: crate::client::std::ImapClientStd
        pub trait ImapClient {
            /// Runs a coroutine to completion, answering its tag, read and
            /// write requests against the transport.
            ///
            /// The commands read with no deadline of their own (the IDLE
            /// of a watch asks its own): a host sets its own, as
            /// [`ImapClientStd`] does with the read timeout of its
            /// `NetHost`, or a silent server holds a command for ever.
            ///
            /// [`ImapClientStd`]: crate::client::std::ImapClientStd
            fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, ImapClientError>
            where
                F: Future<Output = Result<T, E>>,
                ImapClientError: From<E>;

            /// The handle the commands run on: [`HANDLE`] unless the
            /// implementation tracks the one its session opened.
            fn handle(&self) -> Handle {
                HANDLE
            }

            $(
                $(#[$meta])*
                fn $name(&mut self, $($arg: $ty),*) -> Result<$out, ImapClientError> {
                    let $h = self.handle();
                    self.run($coroutine)
                }
            )*

            /// `SELECT <mailbox> (QRESYNC ...)`.
            ///
            /// Errors with `QresyncNotSupported` when `capability` lacks
            /// QRESYNC, with `InvalidModSeq` when `highest_mod_seq` is 0.
            /// Needs QRESYNC enabled first, listed in what `enable` returned.
            fn select_qresync(
                &mut self,
                mailbox: Mailbox<'_>,
                uid_validity: NonZeroU32,
                highest_mod_seq: u64,
                capability: &[Capability<'_>],
            ) -> Result<ImapCommandOutput<ImapMailboxSelectData>, ImapClientError> {
                let parameters = qresync_parameters(uid_validity, highest_mod_seq, capability)?;
                self.select(mailbox, ImapMailboxSelectOptions { parameters })
            }
        }

        /// Async IMAP command surface, the [`ImapClient`] twin for
        /// callers whose transport is a future.
        ///
        /// The coroutines know nothing of the runtime: [`run`] answers
        /// their requests with the transport's own futures between two
        /// resumes. The `Send` bounds keep every command spawnable: a plain
        /// `async fn` in a trait cannot promise that the future it returns
        /// is `Send`, so the return types are spelled out as
        /// `impl Future<..> + Send`, with `Send` as a supertrait so
        /// `&mut Self` carries through. [`ImapClient`] carries no such
        /// bound: a blocking call returns a value, and requiring `Send`
        /// there would exclude a client built on a thread-affine handle.
        ///
        /// An implementation of [`run`] refuses every command once one lost
        /// the connection, as [`ImapClient`] says. A [`run`] future dropped
        /// before it completes (a timeout, a `select`) leaves a reply of
        /// its command on the stream, so an implementation must not run the
        /// next command on it: it opens a new stream, or refuses with
        /// io-free's [`RunGuard`], returned as a lost connection.
        ///
        /// [`run`]: Self::run
        /// [`RunGuard`]: io_free::run::RunGuard
        pub trait ImapClientAsync: Send {
            /// Runs a coroutine to completion, answering its tag, read and
            /// write requests against the transport.
            ///
            /// The commands read with no deadline of their own (the IDLE
            /// of a watch asks its own): a host sets its own, as
            /// [`ImapClientStd`] does with the read timeout of its
            /// `NetHost`, or a silent server holds a command for ever.
            ///
            /// [`ImapClientStd`]: crate::client::std::ImapClientStd
            fn run<F, T, E>(
                &mut self,
                coroutine: F,
            ) -> impl Future<Output = Result<T, ImapClientError>> + Send
            where
                F: Future<Output = Result<T, E>> + Send,
                T: Send,
                E: Send,
                ImapClientError: From<E>;

            /// The handle the commands run on: [`HANDLE`] unless the
            /// implementation tracks the one its session opened.
            fn handle(&self) -> Handle {
                HANDLE
            }

            $(
                $(#[$meta])*
                fn $name(
                    &mut self,
                    $($arg: $ty),*
                ) -> impl Future<Output = Result<$out, ImapClientError>> + Send {
                    let $h = self.handle();
                    async move { self.run($coroutine).await }
                }
            )*

            /// `SELECT <mailbox> (QRESYNC ...)`.
            ///
            /// Errors with `QresyncNotSupported` when `capability` lacks
            /// QRESYNC, with `InvalidModSeq` when `highest_mod_seq` is 0.
            /// Needs QRESYNC enabled first, listed in what `enable` returned.
            fn select_qresync(
                &mut self,
                mailbox: Mailbox<'_>,
                uid_validity: NonZeroU32,
                highest_mod_seq: u64,
                capability: &[Capability<'_>],
            ) -> impl Future<
                Output = Result<ImapCommandOutput<ImapMailboxSelectData>, ImapClientError>,
            > + Send {
                let parameters = qresync_parameters(uid_validity, highest_mod_seq, capability);

                async move {
                    let parameters = parameters?;
                    self.select(mailbox, ImapMailboxSelectOptions { parameters })
                        .await
                }
            }
        }
    };
}

imap_client_commands! {
    |handle|

    /// Consumes the greeting and reports the advertised capabilities
    /// along with whether the session opened already authenticated.
    ///
    /// Forces a CAPABILITY round-trip when the greeting carried none.
    fn greeting() -> ImapGreetingOk {
        imap_greeting_get(IO, handle, ImapGreetingGetOptions { ensure_capabilities: true })
    }

    /// `STARTTLS`. The caller still has to upgrade the stream and
    /// refresh the capabilities; [`imap_session_open`] does both.
    ///
    /// Bytes the server sent past its tagged OK fail it with
    /// [`ImapStartTlsError::Injection`]: the upgrade must not happen.
    ///
    /// [`imap_session_open`]: crate::session::imap_session_open
    fn starttls() -> () {
        imap_start_tls(IO, handle)
    }

    /// `LOGIN`. Channel must be TLS-protected.
    fn login(
        user: &str,
        password: &SecretString,
        opts: ImapLoginOptions,
    ) -> Vec<Capability<'static>> {
        imap_login(IO, handle, user, password.expose_secret(), opts)
    }

    /// SASL `AUTHENTICATE` with the mechanism the credentials name:
    /// ANONYMOUS, LOGIN, PLAIN, OAUTHBEARER, XOAUTH2 or SCRAM-SHA-256.
    ///
    /// LOGIN credentials run the SASL mechanism, not the [`login`]
    /// command. SCRAM credentials carry the client nonce, at least 18
    /// bytes of printable ASCII without commas drawn from a cryptographic
    /// source, and the channel binding deciding whether the exchange
    /// announces `SCRAM-SHA-256` or `SCRAM-SHA-256-PLUS`. A mechanism
    /// this crate does not frame fails with
    /// [`ImapAuthenticateError::UnsupportedMechanism`] before anything is
    /// written.
    ///
    /// [`login`]: Self::login
    fn authenticate(
        sasl: Sasl,
        opts: ImapAuthenticateOptions,
    ) -> Vec<Capability<'static>> {
        imap_authenticate(IO, handle, sasl, opts)
    }

    /// `LOGOUT`; ends the session.
    fn logout() -> () {
        imap_logout(IO, handle)
    }

    /// `CAPABILITY`; returns the advertised capabilities.
    fn capability() -> Vec<Capability<'static>> {
        imap_capability_get(IO, handle)
    }

    /// `NOOP`; round-trips to keep the connection alive or poll for
    /// updates, which it returns.
    fn noop() -> ImapCommandOutput<ImapMailboxUpdates> {
        imap_noop(IO, handle)
    }

    /// `ID`. An `opts.parameters` of `None` sends `ID NIL`.
    fn id(opts: ImapServerIdOptions) -> ImapServerIdParameters {
        imap_server_id(IO, handle, opts)
    }

    /// `ENABLE`; returns the capabilities the server confirmed enabling.
    fn enable(
        capabilities: Vec1<CapabilityEnable<'_>>,
    ) -> Option<Vec<CapabilityEnable<'static>>> {
        imap_extension_enable(IO, handle, capabilities)
    }

    /// `LIST`; returns the mailboxes matching `reference` and `pattern`.
    fn list(
        reference: Mailbox<'_>,
        pattern: ListMailbox<'_>,
    ) -> ImapCommandOutput<ImapMailboxListing> {
        imap_mailbox_list(IO, handle, reference, pattern)
    }

    /// `LSUB`; returns the subscribed mailboxes matching `reference` and
    /// `pattern`.
    fn lsub(
        reference: Mailbox<'_>,
        pattern: ListMailbox<'_>,
    ) -> ImapCommandOutput<ImapMailboxListing> {
        imap_mailbox_lsub(IO, handle, reference, pattern)
    }

    /// `STATUS`; returns the requested status items for `mailbox`.
    fn status(
        mailbox: Mailbox<'_>,
        item_names: Cow<'_, [StatusDataItemName]>,
    ) -> ImapCommandOutput<Vec<StatusDataItem>> {
        imap_mailbox_status(IO, handle, mailbox, item_names)
    }

    /// `CREATE`; creates `mailbox`.
    fn create(mailbox: Mailbox<'_>) -> () {
        imap_mailbox_create(IO, handle, mailbox)
    }

    /// `DELETE`; deletes `mailbox`.
    fn delete(mailbox: Mailbox<'_>) -> () {
        imap_mailbox_delete(IO, handle, mailbox)
    }

    /// `RENAME`; renames mailbox `from` to `to`.
    fn rename(from: Mailbox<'_>, to: Mailbox<'_>) -> () {
        imap_mailbox_rename(IO, handle, from, to)
    }

    /// `SUBSCRIBE`; subscribes to `mailbox`.
    fn subscribe(mailbox: Mailbox<'_>) -> () {
        imap_mailbox_subscribe(IO, handle, mailbox)
    }

    /// `UNSUBSCRIBE`; unsubscribes from `mailbox`.
    fn unsubscribe(mailbox: Mailbox<'_>) -> () {
        imap_mailbox_unsubscribe(IO, handle, mailbox)
    }

    /// `SELECT`; opens `mailbox` for read-write and returns its state.
    fn select(
        mailbox: Mailbox<'_>,
        opts: ImapMailboxSelectOptions,
    ) -> ImapCommandOutput<ImapMailboxSelectData> {
        imap_mailbox_select(IO, handle, mailbox, opts)
    }

    /// `EXAMINE`; opens `mailbox` read-only and returns its state.
    fn examine(
        mailbox: Mailbox<'_>,
        opts: ImapMailboxExamineOptions,
    ) -> ImapCommandOutput<ImapMailboxSelectData> {
        imap_mailbox_examine(IO, handle, mailbox, opts)
    }

    /// `CLOSE`; expunges deleted messages and unselects the mailbox.
    fn close() -> () {
        imap_mailbox_close(IO, handle)
    }

    /// `UNSELECT`; unselects the mailbox without expunging.
    fn unselect() -> () {
        imap_mailbox_unselect(IO, handle)
    }

    /// `CHECK`; requests a mailbox checkpoint and returns the updates
    /// the server reports with it.
    fn check() -> ImapCommandOutput<ImapMailboxUpdates> {
        imap_mailbox_check(IO, handle)
    }

    /// `EXPUNGE`; returns the expunged sequence numbers.
    fn expunge() -> ImapCommandOutput<Vec<NonZeroU32>> {
        imap_mailbox_expunge(IO, handle)
    }

    /// `UID EXPUNGE <sequence_set>` (RFC 4315); permanently removes only
    /// the `\Deleted` messages whose UID is in `sequence_set`, leaving
    /// any other `\Deleted` message untouched.
    ///
    /// Requires the server to advertise `UIDPLUS`; returns the expunged
    /// sequence numbers.
    fn uid_expunge(sequence_set: SequenceSet) -> ImapCommandOutput<Vec<NonZeroU32>> {
        imap_message_expunge_uid(IO, handle, sequence_set)
    }

    /// `FETCH`; returns the requested items keyed by message id.
    fn fetch(
        sequence_set: SequenceSet,
        items: MacroOrMessageDataItemNames<'_>,
        opts: ImapMessageFetchOptions,
    ) -> ImapCommandOutput<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>> {
        imap_message_fetch(IO, handle, sequence_set, items, opts)
    }

    /// `SEARCH`; returns the ids matching `criteria`.
    fn search(
        criteria: Vec1<SearchKey<'_>>,
        opts: ImapMessageSearchOptions,
    ) -> ImapCommandOutput<Vec<NonZeroU32>> {
        imap_message_search(IO, handle, criteria, opts)
    }

    /// `STORE` (echo variant); returns the server-reported FETCH echoes.
    fn store(
        sequence_set: SequenceSet,
        kind: StoreType,
        flags: Vec<Flag<'_>>,
        opts: ImapMessageStoreOptions,
    ) -> ImapCommandOutput<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>> {
        imap_message_store(IO, handle, sequence_set, kind, flags, opts)
    }

    /// `COPY`; copies messages to `mailbox` and returns the optional
    /// COPYUID code.
    fn copy(
        sequence_set: SequenceSet,
        mailbox: Mailbox<'_>,
        opts: ImapMessageCopyOptions,
    ) -> Option<ImapCopyUid> {
        imap_message_copy(IO, handle, sequence_set, mailbox, opts)
    }

    /// `MOVE`; moves messages to `mailbox` and returns the optional
    /// COPYUID code.
    fn r#move(
        sequence_set: SequenceSet,
        mailbox: Mailbox<'_>,
        opts: ImapMessageMoveOptions,
    ) -> Option<ImapCopyUid> {
        imap_message_move(IO, handle, sequence_set, mailbox, opts)
    }

    /// `APPEND`; returns the optional EXISTS count and APPENDUID pair.
    ///
    /// Buffered: the whole `message` is held in memory. For large
    /// messages prefer the std client's [`append_stream`].
    ///
    /// [`append_stream`]: crate::client::std::ImapClientStd::append_stream
    fn append(
        mailbox: Mailbox<'_>,
        message: &[u8],
        opts: ImapMessageAppendOptions,
    ) -> ImapMessageAppendOutput {
        imap_message_append(IO, handle, mailbox, message, opts)
    }

    /// `SORT` with a client-side fallback.
    ///
    /// With `opts.fallback == false` this is a plain server SORT; with
    /// `opts.fallback == true` it SEARCHes, FETCHes the sort keys, and
    /// sorts locally. Feed `fallback` from a SORT capability check (the
    /// server SORT requires the extension).
    fn sort(
        sort_criteria: Vec1<SortCriterion>,
        search_criteria: Vec1<SearchKey<'_>>,
        opts: ImapMessageSortOptions,
    ) -> ImapCommandOutput<Vec<NonZeroU32>> {
        imap_message_sort(IO, handle, sort_criteria, search_criteria, opts)
    }

    /// `THREAD`; returns the message threads matching `search_criteria`.
    fn thread(
        algorithm: ThreadingAlgorithm<'_>,
        search_criteria: Vec1<SearchKey<'_>>,
        opts: ImapMessageThreadOptions,
    ) -> ImapCommandOutput<Vec<Thread>> {
        imap_message_thread(IO, handle, algorithm, search_criteria, opts)
    }

    /// Sends one or more caller-tagged command lines byte-for-byte and
    /// returns the server's responses, exact.
    ///
    /// The bytes are written exactly as given (no tag is injected, no
    /// CRLF is trimmed or appended), so callers must tag every command
    /// and separate them with CRLF. The responses, one entry each with
    /// its CRLF and literals, run up to and including the tagged
    /// completion of every command, which may arrive out of order.
    fn raw(command: &[u8]) -> Vec<Vec<u8>> {
        imap_raw(IO, handle, command.to_vec(), ImapRawOptions::default())
    }
}

/// Validates a QRESYNC SELECT against the advertised capabilities,
/// shared by both traits' `select_qresync`.
fn qresync_parameters(
    uid_validity: NonZeroU32,
    highest_mod_seq: u64,
    capability: &[Capability<'_>],
) -> Result<Vec<SelectParameter>, ImapClientError> {
    if !capability.contains(&Capability::QResync) {
        return Err(ImapClientError::QresyncNotSupported);
    }

    let Some(mod_sequence_value) = NonZeroU64::new(highest_mod_seq) else {
        return Err(ImapClientError::InvalidModSeq);
    };

    Ok(vec![SelectParameter::QResync {
        uid_validity,
        mod_sequence_value,
        known_uids: None,
        seq_match_data: None,
    }])
}
