//! # Live test helpers
//!
//! Shared helpers for provider integration tests, on an `app!` catalogue
//! over io-net-std's net module: [`run_imaps`] and [`run_imap`] log in
//! with LOGIN and run a short flow, [`run_client`] opens a session with
//! SASL and runs every command the server advertises, a watch on a second
//! connection beside it, then tears down what it created.
//!
//! Each integration test compiles this module on its own and only
//! exercises some of these helpers, so the rest end up flagged as dead
//! code; suppress the noise at the module level.

#![cfg(all(feature = "client", feature = "url"))]
#![allow(dead_code)]

use std::{
    num::NonZeroU32,
    panic::{self, AssertUnwindSafe},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use io_free::{app, buffer::ReadBuffers, run::Run};
use io_imap::{
    client::{ImapBodyRun, ImapRun, ImapSession, ImapWatchRun, error::ImapClientError},
    rfc3501::{
        append::*, authenticate::*, copy::*, fetch::*, fetch_stream::*, fetch_stream_batch::*,
        login::*, search::*, store::*,
    },
    rfc5256::{sort::*, thread::*},
    rfc6851::r#move::*,
    send::IMAP_MAX_MESSAGE_LEN,
    session::ImapSessionTransport,
    types::{
        core::{AString, Vec1},
        extensions::{
            enable::CapabilityEnable,
            sort::{SortCriterion, SortKey},
            thread::ThreadingAlgorithm,
        },
        fetch::{MacroOrMessageDataItemNames, MessageDataItemName},
        flag::{Flag, StoreType},
        mailbox::{ListMailbox, Mailbox},
        response::{Capability, StatusKind},
        search::SearchKey,
        sequence::{SeqOrUid, SequenceSet},
        status::StatusDataItemName,
    },
    watch::{ImapMailboxWatchEvent, ImapMailboxWatchOptions, ImapMailboxWatchState},
};
use io_net::NetAsk;
use io_net_std::view::NetView;
use io_sasl::mechanism::Sasl;
use io_time_std::TimeHostStd;
use url::Url;

/// Unique subject of the message appended mid-flow, used to recognise it
/// again on FETCH.
const SUBJECT: &[u8] = b"io-imap integration test";

/// How long a socket operation may wait.
const TIMEOUT: Duration = Duration::from_secs(60);

/// The body module: the bodies, in memory, by UID when started.
pub mod body {
    use std::{collections::VecDeque, io};

    use io_imap::body::{ImapMessageBodies, ImapMessageBody, ImapMessageBodySink};
    use io_net::NetError;

    /// The bodies the module got, and the message it appends.
    #[derive(Debug, Default)]
    pub struct Bodies {
        pub bodies: Vec<(Option<u32>, Vec<u8>)>,
        pub source: VecDeque<u8>,
    }

    impl ImapMessageBodySink for Bodies {
        fn start(&mut self, uid: u32) -> Result<(), NetError> {
            self.bodies.push((Some(uid), Vec::new()));
            Ok(())
        }

        fn write(&mut self, bytes: &[u8]) -> Result<(), NetError> {
            match self.bodies.last_mut() {
                Some((_, body)) => body.extend_from_slice(bytes),
                None => self.bodies.push((None, bytes.to_vec())),
            }

            Ok(())
        }

        fn end(&mut self) -> Result<(), NetError> {
            Ok(())
        }

        fn read(&mut self, buf: &mut [u8]) -> Result<usize, NetError> {
            io::Read::read(&mut self.source, buf).map_err(NetError::failed)
        }
    }

    pub type Module<'a> = ImapMessageBodies<Bodies>;

    pub type Slot = ImapMessageBody;
}

/// The watch module: every event goes down a channel.
pub mod watch {
    use std::sync::mpsc::Sender;

    use io_free::{
        app::{self, Serve},
        buffer::HostBuffers,
        pump::Answer,
        vocab::Yields,
    };
    use io_imap::watch::{
        ImapMailboxWatch, ImapMailboxWatchEmit, ImapMailboxWatchEvent, ImapMailboxWatchOpen,
        ImapMailboxWatchYield,
    };

    /// The channel the events go down, and the opening.
    #[derive(Debug, Default)]
    pub struct Watched {
        pub events: Option<Sender<ImapMailboxWatchEvent>>,
        pub opened: Option<Sender<()>>,
    }

    impl app::Module<'_> for Watched {
        type Vocab = ImapMailboxWatch;
        type View = ();

        fn new((): ()) -> Self {
            Self::default()
        }
    }

    impl<V> Serve<ImapMailboxWatch, V> for Watched
    where
        V: Yields<ImapMailboxWatchEmit> + Yields<ImapMailboxWatchOpen>,
    {
        fn serve<B: HostBuffers>(&mut self, ask: ImapMailboxWatchYield, answer: Answer<'_, V, B>) {
            match ask {
                ImapMailboxWatchYield::Emit(event) => {
                    if let Some(events) = &self.events {
                        events.send(event).ok();
                    }

                    answer.reply(<V as Yields<ImapMailboxWatchEmit>>::reply(()));
                }
                ImapMailboxWatchYield::Open(()) => {
                    if let Some(opened) = &self.opened {
                        opened.send(()).ok();
                    }

                    answer.reply(<V as Yields<ImapMailboxWatchOpen>>::reply(()));
                }
            }
        }
    }

    pub type Module<'a> = Watched;

    pub type Slot = ImapMailboxWatch;
}

app! {
    net: io_net_std;
    env: io_env_std;
    random: io_random_std;
    time: io_time_std;
    body: crate::common::body;
    watch: crate::common::watch;
}

/// The configuration of the live tests: the net view alone, shared with
/// the net module.
pub struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

/// The network settings of the live tests: the default TLS, the
/// system's proxy, every socket operation bounded.
pub fn view() -> Config {
    Config(Arc::new(NetView {
        connect_timeout: Some(TIMEOUT),
        read_timeout: Some(TIMEOUT),
        write_timeout: Some(TIMEOUT),
        ..Default::default()
    }))
}

/// A catalogue on `view`, its read buffers growing past the largest
/// response a command reads, so that one too long fails in its coroutine.
pub fn app(view: &Config) -> App<'static> {
    let mut app = App::new(view);
    app.buffers = ReadBuffers::new(16 * 1024, 2 * IMAP_MAX_MESSAGE_LEN);
    app
}

/// Opens a session on `url`, authenticated with `sasl`, on a catalogue
/// of its own.
pub fn open(
    view: &Config,
    url: &Url,
    sasl: Option<Sasl>,
) -> Result<(App<'static>, ImapSession, Vec<Capability<'static>>), ImapClientError> {
    let transport = ImapSessionTransport::from_url(url)?;
    let mut app = app(view);
    let (session, capabilities) = app.imap_session_open(&transport, sasl, Default::default())?;
    Ok((app, session, capabilities))
}

/// A shared end-to-end IMAP test flow, through implicit TLS.
///
/// ```text
/// GREETING → LOGIN → SELECT INBOX → APPEND → FETCH → FETCH (stream)
///   → SORT → UID SEARCH → UID STORE → EXPUNGE → LOGOUT
/// ```
pub fn run_imaps(host: &str, port: u16, username: &str, password: &str) {
    let _ = env_logger::try_init();
    let url = Url::parse(&format!("imaps://{host}:{port}")).unwrap();
    run(&url, username, password)
}

/// Plain-TCP variant of [`run_imaps`]. Same flow, no TLS.
pub fn run_imap(host: &str, port: u16, username: &str, password: &str) {
    let _ = env_logger::try_init();
    let url = Url::parse(&format!("imap://{host}:{port}")).unwrap();
    run(&url, username, password)
}

/// The flow of [`run_imaps`] and [`run_imap`].
///
/// Servers without the SORT extension take the SEARCH + FETCH fallback.
/// A unique Message-ID keeps runs apart: some servers refuse APPEND once
/// a mailbox holds too many identical messages. The appended message is
/// found by its APPENDUID (UIDPLUS) when there is one, otherwise as the
/// new highest sequence number, the EXISTS count.
fn run(url: &Url, username: &str, password: &str) {
    let view = view();
    let (mut app, mut session, _) = open(&view, url, None).expect("GREETING");

    let opts = ImapLoginOptions {
        ensure_capabilities: true,
        auto_id: None,
    };
    let password = password.to_owned().into();
    let capabilities = app
        .imap_login(&mut session, username, &password, opts)
        .expect("LOGIN");
    let has_sort = capabilities
        .iter()
        .any(|capability| matches!(capability, Capability::Sort(_)));

    let inbox = || Mailbox::try_from("INBOX").unwrap();
    app.imap_mailbox_select(&mut session, inbox(), Default::default())
        .expect("SELECT");

    let message = format!(
        "Date: Mon, 1 Jan 2024 00:00:00 +0000\r\n\
         Message-ID: <io-imap-{}@pimalaya.org>\r\n\
         From: io-imap <test@pimalaya.org>\r\n\
         To: io-imap <test@pimalaya.org>\r\n\
         Subject: io-imap integration test\r\n\
         \r\n\
         Hello from the io-imap integration test.\r\n",
        unique_suffix(),
    );

    let opts = ImapMessageAppendOptions {
        flags: vec![Flag::Seen],
        ..Default::default()
    };
    let (exists, appenduid) = app
        .imap_message_append(&mut session, inbox(), message.as_bytes(), opts)
        .expect("APPEND");

    let (id, uid) = match appenduid {
        Some((_uid_validity, uid)) => (NonZeroU32::new(uid).expect("non-zero APPENDUID"), true),
        None => {
            let seq = exists.expect("APPEND returned neither APPENDUID nor EXISTS");
            (NonZeroU32::new(seq).expect("non-zero EXISTS"), false)
        }
    };

    let items =
        MacroOrMessageDataItemNames::MessageDataItemNames(vec![MessageDataItemName::Envelope]);
    let set = SequenceSet::from(SeqOrUid::from(id));
    let opts = ImapMessageFetchOptions {
        uid,
        ..Default::default()
    };
    let fetched = app
        .imap_message_fetch(&mut session, set, items, opts)
        .expect("FETCH");
    assert!(
        !fetched.data.is_empty(),
        "buffered FETCH returned no message"
    );

    let opts = ImapMessageFetchStreamOptions {
        uid,
        ..Default::default()
    };
    app.imap_message_fetch_stream(&mut session, id, opts)
        .expect("FETCH stream");
    let bodies = std::mem::take(&mut app.modules.body.sink.bodies);
    assert!(
        bodies.iter().any(|(_, body)| contains_subject(body)),
        "streamed body missing the appended subject"
    );

    let sort_criteria = Vec1::from(SortCriterion {
        reverse: true,
        key: SortKey::Date,
    });
    let search_criteria = Vec1::from(SearchKey::All);
    let opts = ImapMessageSortOptions {
        uid: true,
        fallback: !has_sort,
    };
    let ids = app
        .imap_message_sort(&mut session, sort_criteria, search_criteria, opts)
        .expect("SORT");
    assert!(!ids.data.is_empty(), "SORT returned no ids after APPEND");

    let criteria = Vec1::from(SearchKey::Subject(
        AString::try_from("io-imap integration test").unwrap(),
    ));
    let opts = ImapMessageSearchOptions { uid: true };
    let uids = app
        .imap_message_search(&mut session, criteria, opts)
        .expect("UID SEARCH");

    let set =
        SequenceSet::try_from(uids.data.as_slice()).expect("UID SEARCH found the appended message");
    let opts = ImapMessageStoreOptions { uid: true };
    let flags = vec![Flag::Deleted];
    app.imap_message_store(&mut session, set, StoreType::Add, flags, opts)
        .expect("UID STORE \\Deleted");

    app.imap_mailbox_expunge(&mut session).expect("EXPUNGE");
    app.imap_logout(&mut session).expect("LOGOUT");
    app.run(|io| io.close(session.handle)).ok();
}

/// A shared end-to-end flow over the commands of the extension traits.
///
/// [`open`] opens the session (TLS, greeting, SASL), then one connection
/// drives the commands while a second one holds a polling watch on the
/// test mailbox:
///
/// ```text
/// OPEN → CAPABILITY → NOOP → RAW → ID → ENABLE → LIST → LSUB
///   → CREATE ×2 → RENAME → SUBSCRIBE → LSUB → UNSUBSCRIBE → STATUS
///   ┌ guarded by with_cleanup ───────────────────────────────────┐
///   │ → APPEND → APPEND (stream) → watch sees an APPEND          │
///   │ → EXAMINE → UNSELECT → SELECT → CHECK → SEARCH → FETCH     │
///   │ → FETCH body (stream) → FETCH bodies (stream) → SORT       │
///   │ → THREAD → STORE → COPY → MOVE → UID EXPUNGE → EXPUNGE     │
///   │ → CLOSE                                                    │
///   └────────────────────────────────────────────────────────────┘
///   → teardown: messages to \Trash and purged there, mailboxes
///     deleted, LOGOUT
/// ```
///
/// Extensions the server does not advertise (ENABLE, UNSELECT, SORT,
/// THREAD, MOVE, UIDPLUS) are skipped rather than failed.
///
/// Once the mailboxes are created the account holds real mailboxes, so
/// every exit path has to remove them (see [`with_cleanup`]); the body may
/// have failed mid-command, losing the session, so the teardown opens its
/// own.
pub fn run_client(url: &str, sasl: Sasl) {
    let _ = env_logger::try_init();
    let url = Url::parse(url).expect("parse IMAP URL");
    let view = view();

    let (mut app, mut session, capabilities) = open(&view, &url, Some(sasl.clone())).expect("open");
    assert!(!capabilities.is_empty(), "no capability after open");

    let capabilities = app.imap_capability_get(&mut session).expect("CAPABILITY");
    let has = |capability: Capability<'static>| capabilities.contains(&capability);

    app.imap_noop(&mut session).expect("NOOP");

    let raw = app.imap_raw(&mut session, b"raw1 NOOP\r\n").expect("RAW");
    let last = raw.last().map(|response| String::from_utf8_lossy(response));
    assert!(
        last.is_some_and(|response| response.starts_with("raw1 OK")),
        "RAW missed its tagged OK: {raw:?}"
    );

    app.imap_server_id(&mut session, Default::default())
        .expect("ID");

    if has(Capability::Enable) {
        let condstore = Vec1::from(CapabilityEnable::CondStore);
        app.imap_extension_enable(&mut session, condstore)
            .expect("ENABLE");
    }

    let all = || ListMailbox::try_from("*").unwrap();
    let listing = app
        .imap_mailbox_list(&mut session, mailbox("INBOX"), all())
        .expect("LIST")
        .data;
    assert!(!listing.is_empty(), "LIST returned no mailbox");
    app.imap_mailbox_lsub(&mut session, mailbox("INBOX"), all())
        .expect("LSUB");

    let trash = listing
        .iter()
        .find(|(_, _, attributes)| {
            attributes
                .iter()
                .any(|attribute| attribute.to_string().eq_ignore_ascii_case("\\Trash"))
        })
        .map(|(mailbox, _, _)| mailbox.clone());

    let name = format!("io-imap-test-{}", unique_suffix());
    let created = format!("{name}-created");
    let renamed = format!("{name}-renamed");
    let copied = format!("{name}-copied");

    app.imap_mailbox_create(&mut session, mailbox(&created))
        .expect("CREATE");
    app.imap_mailbox_create(&mut session, mailbox(&copied))
        .expect("CREATE copy target");

    let mut state = (app, session);

    with_cleanup(
        &mut state,
        |(app, session)| {
            app.imap_mailbox_rename(session, mailbox(&created), mailbox(&renamed))
                .expect("RENAME");
            client_body(app, session, &url, &sasl, &capabilities, &renamed, &copied);
        },
        |(app, session)| {
            let _ = app.imap_logout(session);
            let (mut app, mut session, _) = open(&view, &url, Some(sasl.clone())).expect("open");

            for name in [&created, &renamed, &copied] {
                purge(&mut app, &mut session, name, trash.as_ref());
            }

            app.imap_logout(&mut session).expect("LOGOUT");
        },
    );
}

/// The body of [`run_client`], everything that runs once the test
/// mailboxes exist. Split out so [`with_cleanup`] can own the teardown.
///
/// The watch re-reads its mailbox every second, so the APPEND it waits
/// for shows on its next look. The FETCH echo of a STORE is only a
/// SHOULD (RFC 3501 section 6.4.6), and some servers skip it at times,
/// so the flags are read back.
fn client_body(
    app: &mut App<'_>,
    session: &mut ImapSession,
    url: &Url,
    sasl: &Sasl,
    capabilities: &[Capability<'static>],
    name: &str,
    copied: &str,
) {
    let has = |capability: Capability<'static>| capabilities.contains(&capability);

    app.imap_mailbox_subscribe(session, mailbox(name))
        .expect("SUBSCRIBE");
    let pattern = ListMailbox::try_from(name.to_owned()).unwrap();
    let subscribed = app
        .imap_mailbox_lsub(session, mailbox(""), pattern)
        .expect("LSUB");
    assert!(
        !subscribed.data.is_empty(),
        "LSUB misses the subscribed {name}"
    );
    app.imap_mailbox_unsubscribe(session, mailbox(name))
        .expect("UNSUBSCRIBE");

    let items = vec![StatusDataItemName::Messages, StatusDataItemName::UidNext];
    let status = app
        .imap_mailbox_status(session, mailbox(name), items)
        .expect("STATUS");
    assert!(!status.data.is_empty(), "STATUS returned no item");

    let opts = ImapMessageAppendOptions {
        flags: vec![Flag::Seen],
        ..Default::default()
    };
    let buffered = build_message("buffered");
    let (_, appenduid) = app
        .imap_message_append(session, mailbox(name), &buffered, opts.clone())
        .expect("APPEND");
    if has(Capability::UidPlus) {
        assert!(appenduid.is_some(), "UIDPLUS advertised, no APPENDUID");
    }

    let message = build_message("streamed");
    app.modules.body.sink.source = message.iter().copied().collect();
    app.imap_message_append_stream(session, mailbox(name), message.len(), opts)
        .expect("APPEND (stream)");

    let (events, opened, stop, watcher) = watch(url, sasl, capabilities, name);
    opened
        .recv_timeout(Duration::from_secs(30))
        .expect("watch opened before the deadline");

    let watched = build_message("watched");
    app.imap_message_append(session, mailbox(name), &watched, Default::default())
        .expect("APPEND (watched)");

    let event = events
        .recv_timeout(Duration::from_secs(30))
        .expect("watch event before the deadline");
    assert!(
        matches!(event, ImapMailboxWatchEvent::EnvelopeAdded { .. }),
        "unexpected watch event {event:?}"
    );
    stop.store(true, Ordering::SeqCst);
    watcher.join().expect("watch wound down");

    let examined = app
        .imap_mailbox_examine(session, mailbox(name), Default::default())
        .expect("EXAMINE");
    assert_eq!(examined.data.exists, Some(3), "EXAMINE count mismatch");

    if has(Capability::Unselect) {
        app.imap_mailbox_unselect(session).expect("UNSELECT");
    }

    app.imap_mailbox_select(session, mailbox(name), Default::default())
        .expect("SELECT");
    app.imap_mailbox_check(session).expect("CHECK");

    let uid = ImapMessageSearchOptions { uid: true };
    let all = || Vec1::from(SearchKey::All);
    let uids = app
        .imap_message_search(session, all(), uid.clone())
        .expect("UID SEARCH")
        .data;
    assert_eq!(uids.len(), 3, "UID SEARCH count mismatch");
    let every = SequenceSet::try_from(uids.as_slice()).unwrap();

    let envelope =
        MacroOrMessageDataItemNames::MessageDataItemNames(vec![MessageDataItemName::Envelope]);
    let fetch_opts = ImapMessageFetchOptions {
        uid: true,
        ..Default::default()
    };
    let fetched = app
        .imap_message_fetch(session, every.clone(), envelope, fetch_opts)
        .expect("UID FETCH");
    assert_eq!(fetched.data.len(), 3, "UID FETCH count mismatch");

    let opts = ImapMessageFetchStreamOptions {
        uid: true,
        ..Default::default()
    };
    app.imap_message_fetch_stream(session, uids[0], opts)
        .expect("FETCH body (stream)");
    let bodies = std::mem::take(&mut app.modules.body.sink.bodies);
    assert!(
        bodies.iter().any(|(_, body)| contains_subject(body)),
        "streamed body missing the subject"
    );

    let opts = ImapMessageFetchStreamBatchOptions {
        uid: true,
        ..Default::default()
    };
    app.imap_message_fetch_stream_batch(session, every.clone(), opts)
        .expect("FETCH bodies (stream)");
    let bodies = std::mem::take(&mut app.modules.body.sink.bodies);
    assert_eq!(bodies.len(), 3, "streamed batch count mismatch");
    assert!(
        bodies
            .iter()
            .all(|(uid, body)| uid.is_some() && !body.is_empty()),
        "streamed batch body is empty"
    );

    let by_date = Vec1::from(SortCriterion {
        reverse: true,
        key: SortKey::Date,
    });
    let sort_opts = ImapMessageSortOptions {
        uid: true,
        fallback: !capabilities
            .iter()
            .any(|capability| matches!(capability, Capability::Sort(_))),
    };
    let sorted = app
        .imap_message_sort(session, by_date, all(), sort_opts)
        .expect("SORT");
    assert_eq!(sorted.data.len(), 3, "SORT count mismatch");

    if capabilities
        .iter()
        .any(|capability| matches!(capability, Capability::Thread(_)))
    {
        let algorithm = ThreadingAlgorithm::OrderedSubject;
        let thread_opts = ImapMessageThreadOptions { uid: true };
        app.imap_message_thread(session, algorithm, all(), thread_opts)
            .expect("THREAD");
    }

    let store_opts = ImapMessageStoreOptions { uid: true };
    let flags = vec![Flag::Flagged];
    app.imap_message_store(
        session,
        every.clone(),
        StoreType::Add,
        flags,
        store_opts.clone(),
    )
    .expect("UID STORE");

    let flagged = app
        .imap_message_search(session, Vec1::from(SearchKey::Flagged), uid.clone())
        .expect("UID SEARCH FLAGGED");
    assert_eq!(
        flagged.data.len(),
        3,
        "UID STORE did not flag every message"
    );

    let first = SequenceSet::from(uids[0]);
    let second = SequenceSet::from(uids[1]);
    let third = SequenceSet::from(uids[2]);

    let opts = ImapMessageCopyOptions { uid: true };
    app.imap_message_copy(session, first, mailbox(copied), opts)
        .expect("UID COPY");

    if has(Capability::Move) {
        let opts = ImapMessageMoveOptions { uid: true };
        app.imap_message_move(session, second, mailbox(copied), opts)
            .expect("UID MOVE");
    }

    let flags = vec![Flag::Deleted];
    app.imap_message_store(session, third.clone(), StoreType::Add, flags, store_opts)
        .expect("UID STORE \\Deleted");

    if has(Capability::UidPlus) {
        app.imap_message_expunge_uid(session, third)
            .expect("UID EXPUNGE");
    }

    app.imap_mailbox_expunge(session).expect("EXPUNGE");
    app.imap_mailbox_close(session).expect("CLOSE");
}

/// Opens a session on `url` with no credentials, then authenticates
/// with `sasl` through AUTHENTICATE, its initial response sent with the
/// command or after the server's continuation request as
/// `initial_request` says, then runs NOOP and LOGOUT.
///
/// A mechanism the server does not advertise is skipped.
pub fn run_authenticate(url: &str, sasl: Sasl, initial_request: bool) {
    let _ = env_logger::try_init();
    let url = Url::parse(url).expect("parse IMAP URL");
    let view = view();

    let (mut app, mut session, capabilities) = open(&view, &url, None).expect("open");
    let mechanism = sasl.mechanism().as_str();
    let advertised = capabilities.iter().any(|capability| {
        let name = capability.to_string();
        name.eq_ignore_ascii_case(&format!("AUTH={mechanism}"))
    });

    if !advertised {
        eprintln!("WARNING: AUTH={mechanism} not advertised, skipped");
        app.run(|io| io.close(session.handle)).ok();
        return;
    }

    let opts = ImapAuthenticateOptions {
        initial_request,
        ..Default::default()
    };
    app.imap_authenticate(&mut session, sasl, opts)
        .expect("AUTHENTICATE");
    app.imap_noop(&mut session).expect("NOOP");
    app.imap_logout(&mut session).expect("LOGOUT");
    app.run(|io| io.close(session.handle)).ok();
}

/// Opens a session on `url` with credentials the server refuses: the
/// open fails with the server's NO, the connection kept.
pub fn run_refused(url: &str, sasl: Sasl) {
    let _ = env_logger::try_init();
    let url = Url::parse(url).expect("parse IMAP URL");
    let view = view();

    let Err(err) = open(&view, &url, Some(sasl)) else {
        panic!("the server took credentials it should refuse");
    };

    let status = err.status().map(|status| status.kind);
    assert_eq!(Some(StatusKind::No), status, "{err:?}");
    assert!(!err.is_connection_lost(), "{err:?}");
}

/// A watch resumed from the state a previous watch left: a mailbox is
/// created and watched once, a message is appended while nothing
/// watches it, then a second watch lent the state emits its addition
/// at its resync. The mailbox is deleted whichever way the run went.
pub fn run_watch_resume(url: &str, sasl: Sasl) {
    let _ = env_logger::try_init();
    let url = Url::parse(url).expect("parse IMAP URL");
    let view = view();

    let (app, session, _) = open(&view, &url, Some(sasl.clone())).expect("open");
    let name = format!("io-imap-test-{}-watched", unique_suffix());
    let mut state = (app, session);

    state
        .0
        .imap_mailbox_create(&mut state.1, mailbox(&name))
        .expect("CREATE");

    with_cleanup(
        &mut state,
        |(app, session)| {
            let mut known = None;
            watch_once(&view, &url, &sasl, &name, &mut known);
            assert!(known.is_some(), "the first watch took no baseline");

            let message = build_message("watched");
            app.imap_message_append(session, mailbox(&name), &message, Default::default())
                .expect("APPEND");

            let events = watch_once(&view, &url, &sasl, &name, &mut known);
            assert!(
                events
                    .iter()
                    .any(|event| matches!(event, ImapMailboxWatchEvent::EnvelopeAdded { .. })),
                "the resumed watch missed the addition: {events:?}"
            );
        },
        |(app, session)| {
            purge(app, session, &name, None);
            let _ = app.imap_logout(session);
        },
    );
}

/// Watches the mailbox `name` once on a session of its own, from
/// `state`: the watch opens its mailbox, resyncs or takes its baseline,
/// then ends at its first sleep, which a raised flag interrupts at once.
/// Gives the events it handed over.
fn watch_once(
    view: &Config,
    url: &Url,
    sasl: &Sasl,
    name: &str,
    state: &mut Option<ImapMailboxWatchState>,
) -> Vec<ImapMailboxWatchEvent> {
    let (events_tx, events) = mpsc::channel();
    let (mut app, mut session, capabilities) =
        open(view, url, Some(sasl.clone())).expect("open watcher");
    let stop = Arc::new(AtomicBool::new(true));
    app.modules.time = TimeHostStd::interruptible(stop, Duration::from_millis(100));
    app.modules.watch.events = Some(events_tx);

    let opts = ImapMailboxWatchOptions {
        poll: Some(Duration::from_secs(1)),
        ..Default::default()
    };
    app.imap_mailbox_watch(&mut session, &capabilities, mailbox(name), state, opts)
        .expect("watch mailbox");
    let _ = app.imap_logout(&mut session);
    app.run(|io| io.close(session.handle)).ok();

    drop(app);
    events.try_iter().collect()
}

/// Watches the mailbox `name` on a session of its own, on a thread of
/// its own, re-reading it every second until the returned flag is
/// raised: its events, its opening, the flag and the thread.
fn watch(
    url: &Url,
    sasl: &Sasl,
    capabilities: &[Capability<'static>],
    name: &str,
) -> (
    Receiver<ImapMailboxWatchEvent>,
    Receiver<()>,
    Arc<AtomicBool>,
    thread::JoinHandle<()>,
) {
    let (events_tx, events) = mpsc::channel();
    let (opened_tx, opened) = mpsc::channel();
    let stop = Arc::new(AtomicBool::new(false));

    let url = url.clone();
    let sasl = sasl.clone();
    let capabilities = capabilities.to_vec();
    let name = name.to_owned();
    let flag = stop.clone();

    let watcher = thread::spawn(move || {
        let view = view();
        let (mut app, mut session, _) = open(&view, &url, Some(sasl)).expect("open watcher");
        app.modules.time = TimeHostStd::interruptible(flag, Duration::from_millis(100));
        app.modules.watch.events = Some(events_tx);
        app.modules.watch.opened = Some(opened_tx);

        let opts = ImapMailboxWatchOptions {
            poll: Some(Duration::from_secs(1)),
            ..Default::default()
        };
        let mut state = None;
        let mailbox = mailbox(&name);

        app.imap_mailbox_watch(&mut session, &capabilities, mailbox, &mut state, opts)
            .expect("watch mailbox");
        app.run(|io| io.close(session.handle)).ok();
    });

    (events, opened, stop, watcher)
}

/// Empties and deletes the mailbox `name`, best effort.
///
/// A server mapping mailboxes to labels keeps the messages of a deleted
/// mailbox, so they are moved to the `\Trash` special-use mailbox (RFC
/// 6154) when there is one, and expunged from there.
fn purge(
    app: &mut App<'_>,
    session: &mut ImapSession,
    name: &str,
    trash: Option<&Mailbox<'static>>,
) {
    let selected = app.imap_mailbox_select(session, mailbox(name), Default::default());

    if selected.is_err() {
        return;
    }

    let uid = ImapMessageSearchOptions { uid: true };
    let uids = app
        .imap_message_search(session, Vec1::from(SearchKey::All), uid)
        .unwrap_or_default()
        .data;

    if let Ok(set) = SequenceSet::try_from(uids.as_slice()) {
        let moved = trash.and_then(|trash| {
            let opts = ImapMessageMoveOptions { uid: true };
            let moved = app.imap_message_move(session, set.clone(), trash.clone(), opts);
            moved.ok()
        });

        match (trash, moved) {
            (Some(trash), Some(Some(copyuid))) => {
                let trashed: Vec<u32> = copyuid.pairs().map(|(_, uid)| uid.get()).collect();
                let _ = app.imap_mailbox_select(session, trash.clone(), Default::default());
                expunge(app, session, &trashed);
            }
            _ => {
                let uids: Vec<u32> = uids.iter().map(|uid| uid.get()).collect();
                expunge(app, session, &uids);
            }
        }
    }

    let _ = app.imap_mailbox_close(session);

    if let Err(err) = app.imap_mailbox_delete(session, mailbox(name)) {
        eprintln!("WARNING: could not delete mailbox {name}, remove it by hand: {err}");
    }
}

/// Flags the given UIDs of the selected mailbox `\Deleted` and expunges
/// them, best effort.
fn expunge(app: &mut App<'_>, session: &mut ImapSession, uids: &[u32]) {
    let Ok(set) = SequenceSet::try_from(uids) else {
        return;
    };

    let opts = ImapMessageStoreOptions { uid: true };
    let _ = app.imap_message_store(session, set, StoreType::Add, vec![Flag::Deleted], opts);
    let _ = app.imap_mailbox_expunge(session);
}

/// Whether `body` holds [`SUBJECT`].
fn contains_subject(body: &[u8]) -> bool {
    body.windows(SUBJECT.len()).any(|window| window == SUBJECT)
}

/// Builds a small message carrying [`SUBJECT`].
fn build_message(part: &str) -> Vec<u8> {
    format!(
        "Date: Mon, 1 Jan 2024 00:00:00 +0000\r\n\
         From: io-imap <test@pimalaya.org>\r\n\
         To: io-imap <test@pimalaya.org>\r\n\
         Subject: io-imap integration test ({part})\r\n\
         \r\n\
         Hello from the io-imap integration test.\r\n"
    )
    .into_bytes()
}

/// Parses `name` as a mailbox.
fn mailbox(name: &str) -> Mailbox<'static> {
    Mailbox::try_from(name.to_owned()).expect("valid mailbox name")
}

/// A suffix unique to one flow, dating a leftover an aborted run left
/// behind; numbered, two flows of one binary starting in the same
/// millisecond.
fn unique_suffix() -> String {
    static FLOW: AtomicU32 = AtomicU32::new(0);

    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    format!("{millis}-{}", FLOW.fetch_add(1, Ordering::Relaxed))
}

/// Runs `body`, then `cleanup` whichever way `body` went, and only then
/// re-raises a panic `body` may have raised.
///
/// These flows run against real accounts, and every step panics on
/// failure: a cleanup written as the last statements of a flow would be
/// skipped the moment anything goes wrong. `cleanup` is caught too, so
/// a teardown that cannot reach the server reports it and never
/// replaces the failure the run was reporting.
fn with_cleanup<T, B, C>(state: &mut T, body: B, cleanup: C)
where
    B: FnOnce(&mut T),
    C: FnOnce(&mut T),
{
    let outcome = panic::catch_unwind(AssertUnwindSafe(|| body(state)));

    if panic::catch_unwind(AssertUnwindSafe(|| cleanup(state))).is_err() {
        eprintln!("WARNING: cleanup itself failed, the account may hold leftovers");
    }

    if let Err(payload) = outcome {
        panic::resume_unwind(payload);
    }
}
