//! # Clients
//!
//! The client traits on the scripted host, and the std client on local
//! sockets: its connect, deadlines, lost connections and watch streams.

#![cfg(feature = "std")]

extern crate alloc;

mod scripted;

use core::{num::NonZeroU32, sync::atomic::Ordering, time::Duration};

use alloc::{
    boxed::Box,
    format,
    string::{String, ToString},
    vec::Vec,
};

use std::{
    io::{self, BufRead, BufReader, Read, Write},
    net::TcpListener,
    sync::mpsc::RecvTimeoutError,
    thread,
    time::Instant,
};

use io_free::{
    io::Io,
    net::{NetError, NetProfile},
};
use io_imap::{
    client::{
        HANDLE, ImapClient,
        connect::ImapClientConnectOptions,
        error::ImapClientError,
        std::{ImapClientStd, ImapMailboxWatchStream, ImapMailboxWatchStreamOptions},
    },
    coroutine::*,
    rfc2177::idle::*,
    rfc3501::{
        append::*, append_stream::*, authenticate::*, capability::*, fetch::*, fetch_stream::*,
        fetch_stream_batch::*, greeting::*, login::*, logout::*, noop::*, raw::*, starttls::*,
    },
    rfc5256::{sort::*, thread::*},
    rfc7628::auth_oauthbearer::*,
    rfc7677::auth_scram_sha_256::*,
    sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
    send::*,
    session::*,
    types::{
        mailbox::{ListMailbox, Mailbox},
        response::{Capability, Code, StatusKind},
        secret::Secret,
    },
    watch::*,
};
use io_sasl::{
    login::SaslLoginCreds,
    mechanism::{Sasl, SaslMechanism},
};
use pimalaya_stream::proxy::Proxy;
use secrecy::SecretString;
use url::Url;

use crate::scripted::{Scripted, Step, script};

/// The EXAMINE commands a polling watch sent.
static EXAMINED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

const IO: Io<Imap> = Io::new();

const KEPT: Answers = (None, false);

const LOST: Answers = (None, true);

const NO: Answers = (Some(StatusKind::No), false);

const BAD: Answers = (Some(StatusKind::Bad), false);

/// The answers for the six failures of a command, in the order
/// `failures` builds them.
const SEEN: [Answers; 6] = [NO, BAD, LOST, KEPT, LOST, KEPT];

/// The answers for the six failures of a CAPABILITY or ID chained
/// after another command: only the lost stream is seen.
const CHAINED: [Answers; 6] = [KEPT, KEPT, KEPT, KEPT, LOST, KEPT];

#[test]
fn status_gives_the_response_code_of_a_refused_command() {
    let status = ImapStatusError {
        kind: StatusKind::No,
        code: Some(Code::TryCreate),
        text: "mailbox does not exist".into(),
    };
    let copy = |failure| ImapCommandError {
        command: "COPY",
        failure,
    };

    let refused = ImapCommandFailure::No(Box::new(status.clone()));
    let err = ImapClientError::from(copy(refused));
    assert_eq!(Some(&status), err.status());

    let err = ImapClientError::from(copy(ImapCommandFailure::MissingTagged));
    assert_eq!(None, err.status());
}

#[test]
fn status_gives_the_response_code_of_a_refused_session() {
    let status = ImapStatusError {
        kind: StatusKind::No,
        code: Some(Code::Alert),
        text: "account disabled".into(),
    };

    let err = ImapAuthPlainError::Command(ImapCommandError {
        command: "AUTHENTICATE PLAIN",
        failure: ImapCommandFailure::No(Box::new(status.clone())),
    });
    let err = ImapClientError::from(ImapSessionOpenError::from(err));
    assert_eq!(Some(&status), err.status());

    let err = ImapClientError::from(ImapCommandError {
        command: "CREATE",
        failure: ImapCommandFailure::No(Box::new(status.clone())),
    });
    assert_eq!(Some(&status), err.status());
}

/// A failure of the host, whichever command it reached, loses the
/// connection as the end of the stream does.
#[test]
fn connection_is_lost_on_eof_bye_and_io_error() {
    let eof = ImapAuthPlainError::Command(ImapCommandError {
        command: "AUTHENTICATE PLAIN",
        failure: ImapCommandFailure::Send(ImapSendError::Eof),
    });
    let bye = ImapIdleError::Command(ImapCommandError {
        command: "IDLE",
        failure: ImapCommandFailure::Bye("going down".into()),
    });
    let io = io::Error::from(io::ErrorKind::BrokenPipe);
    let net = ImapSendError::Net(NetError::failed(io::Error::from(io::ErrorKind::BrokenPipe)));
    let noop = |err| ImapCommandError {
        command: "NOOP",
        failure: ImapCommandFailure::Send(err),
    };

    for err in [
        ImapClientError::from(noop(ImapSendError::Eof)),
        ImapClientError::from(ImapSessionOpenError::from(eof)),
        ImapClientError::from(ImapGreetingGetError::Eof),
        ImapClientError::from(ImapMessageFetchError::Command(ImapCommandError {
            command: "FETCH",
            failure: ImapCommandFailure::Bye("going down".into()),
        })),
        ImapClientError::from(ImapMailboxWatchError::from(bye)),
        ImapClientError::from(ImapMailboxWatchError::from(ImapIdleError::Eof)),
        ImapClientError::from(ImapMessageFetchStreamError::ShortBody),
        ImapClientError::from(noop(net)),
        ImapClientError::from(ImapSessionOpenError::Net(NetError::Interrupted)),
        ImapClientError::from(io),
    ] {
        assert!(err.is_connection_lost(), "{err:?}");
    }
}

#[test]
fn connection_is_kept_on_a_refused_command() {
    let status = ImapStatusError {
        kind: StatusKind::No,
        code: None,
        text: "mailbox does not exist".into(),
    };

    let err = ImapClientError::from(ImapCommandError {
        command: "COPY",
        failure: ImapCommandFailure::No(Box::new(status)),
    });
    assert!(!err.is_connection_lost());

    let send = ImapSendError::DecodingFailure(Secret::new(Box::from(&b"A1 ?"[..])));
    let err = ImapClientError::from(ImapCommandError {
        command: "NOOP",
        failure: ImapCommandFailure::Send(send),
    });
    assert!(!err.is_connection_lost());
}

#[test]
fn a_watch_stream_opens_once_its_examine_succeeds() {
    let stream = watch_stream(|command| {
        if command.contains("EXAMINE") {
            "* OK [UIDVALIDITY 1] uid validity\r\n{tag} OK [READ-ONLY] done\r\n"
        } else if command.contains("IDLE") {
            "+ idling\r\n"
        } else {
            "{tag} OK done\r\n"
        }
    });

    assert_eq!(Ok(()), stream.wait_opened(Duration::from_secs(5)));
    assert!(stream.opened());
    stream.close().expect("worker wound down");
}

#[test]
fn a_watch_stream_refused_its_examine_never_opens() {
    let mut stream = watch_stream(|command| {
        if command.contains("EXAMINE") {
            "{tag} NO no such mailbox\r\n"
        } else {
            "{tag} OK done\r\n"
        }
    });

    let opened = stream.wait_opened(Duration::from_secs(5));
    assert_eq!(Err(RecvTimeoutError::Disconnected), opened);
    assert!(!stream.opened());

    let err = stream
        .next()
        .expect("an error")
        .expect_err("examine refused");
    let status = err.status().expect("a refusal");
    assert_eq!(StatusKind::No, status.kind);
}

/// The fallback watch of INBOX over a loopback server greeting with
/// PREAUTH, then answering each command line with `answer`, `{tag}`
/// standing for its tag.
fn watch_stream(answer: fn(&str) -> &'static str) -> ImapMailboxWatchStream {
    let opts = ImapMailboxWatchStreamOptions {
        shutdown_poll: Duration::from_millis(10),
        ..Default::default()
    };

    watch_stream_with(answer, opts)
}

/// The watch of [`watch_stream`] with `opts`.
fn watch_stream_with(
    answer: fn(&str) -> &'static str,
    opts: ImapMailboxWatchStreamOptions,
) -> ImapMailboxWatchStream {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        writer
            .write_all(b"* PREAUTH [CAPABILITY IMAP4rev1] ready\r\n")
            .ok();

        for line in BufReader::new(stream).lines() {
            let Ok(line) = line else { break };
            let tag = line.split(' ').next().unwrap_or_default();
            let reply = answer(&line).replace("{tag}", tag);

            if writer.write_all(reply.as_bytes()).is_err() {
                break;
            }
        }
    });

    let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
    let connect = ImapClientConnectOptions {
        proxy: Proxy::None,
        ..Default::default()
    };
    let (client, _) = ImapClientStd::connect(&url, connect).expect("connected");

    client
        .mailbox_watch(Mailbox::Inbox, &[], opts)
        .expect("watch started")
}

#[test]
fn a_connected_client_runs_its_commands_on_the_opened_handle() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut writer = stream.try_clone().unwrap();
        writer
            .write_all(b"* OK [CAPABILITY IMAP4rev1] ready\r\n")
            .unwrap();
        let mut lines = BufReader::new(stream).lines();
        let line = lines.next().unwrap().unwrap();
        writer.write_all(b"* 3 EXISTS\r\n").unwrap();
        let tag = line.split(' ').next().unwrap();
        let reply = format!("{tag} OK done\r\n");
        writer.write_all(reply.as_bytes()).unwrap();
        line
    });

    let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
    let opts = ImapClientConnectOptions {
        proxy: Proxy::None,
        ..Default::default()
    };
    let (mut client, capability) = ImapClientStd::connect(&url, opts).unwrap();
    assert_eq!([Capability::Imap4Rev1], *capability);
    assert!(!client.pre_authenticated);

    let updates = client.noop().unwrap();
    assert_eq!(Some(3), updates.data.exists);
    assert!(server.join().unwrap().ends_with(" NOOP"));
}

/// The std client holds the settings of network profile 0 only: session
/// options naming another fail the connect before any socket opens.
#[test]
fn a_profile_other_than_the_default_fails_the_connect_unopened() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();

    let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
    let opts = ImapClientConnectOptions {
        proxy: Proxy::None,
        session: ImapSessionOpenOptions {
            profile: NetProfile(3),
            ..Default::default()
        },
        read_timeout: Some(Duration::from_millis(200)),
        ..Default::default()
    };
    let err = ImapClientStd::connect(&url, opts).unwrap_err();

    assert!(
        matches!(err, ImapClientError::ProfileUnsupported(NetProfile(3))),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        "IMAP network profile 3 unsupported: the std client connects with profile 0 only"
    );
    assert!(!err.is_connection_lost());

    let accepted = listener.accept().map(drop);
    assert!(
        matches!(&accepted, Err(err) if err.kind() == io::ErrorKind::WouldBlock),
        "{accepted:?}"
    );
}

/// The vocabulary embeds io-free's whole network group, so the host
/// answers a close as it answers the commands, and the stream is gone
/// for the next one.
#[test]
fn a_connected_client_closes_its_stream_through_run() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .write_all(b"* OK [CAPABILITY IMAP4rev1] ready\r\n")
            .unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).unwrap();
        rest
    });

    let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
    let opts = ImapClientConnectOptions {
        proxy: Proxy::None,
        ..Default::default()
    };
    let (mut client, _) = ImapClientStd::connect(&url, opts).unwrap();
    let handle = client.handle();

    client
        .run(async move {
            let close = IO.close(handle).await;
            close.map_err(ImapSessionOpenError::from)
        })
        .unwrap();
    assert!(server.join().unwrap().is_empty());

    let err = client.noop().unwrap_err();
    assert!(err.is_connection_lost(), "{err:?}");
}

/// `authenticate` runs the SASL exchange of the credentials, LOGIN
/// credentials included, where `login` sends the LOGIN command, its
/// password a secret.
#[test]
fn authenticate_runs_sasl_and_login_the_command() {
    let steps = [
        Step::Write(b"A1 AUTHENTICATE LOGIN\r\n"),
        Step::Read(b"+ VXNlcm5hbWU6\r\n"),
        Step::Write(b"YWxpY2U=\r\n"),
        Step::Read(b"+ UGFzc3dvcmQ6\r\n"),
        Step::Write(b"c2VjcmV0\r\n"),
        Step::Read(b"A1 OK done\r\n"),
        Step::Write(b"A2 LOGIN alice secret\r\n"),
        Step::Read(b"A2 OK done\r\n"),
    ];
    let mut client = Scripted::new(&steps);
    let sasl = Sasl::Login(SaslLoginCreds {
        username: String::from("alice"),
        password: SecretString::from("secret"),
    });

    client.authenticate(sasl, Default::default()).unwrap();

    let password = SecretString::from("secret");
    client
        .login("alice", &password, Default::default())
        .unwrap();
    client.finish();
}

/// Answers a watch of an empty mailbox holding IDLE.
fn idle_answer(command: &str) -> &'static str {
    if command.contains("EXAMINE") {
        "* OK [UIDVALIDITY 1] uid validity\r\n{tag} OK [READ-ONLY] done\r\n"
    } else if command.contains("IDLE") {
        "+ idling\r\n"
    } else {
        "{tag} OK done\r\n"
    }
}

/// An IDLE held for as long as a duration can say is held, not a
/// deadline overflowing the clock: the worker keeps the state it
/// knew, for a later watch.
#[test]
fn a_watch_with_an_endless_idle_timeout_keeps_its_state() {
    let opts = ImapMailboxWatchStreamOptions {
        shutdown_poll: Duration::from_millis(10),
        idle_timeout: Some(Duration::MAX),
        ..Default::default()
    };
    let stream = watch_stream_with(idle_answer, opts);

    assert_eq!(Ok(()), stream.wait_opened(Duration::from_secs(5)));
    thread::sleep(Duration::from_millis(100));

    let state = stream.into_state().expect("worker wound down");
    assert!(state.is_some());
}

/// A polling watch told to look at its shutdown flag continuously
/// still sleeps its interval and re-reads, rather than spinning in
/// place.
#[test]
fn a_polling_watch_with_a_zero_shutdown_poll_re_reads() {
    let opts = ImapMailboxWatchStreamOptions {
        shutdown_poll: Duration::ZERO,
        poll: Some(Duration::from_millis(20)),
        ..Default::default()
    };
    let stream = watch_stream_with(
        |command| {
            if command.contains("EXAMINE") {
                EXAMINED.fetch_add(1, Ordering::SeqCst);
            }

            idle_answer(command)
        },
        opts,
    );

    let start = Instant::now();

    while EXAMINED.load(Ordering::SeqCst) < 2 && start.elapsed() < Duration::from_secs(5) {
        thread::sleep(Duration::from_millis(10));
    }

    assert!(
        EXAMINED.load(Ordering::SeqCst) >= 2,
        "the watch never re-read"
    );
    stream.close().expect("worker wound down");
}

/// A server going silent mid-command fails the command once the read
/// deadline passed, the connection lost, rather than blocking for
/// ever.
#[test]
fn a_silent_server_fails_the_command_at_its_read_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .write_all(b"* PREAUTH [CAPABILITY IMAP4rev1] ready\r\n")
            .unwrap();
        thread::sleep(Duration::from_secs(2));
    });

    let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
    let opts = ImapClientConnectOptions {
        proxy: Proxy::None,
        read_timeout: Some(Duration::from_millis(200)),
        ..Default::default()
    };
    let (mut client, _) = ImapClientStd::connect(&url, opts).unwrap();

    let start = Instant::now();
    let err = client.noop().unwrap_err();

    assert!(start.elapsed() < Duration::from_secs(1), "{err:?}");
    assert!(err.is_connection_lost(), "{err:?}");
    server.join().unwrap();
}

/// A command failing at its read deadline leaves its response on the
/// stream: the commands after it are refused unwritten, never
/// answered by the late untagged data of the one that timed out.
#[test]
fn a_late_response_answers_no_later_command() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .write_all(b"* PREAUTH [CAPABILITY IMAP4rev1] ready\r\n")
            .unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut first = String::new();
        reader.read_line(&mut first).unwrap();
        let tag = first.split(' ').next().unwrap().to_string();
        thread::sleep(Duration::from_millis(400));
        let late = format!("* LIST () \"/\" Ghost\r\n{tag} OK done\r\n");
        stream.write_all(late.as_bytes()).unwrap();

        let mut second = String::new();
        let _ = reader.read_line(&mut second);

        if let Some(tag) = second.split(' ').next().filter(|tag| !tag.is_empty()) {
            let answer = format!("* LIST () \"/\" INBOX\r\n{tag} OK done\r\n");
            let _ = stream.write_all(answer.as_bytes());
        }

        second
    });

    let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
    let opts = ImapClientConnectOptions {
        proxy: Proxy::None,
        read_timeout: Some(Duration::from_millis(200)),
        ..Default::default()
    };
    let (mut client, _) = ImapClientStd::connect(&url, opts).unwrap();
    let pattern = || ListMailbox::try_from("*").unwrap();

    let err = client.list(Mailbox::Inbox, pattern()).unwrap_err();
    assert!(err.is_connection_lost(), "{err:?}");

    thread::sleep(Duration::from_millis(400));
    let again = client.list(Mailbox::Inbox, pattern());
    drop(client);
    let written = server.join().unwrap();

    assert!(
        matches!(again, Err(ImapClientError::ConnectionLost)),
        "{again:?}"
    );
    assert!(written.is_empty(), "written after the loss: {written}");
}

/// A server accepting the connection and never answering the
/// ClientHello fails an implicit TLS connect once the read deadline
/// passed, the handshake bounded as the reads are.
#[test]
fn a_silent_tls_peer_fails_the_connect_at_the_read_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let _server = thread::spawn(move || {
        let (_stream, _) = listener.accept().unwrap();
        thread::sleep(Duration::from_secs(5));
    });

    let (tx, rx) = std::sync::mpsc::channel();

    thread::spawn(move || {
        let url = Url::parse(&format!("imaps://127.0.0.1:{port}")).unwrap();
        let opts = ImapClientConnectOptions {
            proxy: Proxy::None,
            read_timeout: Some(Duration::from_millis(200)),
            ..Default::default()
        };
        let _ = tx.send(ImapClientStd::connect(&url, opts).map(|_| ()));
    });

    let res = rx.recv_timeout(Duration::from_secs(2));
    let res = res.expect("connect still blocked 2 s after a 200 ms deadline");
    let err = res.unwrap_err();

    assert!(
        matches!(
            err,
            ImapClientError::SessionOpen(ImapSessionOpenError::Net(NetError::TimedOut))
        ),
        "{err:?}"
    );
}

/// A server that stops reading fails a large APPEND once the read
/// deadline passed, the write bounded as the reads are, and loses the
/// connection.
#[test]
fn a_peer_not_reading_fails_a_write_at_the_read_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();

    let _server = thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .write_all(b"* PREAUTH [CAPABILITY IMAP4rev1] ready\r\n")
            .unwrap();
        let mut line = String::new();
        BufReader::new(&mut stream).read_line(&mut line).unwrap();
        stream.write_all(b"+ go\r\n").unwrap();
        thread::sleep(Duration::from_secs(5));
    });

    let url = Url::parse(&format!("imap://127.0.0.1:{port}")).unwrap();
    let opts = ImapClientConnectOptions {
        proxy: Proxy::None,
        read_timeout: Some(Duration::from_millis(200)),
        ..Default::default()
    };
    let (mut client, _) = ImapClientStd::connect(&url, opts).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();

    thread::spawn(move || {
        let mailbox = Mailbox::try_from("INBOX").unwrap();
        let message = alloc::vec![b'x'; 64 << 20];
        let opts = ImapMessageAppendOptions::default();
        let _ = tx.send(client.append(mailbox, &message, opts).map(|_| ()));
    });

    let res = rx.recv_timeout(Duration::from_secs(2));
    let res = res.expect("APPEND still writing 2 s after a 200 ms deadline");
    let err = res.unwrap_err();

    assert!(err.is_connection_lost(), "{err:?}");
    assert!(
        matches!(
            err,
            ImapClientError::Command(ImapCommandError {
                command: "APPEND",
                failure: ImapCommandFailure::Send(ImapSendError::Net(NetError::TimedOut)),
            })
        ),
        "{err:?}"
    );
}

/// An error leaving the stream inside a response, or a literal half
/// sent, loses the connection: the next command would read the rest.
#[test]
fn connection_is_lost_mid_response() {
    let bytes = || ImapSendError::MessageTooLong(Secret::new(Box::from(&b"* 1 FETCH"[..])));
    let budget = io_imap::send::ImapSendBudget::default();

    let noop = |err| ImapCommandError {
        command: "NOOP",
        failure: ImapCommandFailure::Send(err),
    };

    for err in [
        ImapClientError::from(noop(bytes())),
        ImapClientError::from(noop(ImapSendError::ResponseTooLong(budget))),
        ImapClientError::from(ImapMessageFetchStreamError::MissingTagged),
        ImapClientError::from(ImapMessageFetchStreamBatchError::MissingTagged),
        ImapClientError::from(ImapMessageAppendStreamError::ShortMessage),
    ] {
        assert!(err.is_connection_lost(), "{err:?}");
    }
}

/// What `status()` and `is_connection_lost()` answer for one error.
type Answers = (Option<StatusKind>, bool);

/// A NO, a BAD, a BYE, a missing completion, a lost stream and a
/// decoding failure, built as a command builds them from its
/// exchange.
fn failures() -> [ImapCommandError; 6] {
    let answers: [&[u8]; 6] = [
        b"A1 NO [TRYCREATE] refused\r\n",
        b"A1 BAD refused\r\n",
        b"* BYE going down\r\n",
        b"+ go ahead\r\n",
        b"",
        b"A1 ?\r\n",
    ];

    answers.map(|answer| {
        let steps = [Step::Write(b"A1 NOOP\r\n"), Step::Read(answer)];
        script(imap_noop(IO, HANDLE), &steps).unwrap_err()
    })
}

fn assert_answers<E>(
    errs: impl IntoIterator<Item = E>,
    answers: impl IntoIterator<Item = Answers>,
    wrap: impl Fn(E) -> ImapClientError,
) {
    for (err, (status, lost)) in errs.into_iter().zip(answers) {
        let err = wrap(err);
        let kind = err.status().map(|status| status.kind);

        assert_eq!(status, kind, "status of {err:?}");
        assert_eq!(lost, err.is_connection_lost(), "lost on {err:?}");
    }
}

fn assert_seen(wrap: impl Fn(ImapCommandError) -> ImapClientError) {
    assert_answers(failures(), SEEN, wrap);
}

fn assert_chained(wrap: impl Fn(ImapCommandError) -> ImapClientError) {
    assert_answers(failures(), CHAINED, wrap);
}

#[test]
fn failures_are_the_six_a_command_meets() {
    let [no, bad, bye, missing, eof, decoding] = failures().map(|err| err.failure);

    assert!(matches!(no, ImapCommandFailure::No(status) if status.code == Some(Code::TryCreate)));
    assert!(matches!(bad, ImapCommandFailure::Bad(_)));
    assert!(matches!(bye, ImapCommandFailure::Bye(text) if text == "going down"));
    assert!(matches!(missing, ImapCommandFailure::MissingTagged));
    assert!(matches!(eof, ImapCommandFailure::Send(ImapSendError::Eof)));

    let ImapCommandFailure::Send(decoding) = decoding else {
        panic!("expected a send error, got {decoding:?}");
    };
    assert!(matches!(decoding, ImapSendError::DecodingFailure(_)));
}

/// Every variant wrapping a command error, crossed with the six
/// failures of a command.
#[test]
fn a_command_error_answers_status_and_connection_lost() {
    use ImapAuthenticateError as Auth;
    use ImapClientError as Client;
    use ImapMailboxWatchError as Watch;
    use ImapMessageSortError as Sort;
    use ImapSessionOpenError as Session;

    assert_seen(Client::Command);
    assert_seen(|err| Client::Login(ImapLoginError::Command(err)));
    assert_seen(|err| Client::Capability(ImapCapabilityGetError::Command(err)));
    assert_seen(|err| Client::MessageSort(Sort::Command(err)));
    assert_seen(|err| Client::MessageFetch(ImapMessageFetchError::Command(err)));
    assert_seen(|err| Client::MessageAppendStream(ImapMessageAppendStreamError::Command(err)));
    assert_seen(|err| Client::MessageThread(ImapMessageThreadError::Command(err)));

    assert_seen(|err| Client::MessageSort(Sort::Search(err)));
    assert_seen(|err| Client::MessageSort(Sort::Fetch(ImapMessageFetchError::Command(err))));

    assert_seen(|err| Client::Authenticate(Auth::Anonymous(ImapAuthAnonymousError::Command(err))));
    assert_seen(|err| Client::Authenticate(Auth::Login(ImapAuthLoginError::Command(err))));
    assert_seen(|err| Client::Authenticate(Auth::Plain(ImapAuthPlainError::Command(err))));
    assert_seen(|err| {
        Client::Authenticate(Auth::Oauthbearer(ImapAuthOauthbearerError::Command(err)))
    });
    assert_seen(|err| Client::Authenticate(Auth::Xoauth2(ImapAuthXoauth2Error::Command(err))));
    #[cfg(feature = "scram")]
    assert_seen(|err| {
        Client::Authenticate(Auth::ScramSha256(ImapAuthScramSha256Error::Command(err)))
    });

    assert_seen(|err| {
        Client::SessionOpen(Session::Capability(ImapCapabilityGetError::Command(err)))
    });
    assert_seen(|err| Client::SessionOpen(Session::Login(ImapLoginError::Command(err))));
    assert_seen(|err| {
        Client::SessionOpen(Session::AuthAnonymous(ImapAuthAnonymousError::Command(err)))
    });
    assert_seen(|err| Client::SessionOpen(Session::AuthLogin(ImapAuthLoginError::Command(err))));
    assert_seen(|err| Client::SessionOpen(Session::AuthPlain(ImapAuthPlainError::Command(err))));
    assert_seen(|err| {
        Client::SessionOpen(Session::AuthOauthbearer(ImapAuthOauthbearerError::Command(
            err,
        )))
    });
    assert_seen(|err| {
        Client::SessionOpen(Session::AuthXoauth2(ImapAuthXoauth2Error::Command(err)))
    });
    #[cfg(feature = "scram")]
    assert_seen(|err| {
        Client::SessionOpen(Session::AuthScramSha256(ImapAuthScramSha256Error::Command(
            err,
        )))
    });

    assert_seen(|err| Client::MailboxWatch(Watch::Examine(err)));
    assert_seen(|err| Client::MailboxWatch(Watch::Fetch(ImapMessageFetchError::Command(err))));
    assert_seen(|err| Client::MailboxWatch(Watch::Idle(ImapIdleError::Command(err))));
    assert_seen(|err| Client::MailboxWatch(Watch::Enable(err)));
}

/// A CAPABILITY or ID chained after a greeting, a login or an
/// authentication answers neither question, but for a lost stream.
#[test]
fn a_chained_command_error_answers_for_a_lost_stream_only() {
    use ImapAuthenticateError as Auth;
    use ImapClientError as Client;
    use ImapSessionOpenError as Session;

    let greeting = |err| ImapGreetingGetError::Capability(ImapCapabilityGetError::Command(err));
    assert_chained(|err| Client::Greeting(greeting(err)));
    assert_chained(|err| Client::SessionOpen(Session::Greeting(greeting(err))));

    let capability = |err| ImapLoginError::Capability(ImapCapabilityGetError::Command(err));
    let id = ImapLoginError::ServerId;
    assert_chained(|err| Client::Login(capability(err)));
    assert_chained(|err| Client::Login(id(err)));
    assert_chained(|err| Client::SessionOpen(Session::Login(capability(err))));
    assert_chained(|err| Client::SessionOpen(Session::Login(id(err))));

    let capability = |err| ImapAuthAnonymousError::Capability(ImapCapabilityGetError::Command(err));
    let id = ImapAuthAnonymousError::ServerId;
    assert_chained(|err| Client::Authenticate(Auth::Anonymous(capability(err))));
    assert_chained(|err| Client::Authenticate(Auth::Anonymous(id(err))));

    let capability = |err| ImapAuthLoginError::Capability(ImapCapabilityGetError::Command(err));
    let id = ImapAuthLoginError::ServerId;
    assert_chained(|err| Client::Authenticate(Auth::Login(capability(err))));
    assert_chained(|err| Client::Authenticate(Auth::Login(id(err))));

    let capability = |err| ImapAuthPlainError::Capability(ImapCapabilityGetError::Command(err));
    let id = ImapAuthPlainError::ServerId;
    assert_chained(|err| Client::Authenticate(Auth::Plain(capability(err))));
    assert_chained(|err| Client::Authenticate(Auth::Plain(id(err))));
    assert_chained(|err| Client::SessionOpen(Session::AuthPlain(capability(err))));
    assert_chained(|err| Client::SessionOpen(Session::AuthPlain(id(err))));

    let capability =
        |err| ImapAuthOauthbearerError::Capability(ImapCapabilityGetError::Command(err));
    let id = ImapAuthOauthbearerError::ServerId;
    assert_chained(|err| Client::Authenticate(Auth::Oauthbearer(capability(err))));
    assert_chained(|err| Client::Authenticate(Auth::Oauthbearer(id(err))));

    let capability = |err| ImapAuthXoauth2Error::Capability(ImapCapabilityGetError::Command(err));
    let id = ImapAuthXoauth2Error::ServerId;
    assert_chained(|err| Client::Authenticate(Auth::Xoauth2(capability(err))));
    assert_chained(|err| Client::Authenticate(Auth::Xoauth2(id(err))));

    #[cfg(feature = "scram")]
    {
        let capability =
            |err| ImapAuthScramSha256Error::Capability(ImapCapabilityGetError::Command(err));
        let id = ImapAuthScramSha256Error::ServerId;
        assert_chained(|err| Client::Authenticate(Auth::ScramSha256(capability(err))));
        assert_chained(|err| Client::Authenticate(Auth::ScramSha256(id(err))));
    }
}

/// The variants of every error with its own shape, and the variants
/// of the client's own.
#[test]
fn an_error_of_its_own_shape_answers_status_and_connection_lost() {
    use ImapAuthenticateError as Auth;
    use ImapClientError as Client;
    use ImapGreetingGetError as Greeting;
    use ImapIdleError as Idle;
    use ImapMailboxWatchError as Watch;
    use ImapMessageFetchStreamBatchError as Batch;
    use ImapMessageFetchStreamError as Stream;
    use ImapRawError as Raw;
    use ImapSessionOpenError as Session;
    use ImapStartTlsError as StartTls;

    let refused = |kind| ImapStatusError {
        kind,
        code: None,
        text: "refused".into(),
    };
    let octets = || Secret::new(Box::from(&b"* ?"[..]));
    let text = || String::from("going down");
    let broken = || io::Error::from(io::ErrorKind::BrokenPipe);
    let cram = SaslMechanism::CramMd5;
    let uid = NonZeroU32::MIN;

    let logout = |answer: &[u8]| {
        let steps = [Step::Write(b"A1 LOGOUT\r\n"), Step::Read(answer)];
        Client::Logout(script(imap_logout(IO, HANDLE), &steps).unwrap_err())
    };

    let rows = [
        (logout(b"* BYE bye\r\nA1 NO refused\r\n"), NO),
        (logout(b"* BYE bye\r\nA1 BAD refused\r\n"), BAD),
        (logout(b"A1 OK done\r\n"), KEPT),
        (logout(b""), LOST),
        (logout(b"A1 ?\r\n"), KEPT),
        (Client::Greeting(Greeting::Bye(text())), LOST),
        (Client::Greeting(Greeting::Eof), LOST),
        (Client::Greeting(Greeting::DecodingFailure(octets())), KEPT),
        (Client::Greeting(Greeting::MessageTooLong(octets())), KEPT),
        (Client::Greeting(Greeting::Net(NetError::Eof)), LOST),
        (Client::StartTls(StartTls::No(text())), KEPT),
        (Client::StartTls(StartTls::Bad(text())), KEPT),
        (Client::StartTls(StartTls::Bye(text())), LOST),
        (Client::StartTls(StartTls::Eof), LOST),
        (Client::StartTls(StartTls::LineTooLong(1)), KEPT),
        (Client::StartTls(StartTls::Injection), KEPT),
        (Client::StartTls(StartTls::Net(NetError::Eof)), LOST),
        (Client::Raw(Raw::NoCommand), KEPT),
        (Client::Raw(Raw::MissingTag), KEPT),
        (Client::Raw(Raw::DuplicateTag(text())), KEPT),
        (Client::Raw(Raw::IncompleteCommand), KEPT),
        (Client::Raw(Raw::Eof), LOST),
        (Client::Raw(Raw::ResponseTooLong(1)), KEPT),
        (Client::Raw(Raw::MessageTooLong), KEPT),
        (Client::Raw(Raw::Net(NetError::Eof)), LOST),
        (
            Client::MessageFetchStream(Stream::No(refused(StatusKind::No))),
            NO,
        ),
        (
            Client::MessageFetchStream(Stream::Bad(refused(StatusKind::Bad))),
            BAD,
        ),
        (Client::MessageFetchStream(Stream::Bye(text())), LOST),
        (Client::MessageFetchStream(Stream::MissingTagged), LOST),
        (Client::MessageFetchStream(Stream::ShortBody), LOST),
        (Client::MessageFetchStream(Stream::UnexpectedLiteral), LOST),
        (Client::MessageFetchStream(Stream::LineTooLong(1)), LOST),
        (
            Client::MessageFetchStream(Stream::LiteralTooLong { len: 2, max: 1 }),
            LOST,
        ),
        (Client::MessageFetchStream(Stream::Net(NetError::Eof)), LOST),
        (
            Client::MessageFetchStreamBatch(Batch::No(refused(StatusKind::No))),
            NO,
        ),
        (
            Client::MessageFetchStreamBatch(Batch::Bad(refused(StatusKind::Bad))),
            BAD,
        ),
        (Client::MessageFetchStreamBatch(Batch::Bye(text())), LOST),
        (Client::MessageFetchStreamBatch(Batch::MissingTagged), LOST),
        (Client::MessageFetchStreamBatch(Batch::ShortBody), LOST),
        (Client::MessageFetchStreamBatch(Batch::UidMissing), LOST),
        (Client::MessageFetchStreamBatch(Batch::LineTooLong(1)), LOST),
        (
            Client::MessageFetchStreamBatch(Batch::LiteralTooLong {
                uid: 1,
                len: 2,
                max: 1,
            }),
            LOST,
        ),
        (Client::MessageFetchStreamBatch(Batch::UidRepeated(1)), LOST),
        (
            Client::MessageFetchStreamBatch(Batch::Net(NetError::Eof)),
            LOST,
        ),
        (
            Client::MessageAppendStream(ImapMessageAppendStreamError::ShortMessage),
            LOST,
        ),
        (Client::MessageSort(ImapMessageSortError::MissingData), KEPT),
        (
            Client::MessageSort(ImapMessageSortError::InvalidSequenceSet),
            KEPT,
        ),
        (
            Client::MessageFetch(ImapMessageFetchError::MissingData),
            KEPT,
        ),
        (
            Client::MessageThread(ImapMessageThreadError::MissingData),
            KEPT,
        ),
        (
            Client::Capability(ImapCapabilityGetError::MissingCapability),
            KEPT,
        ),
        (Client::Authenticate(Auth::UnsupportedMechanism(cram)), KEPT),
        (
            Client::Authenticate(Auth::Oauthbearer(ImapAuthOauthbearerError::NoWithError {
                info: text(),
                err: text(),
            })),
            KEPT,
        ),
        (
            Client::Authenticate(Auth::Xoauth2(ImapAuthXoauth2Error::NoWithError {
                info: text(),
                err: text(),
            })),
            KEPT,
        ),
        (
            Client::Authenticate(Auth::Plain(ImapAuthPlainError::ExpectedContinuationRequest)),
            KEPT,
        ),
        (
            Client::Authenticate(Auth::Plain(ImapAuthPlainError::UnexpectedOk)),
            KEPT,
        ),
        (Client::SessionOpen(Session::StartTlsOverTls), KEPT),
        (Client::SessionOpen(Session::StartTlsOverUnix), KEPT),
        (Client::SessionOpen(Session::StartTlsInjection), KEPT),
        (
            Client::SessionOpen(Session::UnsupportedMechanism(cram)),
            KEPT,
        ),
        (Client::SessionOpen(Session::UrlMissingHost(text())), KEPT),
        (
            Client::SessionOpen(Session::UrlUnsupportedScheme(text(), text())),
            KEPT,
        ),
        (Client::SessionOpen(Session::Net(NetError::Eof)), LOST),
        (
            Client::SessionOpen(Session::StartTls(StartTls::No(text()))),
            KEPT,
        ),
        (
            Client::SessionOpen(Session::StartTls(StartTls::Bad(text()))),
            KEPT,
        ),
        (
            Client::SessionOpen(Session::StartTls(StartTls::Bye(text()))),
            LOST,
        ),
        (Client::SessionOpen(Session::StartTls(StartTls::Eof)), LOST),
        (
            Client::SessionOpen(Session::StartTls(StartTls::LineTooLong(1))),
            KEPT,
        ),
        (
            Client::SessionOpen(Session::StartTls(StartTls::Injection)),
            KEPT,
        ),
        (
            Client::SessionOpen(Session::StartTls(StartTls::Net(NetError::Eof))),
            LOST,
        ),
        (
            Client::SessionOpen(Session::Greeting(Greeting::Bye(text()))),
            LOST,
        ),
        (Client::SessionOpen(Session::Greeting(Greeting::Eof)), LOST),
        (
            Client::SessionOpen(Session::Greeting(Greeting::DecodingFailure(octets()))),
            KEPT,
        ),
        (
            Client::SessionOpen(Session::Greeting(Greeting::MessageTooLong(octets()))),
            KEPT,
        ),
        (
            Client::SessionOpen(Session::Greeting(Greeting::Net(NetError::Eof))),
            LOST,
        ),
        (Client::MailboxWatch(Watch::MissingUidValidity), KEPT),
        (
            Client::MailboxWatch(Watch::UidValidityChanged {
                known: uid,
                seen: uid,
            }),
            KEPT,
        ),
        (
            Client::MailboxWatch(Watch::Idle(Idle::UnexpectedTagged)),
            KEPT,
        ),
        (
            Client::MailboxWatch(Watch::Idle(Idle::ExpectedContinuationRequest)),
            KEPT,
        ),
        (Client::MailboxWatch(Watch::Idle(Idle::Eof)), LOST),
        (
            Client::MailboxWatch(Watch::Idle(Idle::DecodingFailure(octets()))),
            KEPT,
        ),
        (
            Client::MailboxWatch(Watch::Idle(Idle::MessageTooLong(octets()))),
            KEPT,
        ),
        (Client::Io(broken()), LOST),
        (Client::QresyncNotSupported, KEPT),
        (Client::InvalidModSeq, KEPT),
        (Client::MessageTooLong(1), KEPT),
        (
            Client::AlpnConflict {
                tls: vec![text()],
                session: Vec::new(),
            },
            KEPT,
        ),
        (Client::ProfileUnsupported(NetProfile(1)), KEPT),
        (Client::Transport(Box::new(broken())), LOST),
        (Client::ConnectionLost, LOST),
    ];

    let (errs, answers): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
    assert_answers(errs, answers, |err| err);
}
