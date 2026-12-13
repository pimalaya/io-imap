//! # Commands
//!
//! The commands of the extension traits on the scripted catalogues: the
//! session they open and lose, the bodies they stream through the body
//! module, the watch handing its events to the watch module; then what
//! the error of every command says.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

use core::{
    future::Future,
    num::NonZeroU32,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use alloc::{boxed::Box, string::String, vec::Vec};

use std::{error::Error, io};

use io_free::{
    buffer::{Handle, HostBuffers},
    io::Io,
    run::RunAsync,
};
#[cfg(feature = "scram")]
use io_imap::rfc7677::auth_scram_sha_256::*;
use io_imap::{
    client::{
        ImapBodyRun, ImapRun, ImapRunAsync, ImapSession, ImapWatchRun, error::ImapClientError,
    },
    coroutine::*,
    rfc2177::idle::*,
    rfc3501::{
        append_stream::*, authenticate::*, capability::*, fetch::*, fetch_stream::*,
        fetch_stream_batch::*, greeting::*, login::*, logout::*, noop::*, raw::*, starttls::*,
    },
    rfc5256::{sort::*, thread::*},
    rfc7628::auth_oauthbearer::*,
    sasl::{auth_anonymous::*, auth_login::*, auth_plain::*, auth_xoauth2::*},
    send::*,
    session::*,
    types::{
        flag::Flag,
        mailbox::Mailbox,
        response::{Code, StatusKind},
        secret::Secret,
    },
    watch::*,
};
use io_net::{NetAsk, NetError, NetOutOfStep, connect::NetEndpoint};
use io_random::RandomError;
use io_sasl::{
    login::SaslLoginCreds,
    mechanism::{Sasl, SaslMechanism},
};
use secrecy::SecretString;

use crate::scripted::{HANDLE, Step, blocking, futures, replies, script, unread};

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

/// The transport of the sessions opened on the scripted catalogue.
fn transport() -> ImapSessionTransport {
    ImapSessionTransport::Tcp {
        host: String::from("imap.example.org"),
        port: 143,
    }
}

/// Polls `future` once, with a waker doing nothing.
fn poll_once<F: Future>(future: F) -> Poll<F::Output> {
    let future = pin!(future);
    future.poll(&mut Context::from_waker(Waker::noop()))
}

/// Polls `future` until it completes.
fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());

    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
}

/// A session opens on the stream the net module connected, and its
/// commands run there, tagged by the tag module.
#[test]
fn an_opened_session_runs_its_commands_on_its_stream() {
    let mut app = blocking::App::new(&());
    app.modules.net.script([
        b"* OK [CAPABILITY IMAP4rev1] ready\r\n".as_slice(),
        b"* 3 EXISTS\r\nA1 OK done\r\n",
    ]);

    let (mut session, capability) = app
        .imap_session_open(&transport(), None, Default::default())
        .unwrap();

    let endpoint = NetEndpoint::Tcp {
        host: String::from("imap.example.org"),
        port: 143,
    };
    assert_eq!(app.modules.net.seen, [format!("connect {endpoint:?} 0")]);
    assert_eq!(
        capability,
        [io_imap::types::response::Capability::Imap4Rev1]
    );
    assert_eq!(session, ImapSession::new(Handle(0)));

    let updates = app.imap_noop(&mut session).unwrap();
    assert_eq!(Some(3), updates.data.exists);
    assert_eq!(b"A1 NOOP\r\n".as_slice(), app.modules.net.written());
}

/// A tag the random module cannot draw fails the command before a byte
/// is written, the random error as its source, and keeps the session:
/// the next command, its tag drawn, runs.
#[test]
fn a_tag_never_drawn_fails_the_command_unwritten() {
    let (mut app, mut session) = replies([b"A1 OK done\r\n".as_slice()]);
    app.modules.random.unavailable = true;

    let err = app.imap_noop(&mut session).unwrap_err();

    assert!(
        matches!(
            &err,
            ImapClientError::Command(ImapCommandError {
                command: "NOOP",
                failure: ImapCommandFailure::Send(ImapSendError::Random(RandomError::Unavailable)),
            })
        ),
        "{err:?}"
    );
    assert_eq!(
        chain(&err),
        [
            "IMAP NOOP failed",
            "Draw IMAP command tag error",
            "No secure source of random bytes on the host",
        ]
    );
    assert_eq!(None, err.status());
    assert!(!err.is_connection_lost(), "{err:?}");
    assert!(!session.is_lost());
    assert!(app.modules.net.written().is_empty());

    app.modules.random.unavailable = false;
    app.imap_noop(&mut session).unwrap();
    assert_eq!(b"A1 NOOP\r\n".as_slice(), app.modules.net.written());
}

/// The same for a streamed FETCH, which draws its tag itself.
#[test]
fn a_tag_never_drawn_fails_a_streamed_fetch_unwritten() {
    let (mut app, mut session) = replies([]);
    app.modules.random.unavailable = true;

    let err = app
        .imap_message_fetch_stream(&mut session, NonZeroU32::MIN, Default::default())
        .unwrap_err();

    assert!(
        matches!(
            &err,
            ImapClientError::MessageFetchStream(ImapMessageFetchStreamError::Random(
                RandomError::Unavailable
            ))
        ),
        "{err:?}"
    );
    assert_eq!(None, err.status());
    assert!(!err.is_connection_lost(), "{err:?}");
    assert!(app.modules.net.written().is_empty());
}

/// The same for STARTTLS, which draws its tag after the greeting.
#[test]
fn a_tag_never_drawn_fails_starttls_unwritten() {
    let mut app = blocking::App::new(&());
    app.modules.random.unavailable = true;
    app.modules.net.script([b"* OK ready\r\n".as_slice()]);

    let opts = ImapSessionOpenOptions {
        starttls: true,
        ..Default::default()
    };
    let err = app.imap_session_open(&transport(), None, opts).unwrap_err();

    assert!(
        matches!(
            err,
            ImapClientError::SessionOpen(ImapSessionOpenError::StartTls(
                ImapStartTlsError::Random(RandomError::Unavailable)
            ))
        ),
        "{err:?}"
    );
    assert!(app.modules.net.written().is_empty());
}

/// A session whose greeting ends it closes the stream it connected,
/// which the application never got the handle of.
#[test]
fn a_session_failing_to_start_closes_its_stream() {
    let mut app = blocking::App::new(&());
    app.modules.net.script([b"* BYE too busy\r\n".as_slice()]);

    let err = app
        .imap_session_open(&transport(), None, Default::default())
        .unwrap_err();

    assert!(matches!(err, ImapClientError::SessionOpen(_)), "{err:?}");
    assert_eq!(app.modules.net.seen.len(), 2);
    assert_eq!(app.modules.net.seen[1], "close 0");
}

/// SCRAM credentials with no client nonce open a session with one drawn
/// from the catalogue's random module: 18 bytes in base64, carried by the
/// client-first-message.
#[cfg(feature = "scram")]
#[test]
fn an_empty_scram_nonce_is_drawn_from_the_random_module() {
    use base64_codec::codec::Base64Codec;

    let mut app = blocking::App::new(&());
    let greeting = b"* OK [CAPABILITY IMAP4rev1 AUTH=SCRAM-SHA-256 SASL-IR] ready\r\n";
    app.modules
        .net
        .script([greeting.as_slice(), b"A1 NO denied\r\n"]);

    let opened = app.imap_session_open(&transport(), Some(scram()), Default::default());
    let err = opened.unwrap_err();

    let mut client_first = Vec::new();
    let bare = b"n,,n=alice,r=AAECAwQFBgcICQoLDA0ODxAR";
    Base64Codec::default().encode_vec(bare, &mut client_first);
    let mut command = b"A1 AUTHENTICATE SCRAM-SHA-256 ".to_vec();
    command.extend(client_first);
    command.extend(b"\r\n");

    assert!(!err.is_connection_lost(), "{err:?}");
    assert_eq!(app.modules.random.asked, [18]);
    assert_eq!(
        String::from_utf8_lossy(&app.modules.net.written()),
        String::from_utf8_lossy(&command)
    );
}

/// The same, run by `imap_authenticate` on a session opened without
/// credentials.
#[cfg(feature = "scram")]
#[test]
fn an_empty_scram_nonce_is_drawn_on_authenticate() {
    let mut app = blocking::App::new(&());
    let greeting = b"* OK [CAPABILITY IMAP4rev1 AUTH=SCRAM-SHA-256] ready\r\n";
    app.modules
        .net
        .script([greeting.as_slice(), b"A1 NO denied\r\n"]);

    let (mut session, _) = app
        .imap_session_open(&transport(), None, Default::default())
        .unwrap();
    let authenticated = app.imap_authenticate(&mut session, scram(), Default::default());

    assert!(authenticated.is_err(), "{authenticated:?}");
    assert_eq!(app.modules.random.asked, [18]);
    assert_eq!(
        app.modules.net.written(),
        b"A1 AUTHENTICATE SCRAM-SHA-256\r\n"
    );
}

/// A random module failing fails the SCRAM exchange before AUTHENTICATE
/// is written: the session start fails and its stream is closed.
#[cfg(feature = "scram")]
#[test]
fn a_random_module_failing_writes_no_authenticate() {
    let mut app = blocking::App::new(&());
    app.modules.random.unavailable = true;
    let greeting = b"* OK [CAPABILITY IMAP4rev1 AUTH=SCRAM-SHA-256 SASL-IR] ready\r\n";
    app.modules.net.script([greeting.as_slice()]);

    let opened = app.imap_session_open(&transport(), Some(scram()), Default::default());
    let err = opened.unwrap_err();

    assert!(
        matches!(
            err,
            ImapClientError::SessionOpen(ImapSessionOpenError::AuthScramSha256(
                ImapAuthScramSha256Error::Random(RandomError::Unavailable)
            ))
        ),
        "{err:?}"
    );
    assert!(!err.is_connection_lost(), "{err:?}");
    assert!(app.modules.net.written().is_empty());
    assert_eq!(app.modules.net.seen[1], "close 0");
}

/// SCRAM-SHA-256 credentials with no client nonce.
#[cfg(feature = "scram")]
fn scram() -> Sasl {
    use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

    Sasl::ScramSha256(SaslScramCreds {
        username: String::from("alice"),
        password: SecretString::from("secret"),
        nonce: Vec::new(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    })
}

/// A command failing on its stream loses the session: the commands
/// after it are refused unwritten, never answered by the rest of the
/// response of the one that failed.
#[test]
fn a_lost_session_refuses_every_command_unwritten() {
    let (mut app, mut session) = replies([b"* LIST () \"/\" Ghost\r\n".as_slice()]);
    app.modules.net.fail = Some(NetError::TimedOut);

    let err = app.imap_noop(&mut session).unwrap_err();
    assert!(err.is_connection_lost(), "{err:?}");
    assert!(session.is_lost());

    let again = app.imap_noop(&mut session).unwrap_err();
    assert!(
        matches!(again, ImapClientError::ConnectionLost),
        "{again:?}"
    );
    assert_eq!(b"A1 NOOP\r\n".as_slice(), app.modules.net.written());
    assert_eq!(0, app.modules.net.read_count);
}

/// A refusal of the server keeps the session, as a refused QRESYNC
/// SELECT does, unwritten.
#[test]
fn a_refused_command_keeps_the_session() {
    let (mut app, mut session) = replies([
        b"A1 NO [TRYCREATE] refused\r\n".as_slice(),
        b"A2 OK done\r\n",
    ]);

    let err = app
        .imap_mailbox_delete(&mut session, Mailbox::Inbox)
        .unwrap_err();
    assert!(!err.is_connection_lost(), "{err:?}");

    let uid_validity = NonZeroU32::MIN;
    let select =
        app.imap_mailbox_select_qresync(&mut session, Mailbox::Inbox, uid_validity, 1, &[]);
    assert!(matches!(select, Err(ImapClientError::QresyncNotSupported)));

    app.imap_noop(&mut session).unwrap();
    assert!(!session.is_lost());
    assert_eq!(
        b"A1 DELETE INBOX\r\nA2 NOOP\r\n".as_slice(),
        app.modules.net.written()
    );
}

/// A run dropped mid-command, as an async timeout drops it, leaves its
/// stream out of step: the next command fails on it, unwritten, and
/// loses the session.
#[test]
fn a_run_dropped_mid_command_loses_the_session() {
    let mut app = futures::App::new(&());
    let mut session = ImapSession::new(HANDLE);
    app.modules.net.hang = true;

    assert!(poll_once(app.imap_noop(&mut session)).is_pending());
    assert!(app.buffers.out_of_step(HANDLE));

    let err = block_on(app.imap_noop(&mut session)).unwrap_err();
    let out_of_step = err
        .source()
        .and_then(Error::source)
        .and_then(Error::source)
        .and_then(|err| err.downcast_ref::<NetOutOfStep>());

    assert_eq!(Some(&NetOutOfStep), out_of_step, "{err:?}");
    assert!(err.is_connection_lost(), "{err:?}");
    assert!(session.is_lost());
    assert_eq!(b"A1 NOOP\r\n".as_slice(), app.modules.net.written());

    block_on(app.run(|io| io.close(HANDLE))).unwrap();
    assert!(!app.buffers.out_of_step(HANDLE));
}

/// The futures of the commands are `Send`, a command borrowing its
/// arguments across the exchange included, so a task spawns them.
#[test]
fn a_command_future_is_send() {
    fn assert_send<T: Send>(value: T) -> T {
        value
    }

    let mut app = futures::App::new(&());
    let mut session = ImapSession::new(HANDLE);
    app.modules
        .net
        .script([b"* CAPABILITY IMAP4rev1 MOVE\r\nA1 OK done\r\n".as_slice()]);

    let password = SecretString::from("secret");
    let login = app.imap_login(&mut session, "alice", &password, Default::default());
    let capability = block_on(assert_send(login)).unwrap();

    assert_eq!(2, capability.len());
}

/// `imap_authenticate` runs the SASL exchange of the credentials, LOGIN
/// credentials included, where `imap_login` sends the LOGIN command.
#[test]
fn authenticate_runs_sasl_and_login_the_command() {
    let (mut app, mut session) = replies([
        b"+ VXNlcm5hbWU6\r\n".as_slice(),
        b"+ UGFzc3dvcmQ6\r\n",
        b"A1 OK done\r\n",
        b"A2 OK done\r\n",
    ]);
    let sasl = Sasl::Login(SaslLoginCreds {
        username: String::from("alice"),
        password: SecretString::from("secret"),
    });

    app.imap_authenticate(&mut session, sasl, Default::default())
        .unwrap();

    let password = SecretString::from("secret");
    app.imap_login(&mut session, "alice", &password, Default::default())
        .unwrap();

    let written = b"A1 AUTHENTICATE LOGIN\r\nYWxpY2U=\r\nc2VjcmV0\r\nA2 LOGIN alice secret\r\n";
    assert_eq!(written.as_slice(), app.modules.net.written());
}

/// The octets read with the line announcing the body reach the sink as
/// they are; the rest is read off the stream by the body module, the
/// bytes past the body left for the response.
#[test]
fn a_streamed_fetch_moves_its_body_through_the_body_module() {
    let (mut app, mut session) = replies([
        b"* 1 FETCH (BODY[] {11}\r\nhello".as_slice(),
        b" world)\r\nA1 OK done\r\n",
    ]);
    let id = NonZeroU32::MIN;

    app.imap_message_fetch_stream(&mut session, id, Default::default())
        .unwrap();

    let bodies = &app.modules.body.sink.bodies;
    assert_eq!(bodies, &[(None, b"hello world".to_vec())]);
    assert_eq!(2, app.modules.net.read_count);
    assert!(unread(&mut app.buffers).is_empty());
}

/// A batched FETCH starts each body with the UID of its message.
#[test]
fn a_batched_fetch_starts_each_body_with_its_uid() {
    let (mut app, mut session) = replies([
        b"* 1 FETCH (UID 7 BODY[] {3}\r\nab".as_slice(),
        b"c)\r\n* 2 FETCH (UID 8 BODY[] {2}\r\nde)\r\nA1 OK done\r\n",
    ]);
    let set = "1:2".try_into().unwrap();

    app.imap_message_fetch_stream_batch(&mut session, set, Default::default())
        .unwrap();

    let sink = &app.modules.body.sink;
    let expected = [(Some(7), b"abc".to_vec()), (Some(8), b"de".to_vec())];
    assert_eq!(sink.bodies, expected);
    assert_eq!(2, sink.ended);
}

/// A streamed APPEND writes the message the body module reads.
#[test]
fn a_streamed_append_reads_its_message_from_the_body_module() {
    let (mut app, mut session) =
        replies([b"+ go\r\n".as_slice(), b"A1 OK [APPENDUID 1 9] done\r\n"]);
    app.modules.body.sink.source.extend(b"hello");

    let (_, appenduid) = app
        .imap_message_append_stream(&mut session, Mailbox::Inbox, 5, Default::default())
        .unwrap();

    assert_eq!(Some((1, 9)), appenduid);
    assert!(app.modules.body.sink.source.is_empty());
    assert_eq!(
        b"A1 APPEND INBOX {5}\r\nhello\r\n".as_slice(),
        app.modules.net.written()
    );
}

/// A message shorter than announced fails the APPEND and loses the
/// session: the server still waits for the rest of the literal.
#[test]
fn a_short_streamed_message_loses_the_session() {
    let (mut app, mut session) = replies([b"+ go\r\n".as_slice()]);
    app.modules.body.sink.source.extend(b"hel");

    let err = app
        .imap_message_append_stream(&mut session, Mailbox::Inbox, 5, Default::default())
        .unwrap_err();

    assert!(err.is_connection_lost(), "{err:?}");
    assert!(session.is_lost());
}

/// A sink failing fails the command with its error as a source, the
/// stream left mid-response.
#[test]
fn a_failing_sink_fails_the_command_with_its_error() {
    let (mut app, mut session) =
        replies([b"* 1 FETCH (BODY[] {5}\r\nhello)\r\nA1 OK done\r\n".as_slice()]);
    let full = io::Error::other("disk full");
    app.modules.body.sink.fail = Some(NetError::failed(full));

    let err = app
        .imap_message_fetch_stream(&mut session, NonZeroU32::MIN, Default::default())
        .unwrap_err();

    let mut source = err.source();
    let mut disk_full = false;

    while let Some(err) = source {
        disk_full |= err.to_string() == "disk full";
        source = err.source();
    }

    assert!(disk_full, "{err:?}");
    assert!(session.is_lost());
}

#[cfg(target_pointer_width = "64")]
#[test]
fn a_streamed_append_over_u32_fails_before_writing() {
    let (mut app, mut session) = replies([]);
    let len = u32::MAX as usize + 101;

    let err = app
        .imap_message_append_stream(&mut session, Mailbox::Inbox, len, Default::default())
        .unwrap_err();

    assert!(matches!(err, ImapClientError::MessageTooLong(n) if n == len));
    assert!(app.modules.net.written().is_empty());
    assert!(!session.is_lost());
}

/// A resumed polling watch hands what changed meanwhile to the watch
/// module, tells it the mailbox open, and ends at the sleep the time
/// module interrupts.
#[test]
fn a_watch_hands_its_events_to_the_watch_module() {
    let (mut app, mut session) = replies([
        b"* 2 EXISTS\r\n* OK [UIDVALIDITY 1700] v\r\nA1 OK [READ-ONLY] done\r\n".as_slice(),
        b"* 1 FETCH (UID 1 FLAGS ())\r\n* 2 FETCH (UID 2 FLAGS ())\r\nA2 OK done\r\n",
    ]);

    let mut state = Some(ImapMailboxWatchState {
        uid_validity: NonZeroU32::new(1700).unwrap(),
        highest_mod_seq: 0,
        flags: [(NonZeroU32::MIN, Vec::<Flag>::new())].into(),
    });
    let opts = ImapMailboxWatchOptions {
        poll: Some(Duration::from_secs(60)),
        ..Default::default()
    };

    let idling = app
        .imap_mailbox_watch(&mut session, &[], Mailbox::Inbox, &mut state, opts)
        .unwrap();

    assert!(idling.is_none());
    assert!(app.modules.watch.opened);
    assert!(matches!(
        app.modules.watch.events.as_slice(),
        [ImapMailboxWatchEvent::EnvelopeAdded { uid, .. }] if uid.get() == 2
    ));
    assert_eq!(app.modules.time.slept, [Duration::from_secs(60)]);
    assert_eq!(2, state.unwrap().flags.len());
}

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
fn connection_is_lost_on_eof_bye_and_host_error() {
    let eof = ImapAuthPlainError::Command(ImapCommandError {
        command: "AUTHENTICATE PLAIN",
        failure: ImapCommandFailure::Send(ImapSendError::Eof),
    });
    let bye = ImapIdleError::Command(ImapCommandError {
        command: "IDLE",
        failure: ImapCommandFailure::Bye("going down".into()),
    });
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

/// A CAPABILITY chained after a greeting, a login or an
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
    assert_chained(|err| Client::Login(capability(err)));
    assert_chained(|err| Client::SessionOpen(Session::Login(capability(err))));

    let capability = |err| ImapAuthAnonymousError::Capability(ImapCapabilityGetError::Command(err));
    assert_chained(|err| Client::Authenticate(Auth::Anonymous(capability(err))));

    let capability = |err| ImapAuthLoginError::Capability(ImapCapabilityGetError::Command(err));
    assert_chained(|err| Client::Authenticate(Auth::Login(capability(err))));

    let capability = |err| ImapAuthPlainError::Capability(ImapCapabilityGetError::Command(err));
    assert_chained(|err| Client::Authenticate(Auth::Plain(capability(err))));
    assert_chained(|err| Client::SessionOpen(Session::AuthPlain(capability(err))));

    let capability =
        |err| ImapAuthOauthbearerError::Capability(ImapCapabilityGetError::Command(err));
    assert_chained(|err| Client::Authenticate(Auth::Oauthbearer(capability(err))));

    let capability = |err| ImapAuthXoauth2Error::Capability(ImapCapabilityGetError::Command(err));
    assert_chained(|err| Client::Authenticate(Auth::Xoauth2(capability(err))));

    #[cfg(feature = "scram")]
    {
        let capability =
            |err| ImapAuthScramSha256Error::Capability(ImapCapabilityGetError::Command(err));
        assert_chained(|err| Client::Authenticate(Auth::ScramSha256(capability(err))));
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
        (
            Client::StartTls(StartTls::Random(RandomError::Unavailable)),
            KEPT,
        ),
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
            Client::MessageFetchStream(Stream::Random(RandomError::Unavailable)),
            KEPT,
        ),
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
            Client::MessageFetchStreamBatch(Batch::Random(RandomError::Unavailable)),
            KEPT,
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
        (Client::QresyncNotSupported, KEPT),
        (Client::InvalidModSeq, KEPT),
        (Client::MessageTooLong(1), KEPT),
        (Client::ConnectionLost, LOST),
    ];

    let (errs, answers): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
    assert_answers(errs, answers, |err| err);
}

/// The URL errors of a session open, met before any connection.
#[cfg(feature = "url")]
#[test]
fn a_url_error_answers_status_and_connection_lost() {
    use ImapClientError as Client;
    use ImapSessionOpenError as Session;

    let text = || String::from("imap.example.org");
    let rows = [
        (Client::SessionOpen(Session::UrlMissingHost(text())), KEPT),
        (
            Client::SessionOpen(Session::UrlUnsupportedScheme(text(), text())),
            KEPT,
        ),
    ];

    let (errs, answers): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
    assert_answers(errs, answers, |err| err);
}

/// The messages of `err` and of its sources, outermost first.
fn chain(err: &ImapClientError) -> Vec<String> {
    let mut chain = Vec::new();
    let mut level: Option<&dyn Error> = Some(err);

    while let Some(err) = level {
        chain.push(err.to_string());
        level = err.source();
    }

    chain
}
