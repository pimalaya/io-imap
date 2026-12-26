//! # Server session
//!
//! Tests for the I/O-free server session: RFC example sessions replayed
//! byte for byte, the client coroutines of this crate run against it in
//! memory, literals and limits.

#![cfg(feature = "server")]

use std::pin::pin;
#[cfg(feature = "client")]
use std::{future::Future, time::Duration};

#[cfg(feature = "client")]
use io_free::vocab;
use io_free::{
    buffer::{Handle, ReadBuffer},
    io::Io,
    pump::{Pump, PumpState},
};
use io_imap::{
    codec::{ResponseCodec, decode::Decoder},
    server::*,
    types::{
        command::{Command, CommandBody},
        core::Text,
        mailbox::Mailbox,
        response::{Bye, Capability, Code, CodeOther, Response},
    },
};
#[cfg(feature = "client")]
use io_imap::{
    coroutine::IMAP_TAG_LEN,
    rfc2177::idle::*,
    rfc3501::{append::*, fetch::*, greeting::*, login::*, logout::*, select::*},
    sasl::auth_plain::*,
    types::{
        fetch::{MacroOrMessageDataItemNames, MessageDataItemName},
        sequence::SequenceSet,
    },
};
use io_net::{NetAnswer, NetError, NetRead};
#[cfg(feature = "client")]
use io_net::{NetReadParams, NetWrite, NetWriteParams};
#[cfg(feature = "client")]
use io_random::RandomBytes;
#[cfg(feature = "client")]
use io_time::TimeNow;
use secrecy::ExposeSecret;

#[cfg(feature = "client")]
const IO: Io<Peer> = Io::new();

const H: Handle = Handle(0);

/// One answer to a read of the session.
#[derive(Clone)]
enum Feed {
    /// The bytes read, empty on EOF.
    Bytes(Vec<u8>),
    /// The read interrupted, then what to push.
    Push(Vec<&'static str>),
}

/// The session under test, the bytes it wrote, and what it asked.
///
/// A running session lends its state to no one, so each feed replays every
/// feed so far in a fresh session, stopped at the read past the last.
struct Link {
    opts: ImapServerSessionOptions,
    feeds: Vec<Feed>,
    server: ImapServerSession,
    seen: usize,
    written: Vec<u8>,
    writes: Vec<String>,
    commands: Vec<&'static str>,
    idle_push: Vec<&'static str>,
    refusal: ImapServerVerdict,
    events: Vec<&'static str>,
    closed: bool,
    greeting: String,
}

impl Link {
    fn new(opts: ImapServerSessionOptions) -> Self {
        let mut link = Self {
            server: ImapServerSession::new(opts.clone()),
            opts,
            feeds: Vec::new(),
            seen: 0,
            written: Vec::new(),
            writes: Vec::new(),
            commands: Vec::new(),
            idle_push: Vec::new(),
            refusal: ImapServerVerdict::Reject,
            events: Vec::new(),
            closed: false,
            greeting: String::new(),
        };

        link.replay();
        link.greeting = String::from_utf8(std::mem::take(&mut link.written)).unwrap();
        link
    }

    fn plain() -> Self {
        Self::new(ImapServerSessionOptions {
            login_disabled: false,
            capabilities: vec![
                Capability::Imap4Rev1,
                Capability::Idle,
                Capability::Enable,
                Capability::CondStore,
                Capability::QResync,
                Capability::LiteralPlus,
            ],
            ..Default::default()
        })
    }

    fn feed(&mut self, feed: Feed) {
        self.feeds.push(feed);
        self.replay();
    }

    fn replay(&mut self) {
        self.server = ImapServerSession::new(self.opts.clone());
        self.writes.clear();
        self.commands.clear();
        self.events.clear();

        let mut output = Vec::new();
        let mut feeds = self.feeds.iter();
        let mut push = Vec::new();
        let mut buffer = ReadBuffer::new(1024, 1024 * 1024);
        let serve = pin!(self.server.serve(Io::<ImapServer>::new(), H));
        let mut pump = Pump::<ImapServer, _, _>::new(serve, &mut buffer);

        loop {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(result) => {
                    result.expect("the session ends well");
                    self.closed = true;
                    break;
                }
            };

            match request {
                ImapServerYield::Read(params) => match feeds.next() {
                    None => break,
                    Some(Feed::Push(lines)) => {
                        push = lines.iter().map(|line| response(line)).collect();
                        answer.fail::<NetRead>(NetError::Interrupted);
                    }
                    Some(Feed::Bytes(bytes)) => {
                        let spare = answer.spare(params.handle).expect("room to read");
                        spare[..bytes.len()].copy_from_slice(bytes);
                        answer.filled(params.handle, bytes.len());
                    }
                },
                ImapServerYield::Write(params) => {
                    self.writes
                        .push(String::from_utf8_lossy(&params.bytes).into_owned());
                    output.extend(params.bytes);
                    answer.reply(ImapServerOutput::Write(Ok(())));
                }
                ImapServerYield::TlsAccept(_) => {
                    self.events.push("starttls");
                    answer.reply(ImapServerOutput::TlsAccept(Ok(())));
                }
                ImapServerYield::Command(params) => {
                    self.commands.push(params.command.body.name());
                    let mut responses = backend(&params.command);

                    if let CommandBody::List { .. } = params.command.body {
                        responses.pop();
                    }

                    answer.reply(ImapServerOutput::Command(responses));
                }
                ImapServerYield::CommandNext(tag) => {
                    self.events.push("next");
                    let completion = format!("{} OK LIST completed\r\n", tag.as_ref());
                    let responses = vec![response(&completion)];
                    answer.reply(ImapServerOutput::CommandNext(responses));
                }
                ImapServerYield::Login(params) => {
                    let ok = params.username == "alice"
                        && matches!(params.password.expose_secret(), "pencil" | "pässwörd");
                    answer.reply(ImapServerOutput::Login(match ok {
                        true => ImapServerVerdict::Accept,
                        false => self.refusal.clone(),
                    }));
                }
                ImapServerYield::Authenticate(creds) => {
                    let ok = creds.authcid == "alice" && creds.password.expose_secret() == "pencil";
                    answer.reply(ImapServerOutput::Authenticate(match ok {
                        true => ImapServerVerdict::Accept,
                        false => self.refusal.clone(),
                    }));
                }
                ImapServerYield::Idle(()) => {
                    self.events.push("idle");
                    let push = self.idle_push.iter().map(|line| response(line)).collect();
                    answer.reply(ImapServerOutput::Idle(push));
                }
                ImapServerYield::IdleDone(()) => {
                    self.events.push("idle done");
                    answer.reply(ImapServerOutput::IdleDone(()));
                }
                ImapServerYield::Push(()) => {
                    let push = std::mem::take(&mut push);
                    answer.reply(ImapServerOutput::Push(push));
                }
            }
        }

        self.written.extend_from_slice(&output[self.seen..]);
        self.seen = output.len();
    }

    fn send(&mut self, input: &[u8]) -> String {
        self.feed(Feed::Bytes(input.to_vec()));
        String::from_utf8(std::mem::take(&mut self.written)).unwrap()
    }

    /// Interrupts the pending read to push `lines`.
    fn push(&mut self, lines: &[&'static str]) -> String {
        self.feed(Feed::Push(lines.to_vec()));
        String::from_utf8(std::mem::take(&mut self.written)).unwrap()
    }
}

/// A fake mailbox store answering the commands the session hands out.
fn backend(command: &Command<'static>) -> Vec<Response<'static>> {
    let tag = command.tag.as_ref();
    let name = command.body.name();

    let lines: Vec<String> = match &command.body {
        CommandBody::Select { mailbox, .. } if *mailbox != Mailbox::Inbox => {
            vec![format!("{tag} NO Mailbox does not exist\r\n")]
        }
        CommandBody::Select { .. } | CommandBody::Examine { .. } => vec![
            "* 18 EXISTS\r\n".into(),
            "* FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n".into(),
            "* OK [UIDVALIDITY 3857529045] UIDs valid\r\n".into(),
            format!("{tag} OK [READ-WRITE] {name} completed\r\n"),
        ],
        CommandBody::Fetch { .. } => vec![
            "* 12 FETCH (FLAGS (\\Seen) RFC822.SIZE 4286 BODY[] {5}\r\nhello)\r\n".into(),
            format!("{tag} OK FETCH completed\r\n"),
        ],
        CommandBody::Store { .. } => vec![
            "* 12 FETCH (FLAGS (\\Seen \\Deleted))\r\n".into(),
            format!("{tag} OK STORE completed\r\n"),
        ],
        CommandBody::List { .. } => vec![
            "* LIST () \"/\" INBOX\r\n".into(),
            format!("{tag} OK LIST completed\r\n"),
        ],
        CommandBody::Append { .. } => {
            vec![format!(
                "{tag} OK [APPENDUID 38505 3955] APPEND completed\r\n"
            )]
        }
        _ => vec![format!("{tag} OK {name} completed\r\n")],
    };

    lines.iter().map(|line| response(line)).collect()
}

fn response(line: &str) -> Response<'static> {
    let (rest, response) = ResponseCodec::new()
        .decode_static(line.as_bytes())
        .expect("valid response");
    assert!(rest.is_empty());
    response
}

#[test]
fn rfc3501_example_session() {
    let mut link = Link::plain();
    let greeting = link.greeting.clone();
    assert!(greeting.starts_with("* OK [CAPABILITY IMAP4REV1 "));
    assert!(greeting.contains(" AUTH=PLAIN AUTH=LOGIN SASL-IR] "));
    assert!(greeting.ends_with("IMAP server ready\r\n"));

    let out = link.send(b"a001 login mrc secret\r\n");
    assert_eq!(
        "a001 NO [AUTHENTICATIONFAILED] Authentication failed\r\n",
        out
    );
    assert_eq!(&ImapServerState::NotAuthenticated, link.server.state());

    let out = link.send(b"a001 login alice pencil\r\n");
    assert!(out.starts_with("a001 OK [CAPABILITY IMAP4REV1 "));
    assert!(!out.contains("AUTH="));
    assert!(out.ends_with("] LOGIN completed\r\n"));
    assert_eq!(&ImapServerState::Authenticated, link.server.state());

    let out = link.send(b"a002 select inbox\r\n");
    assert_eq!(
        "* 18 EXISTS\r\n\
         * FLAGS (\\Answered \\Flagged \\Deleted \\Seen \\Draft)\r\n\
         * OK [UIDVALIDITY 3857529045] UIDs valid\r\n\
         a002 OK [READ-WRITE] SELECT completed\r\n",
        out
    );
    assert!(matches!(
        link.server.state(),
        ImapServerState::Selected {
            mailbox: Mailbox::Inbox,
            read_only: false
        }
    ));

    let out = link.send(b"a003 fetch 12 full\r\n");
    assert_eq!(
        "* 12 FETCH (FLAGS (\\Seen) RFC822.SIZE 4286 BODY[] {5}\r\nhello)\r\n\
         a003 OK FETCH completed\r\n",
        out
    );

    let out = link.send(b"a005 store 12 +flags \\deleted\r\n");
    assert_eq!(
        "* 12 FETCH (FLAGS (\\Seen \\Deleted))\r\na005 OK STORE completed\r\n",
        out
    );

    let out = link.send(b"a006 logout\r\n");
    assert_eq!("* BYE Logging out\r\na006 OK LOGOUT completed\r\n", out);
    assert!(link.closed);
    assert_eq!(&ImapServerState::Logout, link.server.state());
    assert_eq!(vec!["SELECT", "FETCH", "STORE"], link.commands);
}

#[test]
fn rfc2177_idle_example() {
    let mut link = Link::plain();
    link.idle_push = vec!["* 4 EXISTS\r\n"];
    link.send(b"A001 LOGIN alice pencil\r\nA002 SELECT INBOX\r\n");

    let out = link.send(b"A003 IDLE\r\n");
    assert_eq!("+ idling\r\n* 4 EXISTS\r\n", out);
    assert_eq!(vec!["idle"], link.events);

    let out = link.send(b"DONE\r\n");
    assert_eq!("A003 OK IDLE terminated\r\n", out);
    assert_eq!(vec!["idle", "idle done"], link.events);

    let out = link.send(b"A004 NOOP\r\n");
    assert_eq!("A004 OK NOOP completed\r\n", out);
}

#[test]
fn idle_ended_by_anything_but_done_is_bad() {
    let mut link = Link::plain();
    link.send(b"A001 LOGIN alice pencil\r\n");
    link.send(b"A002 IDLE\r\n");

    let out = link.send(b"A003 NOOP\r\n");
    assert_eq!("A002 BAD Expected DONE\r\n", out);
}

#[test]
fn pipelined_commands_are_answered_in_order() {
    let mut link = Link::plain();
    let out = link.send(b"1 LOGIN alice pencil\r\n2 SELECT INBOX\r\n3 NOOP\r\n4 CHECK\r\n");
    let tags: Vec<&str> = out
        .lines()
        .filter(|line| !line.starts_with('*'))
        .map(|line| line.split(' ').next().unwrap())
        .collect();
    assert_eq!(vec!["1", "2", "3", "4"], tags);
    assert_eq!(vec!["SELECT", "NOOP", "CHECK"], link.commands);
}

#[test]
fn commands_invalid_in_the_state_are_bad() {
    let mut link = Link::plain();

    let out = link.send(b"A1 SELECT INBOX\r\n");
    assert_eq!("A1 BAD Command invalid in this state\r\n", out);

    link.send(b"A2 LOGIN alice pencil\r\n");
    let out = link.send(b"A3 FETCH 1 FLAGS\r\n");
    assert_eq!("A3 BAD Command invalid in this state\r\n", out);

    let out = link.send(b"A4 LOGIN alice pencil\r\n");
    assert_eq!("A4 BAD Command invalid in this state\r\n", out);

    let out = link.send(b"A5 BLURDYBLOOP\r\n");
    assert_eq!("A5 BAD Invalid command\r\n", out);
    assert!(link.commands.is_empty());
}

#[test]
fn a_failed_select_deselects() {
    let mut link = Link::plain();
    link.send(b"A1 LOGIN alice pencil\r\nA2 SELECT INBOX\r\n");

    let out = link.send(b"A3 SELECT Nope\r\n");
    assert_eq!("A3 NO Mailbox does not exist\r\n", out);
    assert_eq!(&ImapServerState::Authenticated, link.server.state());

    link.send(b"A4 EXAMINE INBOX\r\n");
    assert!(matches!(
        link.server.state(),
        ImapServerState::Selected {
            read_only: true,
            ..
        }
    ));

    link.send(b"A5 CLOSE\r\n");
    assert_eq!(&ImapServerState::Authenticated, link.server.state());
}

#[test]
fn authenticate_plain_with_and_without_initial_response() {
    let mut link = Link::plain();
    let out = link.send(b"A1 AUTHENTICATE PLAIN AGFsaWNlAHBlbmNpbA==\r\n");
    assert!(out.starts_with("A1 OK [CAPABILITY "));
    assert_eq!(&ImapServerState::Authenticated, link.server.state());

    let mut link = Link::plain();
    let out = link.send(b"A1 AUTHENTICATE PLAIN\r\n");
    assert_eq!("+ \r\n", out);
    let out = link.send(b"AGFsaWNlAHdyb25n\r\n");
    assert_eq!(
        "A1 NO [AUTHENTICATIONFAILED] Authentication failed\r\n",
        out
    );
}

/// The wrong credentials of a LOGIN and of an AUTHENTICATE.
const WRONG: [&[u8]; 2] = [
    b"A1 LOGIN alice wrong\r\nA2 NOOP\r\n",
    b"A1 AUTHENTICATE PLAIN AGFsaWNlAHdyb25n\r\nA2 NOOP\r\n",
];

#[test]
fn a_host_unable_to_check_credentials_says_why() {
    for input in WRONG {
        let mut link = Link::plain();
        link.refusal = ImapServerVerdict::No {
            code: Some(Code::Other(CodeOther::unvalidated(b"UNAVAILABLE"))),
            text: Text::unvalidated("Try again later"),
        };

        assert_eq!(
            "A1 NO [UNAVAILABLE] Try again later\r\nA2 OK NOOP completed\r\n",
            link.send(input)
        );
        assert_eq!(&ImapServerState::NotAuthenticated, link.server.state());
        assert!(!link.closed);
    }
}

#[test]
fn a_host_ends_the_session_on_credentials() {
    for input in WRONG {
        let mut link = Link::plain();
        link.refusal = ImapServerVerdict::Bye(Bye {
            code: None,
            text: Text::unvalidated("Too many failed sign-ins"),
        });

        assert_eq!("* BYE Too many failed sign-ins\r\n", link.send(input));
        assert_eq!(&ImapServerState::Logout, link.server.state());
        assert!(link.commands.is_empty());
        assert!(link.closed);
    }
}

#[test]
fn authenticate_login_and_cancel() {
    let mut link = Link::plain();
    assert_eq!(
        "+ VXNlcm5hbWU6\r\n",
        link.send(b"A1 AUTHENTICATE LOGIN\r\n")
    );
    assert_eq!("+ UGFzc3dvcmQ6\r\n", link.send(b"YWxpY2U=\r\n"));
    let out = link.send(b"cGVuY2ls\r\n");
    assert!(out.starts_with("A1 OK [CAPABILITY "));

    let mut link = Link::plain();
    link.send(b"A1 AUTHENTICATE LOGIN\r\n");
    assert_eq!("A1 BAD AUTHENTICATE cancelled\r\n", link.send(b"*\r\n"));

    let mut link = Link::plain();
    link.send(b"A1 AUTHENTICATE LOGIN\r\n");
    assert_eq!("A1 BAD Invalid SASL response\r\n", link.send(b"!!!\r\n"));

    let out = link.send(b"A2 AUTHENTICATE CRAM-MD5\r\n");
    assert_eq!("A2 NO Unsupported mechanism\r\n", out);
}

#[test]
fn plaintext_login_is_disabled_until_starttls() {
    let mut link = Link::new(ImapServerSessionOptions {
        starttls: true,
        ..Default::default()
    });
    let greeting = link.greeting.clone();
    assert!(greeting.contains("STARTTLS LOGINDISABLED]"));
    assert!(!greeting.contains("AUTH="));

    let out = link.send(b"A1 LOGIN alice pencil\r\n");
    assert_eq!("A1 NO [PRIVACYREQUIRED] LOGIN disabled\r\n", out);

    let out = link.send(b"A2 STARTTLS\r\nA3 LOGIN injected command\r\n");
    assert_eq!("A2 OK Begin TLS negotiation now\r\n", out);
    assert_eq!(vec!["starttls"], link.events);
    assert!(link.server.tls());

    let out = link.send(b"A4 CAPABILITY\r\n");
    assert!(out.starts_with("* CAPABILITY IMAP4REV1 AUTH=PLAIN AUTH=LOGIN SASL-IR\r\n"));

    let out = link.send(b"A5 LOGIN alice pencil\r\n");
    assert!(out.starts_with("A5 OK [CAPABILITY"));
}

#[test]
fn preauth_greeting_starts_authenticated() {
    let link = Link::new(ImapServerSessionOptions {
        preauth: true,
        ..Default::default()
    });
    let greeting = link.greeting.clone();
    assert!(greeting.starts_with("* PREAUTH [CAPABILITY IMAP4REV1] "));
    assert_eq!(&ImapServerState::Authenticated, link.server.state());
}

#[test]
fn enable_records_what_is_advertised() {
    let mut link = Link::plain();
    link.send(b"A1 LOGIN alice pencil\r\n");

    let out = link.send(b"A2 ENABLE QRESYNC UTF8=ACCEPT X-UNKNOWN\r\n");
    assert_eq!("* ENABLED QRESYNC\r\nA2 OK ENABLE completed\r\n", out);
    let enabled = link.server.enabled();
    assert!(enabled.qresync && enabled.condstore);
    assert!(!enabled.utf8_accept && !enabled.imap4rev2);

    let out = link.send(b"A3 ENABLE CONDSTORE\r\n");
    assert_eq!("* ENABLED\r\nA3 OK ENABLE completed\r\n", out);
}

#[test]
fn synchronising_literal_gets_a_continuation() {
    let mut link = Link::plain();

    let out = link.send(b"A1 LOGIN {5}\r\n");
    assert_eq!("+ Ready for literal data\r\n", out);
    let out = link.send(b"alice {6}\r\n");
    assert_eq!("+ Ready for literal data\r\n", out);
    let out = link.send(b"pencil\r\n");
    assert!(out.starts_with("A1 OK [CAPABILITY "));
}

#[test]
fn non_synchronising_literal_needs_literal_plus() {
    let mut link = Link::plain();
    let out = link.send(b"A1 LOGIN {5+}\r\nalice {6+}\r\npencil\r\n");
    assert!(out.starts_with("A1 OK [CAPABILITY "));

    let mut link = Link::new(ImapServerSessionOptions {
        login_disabled: false,
        ..Default::default()
    });
    let out = link.send(b"A1 LOGIN {5+}\r\nalice {6+}\r\npencil\r\n");
    assert_eq!(
        "A1 BAD Literal too large\r\n* BYE Literal too large\r\n",
        out
    );
    assert!(link.closed);
}

#[test]
fn literal_minus_takes_small_non_synchronising_literals_only() {
    let opts = ImapServerSessionOptions {
        login_disabled: false,
        capabilities: vec![Capability::Imap4Rev1, Capability::LiteralMinus],
        ..Default::default()
    };

    let mut link = Link::new(opts.clone());
    let out = link.send(b"A1 LOGIN {5+}\r\nalice pencil\r\n");
    assert!(out.starts_with("A1 OK [CAPABILITY "));
    link.send(b"A2 CREATE {4097+}\r\n");
    assert!(link.closed);
}

#[test]
fn oversized_synchronising_literal_is_refused_and_the_session_goes_on() {
    let mut link = Link::plain();
    link.send(b"A1 LOGIN alice pencil\r\n");

    let out = link.send(b"A2 APPEND INBOX {1073741824}\r\n");
    assert_eq!("A2 BAD Literal too large\r\n", out);

    let out = link.send(b"A3 NOOP\r\n");
    assert_eq!("A3 OK NOOP completed\r\n", out);
}

/// A command chaining literals, each within the limit, is held to four
/// lines before authentication: a stranger makes the server keep no more.
#[test]
fn a_command_before_authentication_is_held_to_four_lines() {
    let chained = |link: &mut Link, tag: &str| {
        let mut out = link.send(format!("{tag} ID ({{180}}\r\n").as_bytes());
        for _ in 0..4 {
            assert_eq!("+ Ready for literal data\r\n", out);
            let literal = "x".repeat(180);
            out = link.send(format!("{literal} {{180}}\r\n").as_bytes());
        }
        out
    };

    let mut link = Link::new(ImapServerSessionOptions {
        login_disabled: false,
        max_line_len: 200,
        ..Default::default()
    });
    let out = chained(&mut link, "A1");
    assert_eq!("A1 BAD Literal too large\r\n", out);

    link.send(b"A2 LOGIN alice pencil\r\n");
    let out = chained(&mut link, "A3");
    assert_eq!("+ Ready for literal data\r\n", out);
}

#[test]
fn literals_before_authentication_are_held_to_the_line_limit() {
    let mut link = Link::plain();
    let out = link.send(b"A1 LOGIN alice {70000}\r\n");
    assert_eq!("A1 BAD Literal too large\r\n", out);
    assert!(!link.closed);
}

#[test]
fn appended_literal_reaches_the_caller() {
    let mut link = Link::plain();
    link.send(b"A1 LOGIN alice pencil\r\n");

    let out = link.send(b"A2 APPEND INBOX (\\Seen) {11}\r\n");
    assert_eq!("+ Ready for literal data\r\n", out);
    let out = link.send(b"hello world\r\n");
    assert_eq!("A2 OK [APPENDUID 38505 3955] APPEND completed\r\n", out);
    assert_eq!(vec!["APPEND"], link.commands);
}

#[test]
fn a_line_over_the_limit_ends_the_session() {
    let mut link = Link::new(ImapServerSessionOptions {
        max_line_len: 64,
        ..Default::default()
    });

    let out = link.send(&[b'a'; 65]);
    assert_eq!("* BYE Line too long\r\n", out);
    assert!(link.closed);

    let mut link = Link::new(ImapServerSessionOptions {
        max_line_len: 64,
        ..Default::default()
    });
    let mut line = vec![b'a'; 70];
    line.extend(b"\r\n");
    let out = link.send(&line);
    assert_eq!("* BYE Line too long\r\n", out);
}

#[test]
fn byte_by_byte_input_frames_the_same() {
    let mut link = Link::plain();
    let input = b"A1 LOGIN {5}\r\nalice pencil\r\nA2 SELECT INBOX\r\nA3 LOGOUT\r\n";
    let mut out = String::new();

    for byte in input {
        out.push_str(&link.send(&[*byte]));
    }

    assert!(out.starts_with("+ Ready for literal data\r\nA1 OK "));
    assert!(out.ends_with("* BYE Logging out\r\nA3 OK LOGOUT completed\r\n"));
    assert_eq!(vec!["SELECT"], link.commands);
}

#[test]
fn eof_closes_without_bye() {
    let mut link = Link::plain();
    let out = link.send(b"");
    assert_eq!("", out);
    assert!(link.closed);
}

#[test]
fn caller_bye_closes_the_session() {
    let mut link = Link::new(ImapServerSessionOptions::default());
    let out = link.push(&["* BYE Server shutting down\r\n"]);
    assert_eq!("* BYE Server shutting down\r\n", out);
    assert!(link.closed);
    assert_eq!(&ImapServerState::Logout, link.server.state());
}

#[test]
fn an_interrupted_read_pushes_what_the_host_has() {
    let mut link = Link::plain();
    link.send(b"A1 LOGIN alice pencil\r\nA2 SELECT INBOX\r\nA3 IDLE\r\n");

    assert_eq!("", link.push(&[]));
    assert_eq!("* 5 EXISTS\r\n", link.push(&["* 5 EXISTS\r\n"]));
    assert_eq!("A3 OK IDLE terminated\r\n", link.send(b"DONE\r\n"));

    assert_eq!("", link.send(b"A4 NO"));
    assert_eq!("* 6 EXISTS\r\n", link.push(&["* 6 EXISTS\r\n"]));
    assert_eq!("A4 OK NOOP completed\r\n", link.send(b"OP\r\n"));
}

#[test]
fn pending_command_waits_for_its_completion() {
    let mut link = Link::new(ImapServerSessionOptions {
        preauth: true,
        ..Default::default()
    });

    let out = link.send(b"A1 LIST \"\" *\r\nA2 NOOP\r\n");
    assert_eq!(
        "* LIST () \"/\" INBOX\r\nA1 OK LIST completed\r\nA2 OK NOOP completed\r\n",
        out
    );
    assert_eq!(vec!["next"], link.events);
    assert_eq!("* LIST () \"/\" INBOX\r\n", link.writes[1]);
}

#[test]
fn a_session_serves_once() {
    let mut link = Link::plain();
    link.send(b"");
    assert!(link.closed);

    let serve = pin!(link.server.serve(Io::<ImapServer>::new(), H));
    let mut buffer = ReadBuffer::new(1024, 1024);
    let mut pump = Pump::<ImapServer, _, _>::new(serve, &mut buffer);

    let PumpState::Complete(Err(ImapServerError::Closed)) = pump.resume() else {
        panic!("a session serving again asks nothing");
    };
}

#[cfg(feature = "client")]
vocab! {
    Peer, PeerYield, PeerOutput {
        Read(NetRead),
        Write(NetWrite),
        Random(RandomBytes),
        Now(TimeNow),
        Emit(ImapIdleEmit),
    }
}

/// The client end of a [`Link`]: its read buffer, kept from one command to
/// the next, the tags it gave, and the IDLE events handed over to it.
#[cfg(feature = "client")]
struct Client {
    buffer: ReadBuffer,
    tags: usize,
    events: usize,
    interrupt: bool,
}

#[cfg(feature = "client")]
impl Client {
    fn new() -> Self {
        Self {
            buffer: ReadBuffer::new(1024, 1024 * 1024),
            tags: 0,
            events: 0,
            interrupt: false,
        }
    }

    /// Runs `coroutine` against the server of `link`: each write is fed to
    /// the server, each read takes what it wrote, tags are drawn `A1`,
    /// `A2` and so on, and the clock stands still.
    ///
    /// An IDLE event handed over interrupts the next read, as a host
    /// stopping an IDLE does.
    fn run<F, T, E>(&mut self, link: &mut Link, coroutine: F) -> T
    where
        F: Future<Output = Result<T, E>>,
        E: std::fmt::Debug,
    {
        let coroutine = pin!(coroutine);
        let mut pump = Pump::<Peer, F, _>::new(coroutine, &mut self.buffer);

        let output = loop {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            match request {
                PeerYield::Random(len) => {
                    assert_eq!(len, IMAP_TAG_LEN, "the client draws tags only");
                    self.tags += 1;
                    let octets = (self.tags as u64).to_be_bytes().to_vec();
                    answer.reply(PeerOutput::Random(Ok(octets)));
                }
                PeerYield::Write(NetWriteParams { bytes, .. }) => {
                    link.feed(Feed::Bytes(bytes));
                    answer.reply(PeerOutput::Write(Ok(())));
                }
                PeerYield::Read(_) if self.interrupt => {
                    self.interrupt = false;
                    answer.fail::<NetRead>(NetError::Interrupted);
                }
                PeerYield::Read(NetReadParams { handle, .. }) => {
                    assert!(!link.written.is_empty(), "client waits on a silent server");
                    let spare = answer.spare(handle).expect("read buffer full");
                    let n = spare.len().min(link.written.len());
                    spare[..n].copy_from_slice(&link.written[..n]);
                    link.written.drain(..n);
                    answer.filled(handle, n);
                }
                PeerYield::Now(()) => answer.reply(PeerOutput::Now(Duration::ZERO)),
                PeerYield::Emit(event) => {
                    self.events += event.data.len();
                    self.interrupt = true;
                    answer.reply(PeerOutput::Emit(()));
                }
            }
        };

        output.expect("coroutine succeeds")
    }
}

#[cfg(feature = "client")]
#[test]
fn client_coroutines_against_the_server() {
    let mut link = Link::plain();
    let mut client = Client::new();

    link.written = link.greeting.clone().into_bytes();

    let greeting = client.run(&mut link, imap_greeting_get(IO, H, Default::default()));
    assert!(greeting.capability.contains(&Capability::LiteralPlus));

    let login = imap_login(IO, H, "alice", "pencil", Default::default());
    let caps = client.run(&mut link, login);
    assert!(caps.contains(&Capability::Idle));
    assert_eq!(&ImapServerState::Authenticated, link.server.state());

    let select = imap_mailbox_select(IO, H, Mailbox::Inbox, Default::default());
    let selected = client.run(&mut link, select);
    assert_eq!(Some(18), selected.data.exists);

    let set: SequenceSet = "12".try_into().unwrap();
    let items = MacroOrMessageDataItemNames::MessageDataItemNames(vec![MessageDataItemName::Flags]);
    let fetch = imap_message_fetch(IO, H, set, items, Default::default());
    let fetched = client.run(&mut link, fetch);
    assert_eq!(1, fetched.data.len());

    let message = b"Subject: hi\r\n\r\nhello\r\n";
    let append = imap_message_append(IO, H, Mailbox::Inbox, message, Default::default());
    let appended = client.run(&mut link, append);
    assert_eq!(Some((38505, 3955)), appended.1);

    let opts = ImapMessageAppendOptions {
        non_sync: true,
        ..Default::default()
    };
    let append = imap_message_append(IO, H, Mailbox::Inbox, b"x\r\n", opts);
    client.run(&mut link, append);

    client.run(&mut link, imap_logout(IO, H));
    assert!(link.closed);
    assert_eq!(vec!["SELECT", "FETCH", "APPEND", "APPEND"], link.commands);
}

#[cfg(feature = "client")]
#[test]
fn client_literal_login_against_the_server() {
    let mut link = Link::plain();
    let mut client = Client::new();
    link.written = link.greeting.clone().into_bytes();
    client.run(&mut link, imap_greeting_get(IO, H, Default::default()));

    let login = imap_login(IO, H, "alice", "pässwörd", Default::default());
    client.run(&mut link, login);
    assert_eq!(&ImapServerState::Authenticated, link.server.state());
}

/// The server pushes one EXISTS with its continuation request: the IDLE
/// hands it over, the host then interrupts the wait, and DONE ends the
/// IDLE.
#[cfg(feature = "client")]
#[test]
fn client_idle_against_the_server() {
    let mut link = Link::plain();
    let mut client = Client::new();
    link.idle_push = vec!["* 19 EXISTS\r\n"];
    link.written = link.greeting.clone().into_bytes();
    client.run(&mut link, imap_greeting_get(IO, H, Default::default()));

    let opts = ImapAuthPlainOptions {
        initial_request: true,
        ..Default::default()
    };
    client.run(
        &mut link,
        imap_auth_plain(IO, H, None, "alice", "pencil", opts),
    );
    let select = imap_mailbox_select(IO, H, Mailbox::Inbox, Default::default());
    client.run(&mut link, select);

    let idle = async {
        let idling = imap_idle(IO, H, Default::default()).await?;
        imap_idle_done(IO, H, idling).await
    };
    let done = client.run(&mut link, idle);

    assert!(done.is_empty());
    assert_eq!(1, client.events);
    assert_eq!(vec!["idle", "idle done"], link.events);
}
