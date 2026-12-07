//! # Command failures
//!
//! How a command fails through a client: the messages of its error,
//! level by level, the status behind it and whether the connection is
//! lost.

#![cfg(feature = "std")]

mod scripted;

use std::{borrow::Cow, error::Error};

use io_imap::{
    client::{HANDLE, IO, ImapClient, error::ImapClientError},
    rfc3501::{
        append::ImapMessageAppendOptions,
        authenticate::{ImapAuthenticateError, ImapAuthenticateOptions},
        login::{ImapLoginError, ImapLoginOptions},
    },
    rfc4315::appenduid::imap_append_uid,
    rfc5256::sort::{ImapMessageSortError, ImapMessageSortOptions},
    sasl::auth_plain::ImapAuthPlainError,
    types::{
        core::{Literal, Vec1},
        extensions::{
            binary::LiteralOrLiteral8,
            enable::CapabilityEnable,
            sort::{SortCriterion, SortKey},
            thread::ThreadingAlgorithm,
        },
        fetch::{Macro, MacroOrMessageDataItemNames},
        flag::{Flag, StoreType},
        mailbox::{ListMailbox, Mailbox},
        response::StatusKind,
        search::SearchKey,
        sequence::SequenceSet,
        status::StatusDataItemName,
    },
};
use io_sasl::{
    login::SaslLoginCreds, mechanism::Sasl, rfc4505::anonymous::SaslAnonymousCreds,
    rfc4616::plain::SaslPlainCreds, rfc7628::oauthbearer::SaslOauthbearerCreds,
    xoauth2::SaslXoauth2Creds,
};
#[cfg(feature = "scram")]
use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};
use secrecy::SecretString;

use crate::scripted::Replies;

const KEPT: Answers = (None, false);

const LOST: Answers = (None, true);

const NO: Failure = Failure {
    reply: "{tag} NO [TRYCREATE] refused\r\n",
    detail: ": NO refused",
    source: None,
    answers: (Some(StatusKind::No), false),
};

const BAD: Failure = Failure {
    reply: "{tag} BAD refused\r\n",
    detail: ": BAD refused",
    source: None,
    answers: (Some(StatusKind::Bad), false),
};

const BYE: Failure = Failure {
    reply: "* BYE going down\r\n",
    detail: ": BYE going down",
    source: None,
    answers: LOST,
};

const UNCOMPLETED: Failure = Failure {
    reply: "+ go ahead\r\n",
    detail: ": server did not return a tagged response",
    source: None,
    answers: KEPT,
};

const EOF: Failure = Failure {
    reply: "",
    detail: "",
    source: Some("Reached unexpected EOF on IMAP stream"),
    answers: LOST,
};

const UNDECODABLE: Failure = Failure {
    reply: "{tag} ?\r\n",
    detail: "",
    source: Some("Decode IMAP response error"),
    answers: KEPT,
};

/// The six failures of a command: a NO, a BAD, a BYE, a continuation
/// request in place of its completion, the end of the stream and a
/// response that does not decode.
const SEEN: [Failure; 6] = [NO, BAD, BYE, UNCOMPLETED, EOF, UNDECODABLE];

/// The failures of an AUTHENTICATE, whose exchange answers a continuation
/// request.
const EXCHANGED: [Failure; 5] = [NO, BAD, BYE, EOF, UNDECODABLE];

/// The failures of a LOGOUT, whose BYE comes before its completion.
const LOGGED_OUT: [Failure; 4] = [
    Failure {
        reply: "* BYE bye\r\n{tag} NO [TRYCREATE] refused\r\n",
        ..NO
    },
    Failure {
        reply: "* BYE bye\r\n{tag} BAD refused\r\n",
        ..BAD
    },
    EOF,
    UNDECODABLE,
];

/// The failures of a CAPABILITY or ID chained after a login or an
/// authentication: the messages are those of the command, and only the
/// lost stream is seen.
const CHAINED: [Failure; 6] = [
    Failure {
        answers: KEPT,
        ..NO
    },
    Failure {
        answers: KEPT,
        ..BAD
    },
    Failure {
        answers: KEPT,
        ..BYE
    },
    UNCOMPLETED,
    EOF,
    UNDECODABLE,
];

/// What a client error answers: the kind of its status and whether the
/// connection is lost.
type Answers = (Option<StatusKind>, bool);

/// A reply failing the command tagged `{tag}`, and what its error says.
#[derive(Clone, Copy, Debug)]
struct Failure {
    /// The bytes the server answers the command with.
    reply: &'static str,
    /// What follows `IMAP <command> failed` in the message of the error.
    detail: &'static str,
    /// The message of the source of the error.
    source: Option<&'static str>,
    /// What the client error answers.
    answers: Answers,
}

/// Runs one command on a client and returns its error.
type Run = fn(&mut Replies) -> Option<ImapClientError>;

/// A command run through a client, and the failures it meets.
struct Case {
    /// The command as its failure names it.
    command: &'static str,
    /// The reply to the command sent before the failing one, if any.
    before: Option<&'static str>,
    /// The tag of the failing command.
    tag: &'static str,
    /// The failures the command is run against.
    failures: &'static [Failure],
    /// Runs the command.
    run: Run,
}

impl Case {
    /// The first command of a session, against the six failures.
    fn seen(command: &'static str, run: Run) -> Self {
        Self::first(command, &SEEN, run)
    }

    /// The first command of a session, against `failures`.
    fn first(command: &'static str, failures: &'static [Failure], run: Run) -> Self {
        Self {
            command,
            before: None,
            tag: "A1",
            failures,
            run,
        }
    }

    /// The second command of a session, the first one answered `before`.
    fn second(
        command: &'static str,
        before: &'static str,
        failures: &'static [Failure],
        run: Run,
    ) -> Self {
        Self {
            command,
            before: Some(before),
            tag: "A2",
            failures,
            run,
        }
    }
}

fn mailbox() -> Mailbox<'static> {
    Mailbox::try_from("Archive").unwrap()
}

fn pattern() -> ListMailbox<'static> {
    ListMailbox::try_from("*").unwrap()
}

fn set() -> SequenceSet {
    SequenceSet::try_from("1:3").unwrap()
}

fn all() -> Vec1<SearchKey<'static>> {
    Vec1::from(SearchKey::All)
}

fn by_date() -> Vec1<SortCriterion> {
    Vec1::from(SortCriterion {
        reverse: false,
        key: SortKey::Date,
    })
}

fn fallback() -> ImapMessageSortOptions {
    ImapMessageSortOptions {
        fallback: true,
        ..Default::default()
    }
}

fn password() -> SecretString {
    SecretString::from("secret")
}

/// The LOGIN options chaining a CAPABILITY.
fn login_then_capability() -> ImapLoginOptions {
    ImapLoginOptions {
        ensure_capabilities: true,
        ..Default::default()
    }
}

/// The LOGIN options chaining an ID.
fn login_then_id() -> ImapLoginOptions {
    ImapLoginOptions {
        auto_id: Some(Vec::new()),
        ..Default::default()
    }
}

/// The AUTHENTICATE options sending the initial response with the
/// command.
fn inline() -> ImapAuthenticateOptions {
    ImapAuthenticateOptions {
        initial_request: true,
        ..Default::default()
    }
}

/// The AUTHENTICATE options chaining a CAPABILITY.
fn inline_then_capability() -> ImapAuthenticateOptions {
    ImapAuthenticateOptions {
        ensure_capabilities: true,
        ..inline()
    }
}

/// The AUTHENTICATE options chaining an ID.
fn inline_then_id() -> ImapAuthenticateOptions {
    ImapAuthenticateOptions {
        auto_id: Some(Vec::new()),
        ..inline()
    }
}

fn anonymous() -> Sasl {
    Sasl::Anonymous(SaslAnonymousCreds { message: None })
}

fn login() -> Sasl {
    Sasl::Login(SaslLoginCreds {
        username: String::from("alice"),
        password: password(),
    })
}

fn plain() -> Sasl {
    Sasl::Plain(SaslPlainCreds {
        authzid: None,
        authcid: String::from("alice"),
        passwd: password(),
    })
}

fn oauthbearer() -> Sasl {
    Sasl::Oauthbearer(SaslOauthbearerCreds {
        username: String::from("alice"),
        host: String::from("localhost"),
        port: 993,
        token: password(),
    })
}

fn xoauth2() -> Sasl {
    Sasl::Xoauth2(SaslXoauth2Creds {
        username: String::from("alice"),
        token: password(),
    })
}

#[cfg(feature = "scram")]
fn scram_sha_256() -> Sasl {
    Sasl::ScramSha256(SaslScramCreds {
        username: String::from("alice"),
        password: password(),
        nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    })
}

/// Every command a client runs on the command exchange.
fn cases() -> Vec<Case> {
    let cases = vec![
        Case::seen("CAPABILITY", |client| client.capability().err()),
        Case::seen("NOOP", |client| client.noop().err()),
        Case::seen("ID", |client| client.id(Default::default()).err()),
        Case::seen("ENABLE", |client| {
            let capabilities = Vec1::from(CapabilityEnable::CondStore);
            client.enable(capabilities).err()
        }),
        Case::seen("LIST", |client| {
            client.list(Mailbox::Inbox, pattern()).err()
        }),
        Case::seen("LSUB", |client| {
            client.lsub(Mailbox::Inbox, pattern()).err()
        }),
        Case::seen("STATUS", |client| {
            let items = Cow::Borrowed(&[StatusDataItemName::Messages][..]);
            client.status(mailbox(), items).err()
        }),
        Case::seen("CREATE", |client| client.create(mailbox()).err()),
        Case::seen("DELETE", |client| client.delete(mailbox()).err()),
        Case::seen("RENAME", |client| {
            client.rename(mailbox(), Mailbox::Inbox).err()
        }),
        Case::seen("SUBSCRIBE", |client| client.subscribe(mailbox()).err()),
        Case::seen("UNSUBSCRIBE", |client| client.unsubscribe(mailbox()).err()),
        Case::seen("SELECT", |client| {
            client.select(mailbox(), Default::default()).err()
        }),
        Case::seen("EXAMINE", |client| {
            client.examine(mailbox(), Default::default()).err()
        }),
        Case::seen("CLOSE", |client| client.close().err()),
        Case::seen("UNSELECT", |client| client.unselect().err()),
        Case::seen("CHECK", |client| client.check().err()),
        Case::seen("EXPUNGE", |client| client.expunge().err()),
        Case::seen("UID EXPUNGE", |client| client.uid_expunge(set()).err()),
        Case::seen("FETCH", |client| {
            let items = MacroOrMessageDataItemNames::Macro(Macro::Fast);
            client.fetch(set(), items, Default::default()).err()
        }),
        Case::seen("SEARCH", |client| {
            client.search(all(), Default::default()).err()
        }),
        Case::seen("STORE", |client| {
            let flags = vec![Flag::Seen];
            let stored = client.store(set(), StoreType::Add, flags, Default::default());
            stored.err()
        }),
        Case::seen("COPY", |client| {
            client.copy(set(), mailbox(), Default::default()).err()
        }),
        Case::seen("MOVE", |client| {
            client.r#move(set(), mailbox(), Default::default()).err()
        }),
        Case::seen("APPEND", |client| {
            let opts = ImapMessageAppendOptions {
                non_sync: true,
                ..Default::default()
            };
            client.append(mailbox(), b"hello", opts).err()
        }),
        Case::seen("APPEND", |client| {
            let message = LiteralOrLiteral8::Literal(Literal::unvalidated_non_sync(b"hello"));
            let append = imap_append_uid(IO, HANDLE, mailbox(), message, Default::default());
            client.run(append).err()
        }),
        Case::seen("SORT", |client| {
            client.sort(by_date(), all(), Default::default()).err()
        }),
        Case::seen("SEARCH", |client| {
            client.sort(by_date(), all(), fallback()).err()
        }),
        Case::second("FETCH", "* SEARCH 1 2\r\nA1 OK done\r\n", &SEEN, |client| {
            client.sort(by_date(), all(), fallback()).err()
        }),
        Case::seen("THREAD", |client| {
            let algorithm = ThreadingAlgorithm::References;
            let threaded = client.thread(algorithm, all(), Default::default());
            threaded.err()
        }),
        Case::seen("LOGIN", |client| {
            let logged = client.login("alice", &password(), Default::default());
            logged.err()
        }),
        Case::second("CAPABILITY", "A1 OK done\r\n", &CHAINED, |client| {
            let logged = client.login("alice", &password(), login_then_capability());
            logged.err()
        }),
        Case::second("ID", "A1 OK done\r\n", &CHAINED, |client| {
            let logged = client.login("alice", &password(), login_then_id());
            logged.err()
        }),
        Case::first("AUTHENTICATE ANONYMOUS", &EXCHANGED, |client| {
            client.authenticate(anonymous(), inline()).err()
        }),
        Case::first("AUTHENTICATE LOGIN", &EXCHANGED, |client| {
            client.authenticate(login(), inline()).err()
        }),
        Case::first("AUTHENTICATE PLAIN", &EXCHANGED, |client| {
            client.authenticate(plain(), inline()).err()
        }),
        Case::first("AUTHENTICATE OAUTHBEARER", &EXCHANGED, |client| {
            client.authenticate(oauthbearer(), inline()).err()
        }),
        Case::first("AUTHENTICATE XOAUTH2", &EXCHANGED, |client| {
            client.authenticate(xoauth2(), inline()).err()
        }),
        Case::second("CAPABILITY", "A1 OK done\r\n", &CHAINED, |client| {
            let authenticated = client.authenticate(plain(), inline_then_capability());
            authenticated.err()
        }),
        Case::second("ID", "A1 OK done\r\n", &CHAINED, |client| {
            client.authenticate(plain(), inline_then_id()).err()
        }),
        Case::first("LOGOUT", &LOGGED_OUT, |client| client.logout().err()),
    ];

    #[cfg(feature = "scram")]
    let cases = {
        let scram = Case::first("AUTHENTICATE SCRAM-SHA-256", &EXCHANGED, |client| {
            client.authenticate(scram_sha_256(), inline()).err()
        });

        cases.into_iter().chain([scram]).collect()
    };

    cases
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

/// The failure of a command names that command, says each level once,
/// and answers the status and the lost connection, whichever command it
/// is.
#[test]
fn a_failed_command_names_itself_and_says_each_level_once() {
    for case in cases() {
        for failure in case.failures {
            let command = case.command;
            let reply = failure.reply.replace("{tag}", case.tag);
            let mut replies: Vec<&[u8]> =
                case.before.iter().map(|reply| reply.as_bytes()).collect();
            replies.push(reply.as_bytes());

            let mut client = Replies::new(replies);
            let err = (case.run)(&mut client).expect(command);

            let mut messages = vec![format!("IMAP {command} failed{}", failure.detail)];
            messages.extend(failure.source.map(String::from));
            let (status, lost) = failure.answers;
            let kind = err.status().map(|status| status.kind);

            assert_eq!(messages, chain(&err), "{command} answered {reply:?}");
            assert_eq!(status, kind, "status of {err:?}");
            assert_eq!(lost, err.is_connection_lost(), "lost on {err:?}");
        }
    }
}

/// An ID refused after a LOGIN or an AUTHENTICATE that succeeded is not
/// the refusal of the authentication: it keeps its own variant, gives no
/// status and keeps the connection.
#[test]
fn a_refused_chained_id_is_not_a_refused_authentication() {
    let replies = || ["A1 OK done\r\n".as_bytes(), b"A2 NO refused\r\n"];

    let mut client = Replies::new(replies());
    let logged = client.login("alice", &password(), login_then_id());
    let err = logged.expect_err("ID after LOGIN");

    assert!(
        matches!(err, ImapClientError::Login(ImapLoginError::ServerId(_))),
        "{err:?}"
    );
    assert_eq!(["IMAP ID failed: NO refused"], *chain(&err));
    assert!(err.status().is_none(), "{err:?}");
    assert!(!err.is_connection_lost(), "{err:?}");

    let mut client = Replies::new(replies());
    let authenticated = client.authenticate(plain(), inline_then_id());
    let err = authenticated.expect_err("ID after AUTHENTICATE");

    assert!(
        matches!(
            err,
            ImapClientError::Authenticate(ImapAuthenticateError::Plain(
                ImapAuthPlainError::ServerId(_)
            ))
        ),
        "{err:?}"
    );
    assert_eq!(["IMAP ID failed: NO refused"], *chain(&err));
    assert!(err.status().is_none(), "{err:?}");
    assert!(!err.is_connection_lost(), "{err:?}");
}

/// The SEARCH of a client-side SORT refused with NO fails the SORT with
/// the error of its SEARCH step, whose status it gives.
#[test]
fn a_refused_fallback_search_is_the_search_step_of_the_sort() {
    let mut client = Replies::new(["A1 NO [CANNOT] refused\r\n".as_bytes()]);
    let sorted = client.sort(by_date(), all(), fallback());
    let err = sorted.expect_err("SEARCH of the fallback");

    assert!(
        matches!(
            err,
            ImapClientError::MessageSort(ImapMessageSortError::Search(_))
        ),
        "{err:?}"
    );
    assert_eq!(["IMAP SEARCH failed: NO refused"], *chain(&err));
    assert_eq!(Some(StatusKind::No), err.status().map(|status| status.kind));
    assert!(!err.is_connection_lost(), "{err:?}");
}
