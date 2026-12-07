//! # RFC 3501 commands
//!
//! The IMAP4rev1 commands on the scripted hosts: the replayed responses,
//! cut as a server may, then each command coroutine on its own script. No
//! network connection is made.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

use io_free::io::Io;
use io_imap::{
    coroutine::Imap,
    rfc3501::{capability::*, create::*, greeting::*, list::*, noop::*, select::*},
    types::mailbox::Mailbox,
};

use crate::scripted::{HANDLE, replay};

const IO: Io<Imap> = Io::new();

#[test]
fn greeting_ok() {
    let response: &[u8] = b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n";
    let opts = ImapGreetingGetOptions::default();
    let run = replay(imap_greeting_get(IO, HANDLE, opts), [response]);

    run.output.expect("greeting accepted");
    assert!(run.written.is_empty());
}

/// No CRLF: not a complete greeting; the coroutine reaches the end of the
/// stream on its second read and fails.
#[test]
fn greeting_incomplete_rejected() {
    let response: &[u8] = b"* OK Dovecot ready.";
    let opts = ImapGreetingGetOptions::default();
    let run = replay(imap_greeting_get(IO, HANDLE, opts), [response]);

    assert!(
        run.output.is_err(),
        "expected error for incomplete greeting"
    );
}

#[test]
fn capability_ok() {
    let response: &[u8] =
        b"* CAPABILITY IMAP4rev1 LITERAL+ SASL-IR LOGIN-REFERRALS ID ENABLE IDLE AUTH=PLAIN\r\n\
          A1 OK Capability completed.\r\n";
    let run = replay(imap_capability_get(IO, HANDLE), [response]);

    let capability = run.output.expect("capability accepted");
    assert!(!capability.is_empty());
    assert_eq!(b"A1 CAPABILITY\r\n".as_slice(), run.written);
}

#[test]
fn greeting_with_capability_ok() {
    let response: &[u8] = b"* OK [CAPABILITY IMAP4rev1 LITERAL+ SASL-IR LOGIN-REFERRALS ID ENABLE IDLE AUTH=PLAIN] Dovecot ready.\r\n";
    let opts = ImapGreetingGetOptions {
        ensure_capabilities: true,
    };
    let run = replay(imap_greeting_get(IO, HANDLE, opts), [response]);

    let ImapGreetingOk { capability, .. } = run.output.expect("greeting accepted");
    assert!(!capability.is_empty());
    assert!(run.written.is_empty(), "the greeting carried capabilities");
}

#[test]
fn noop_ok() {
    let response: &[u8] = b"A1 OK NOOP completed.\r\n";
    let run = replay(imap_noop(IO, HANDLE), [response]);

    run.output.expect("NOOP accepted");
    assert_eq!(b"A1 NOOP\r\n".as_slice(), run.written);
}

/// Runs CREATE with a unicode mailbox name and confirms the bytes that hit
/// the wire carry the RFC 3501 §5.1.3 modified UTF-7 form, not the raw
/// unicode.
#[test]
fn create_encodes_mailbox_to_modified_utf7() {
    let mailbox: Mailbox<'static> = "Notes/Брошены".to_string().try_into().unwrap();
    let response: &[u8] = b"A1 OK CREATE completed.\r\n";
    let run = replay(imap_mailbox_create(IO, HANDLE, mailbox), [response]);

    run.output.expect("CREATE accepted");

    let wire = std::str::from_utf8(&run.written).expect("command bytes are ASCII");
    assert!(
        wire.contains("Notes/&BBEEQAQ+BEgENQQ9BEs-"),
        "expected encoded mailbox on the wire, got {wire:?}"
    );
    assert!(
        !wire.contains("Брошены"),
        "raw unicode leaked onto the wire: {wire:?}"
    );
    assert_eq!("A1 CREATE Notes/&BBEEQAQ+BEgENQQ9BEs-\r\n", wire);
}

/// Feeds a LIST response containing modified-UTF-7 mailbox names and
/// confirms the returned Mailbox values carry the decoded unicode form.
#[test]
fn list_decodes_mailbox_from_modified_utf7() {
    let reference: Mailbox<'static> = "".to_string().try_into().unwrap();
    let pattern = "*".try_into().unwrap();
    let response: &[u8] = b"* LIST () \"/\" \"Notes/&BBEEQAQ+BEgENQQ9BEs-\"\r\n\
                            A1 OK LIST completed.\r\n";
    let run = replay(
        imap_mailbox_list(IO, HANDLE, reference, pattern),
        [response],
    );

    let mailboxes = run.output.expect("LIST accepted").data;

    assert_eq!(mailboxes.len(), 1);
    let (mailbox, _delim, _attrs) = &mailboxes[0];
    match mailbox {
        Mailbox::Other(other) => {
            let bytes: &[u8] = other.inner().as_ref();
            assert_eq!(std::str::from_utf8(bytes).unwrap(), "Notes/Брошены");
        }
        other => panic!("expected Mailbox::Other, got {other:?}"),
    }
}

/// SELECT should skip undecodable untagged lines instead of failing
/// (pimalaya/himalaya#641); the response was captured from
/// imap.gmail.com in that issue. The undecodable FLAGS line is skipped and
/// handed back, the rest is still parsed.
#[test]
fn select_skips_undecodable_untagged_lines() {
    let response: &[u8] = b"* FLAGS (\\Answered \\Flagged \\Draft \\Deleted \\Seen $Forwarded $Junk $NotJunk JunkRecorded OIB-Seen-INBOX OIB-Seen-OIB/Real Estate OIB-Seen-OIB/Social Networking OIB-Seen-[Gmail]/All Mail OIB-Seen-[Gmail]/Trash)\r\n\
* OK [PERMANENTFLAGS ()] Flags permitted.\r\n\
* 4 EXISTS\r\n\
* 0 RECENT\r\n\
* OK [UIDVALIDITY 654409861] UIDs valid.\r\n\
* OK [UIDNEXT 5] Predicted next UID.\r\n\
A1 OK [READ-WRITE] INBOX selected. (Success)\r\n";

    let mailbox = "INBOX".try_into().unwrap();
    let opts = ImapMailboxSelectOptions::default();
    let run = replay(imap_mailbox_select(IO, HANDLE, mailbox, opts), [response]);

    let out = run
        .output
        .expect("SELECT must survive undecodable untagged lines");
    assert_eq!(b"A1 SELECT INBOX\r\n".as_slice(), run.written);
    assert_eq!(out.skipped.len(), 1);
    assert!(out.skipped[0].declassify().starts_with(b"* FLAGS ("));

    let data = out.data;
    assert_eq!(data.flags, None);
    assert_eq!(data.exists, Some(4));
    assert_eq!(data.recent, Some(0));
    assert_eq!(data.uid_validity.map(|n| n.get()), Some(654409861));
    assert_eq!(data.uid_next.map(|n| n.get()), Some(5));
}

mod greeting {
    use io_free::io::Io;
    use io_imap::{coroutine::Imap, rfc3501::greeting::*, types::response::Capability};

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn greeting(
        ensure_capabilities: bool,
        steps: &[Step<'_>],
    ) -> Result<ImapGreetingOk, ImapGreetingGetError> {
        let opts = ImapGreetingGetOptions {
            ensure_capabilities,
        };
        script(imap_greeting_get(Io::<Imap>::new(), HANDLE, opts), steps)
    }

    #[test]
    fn ok_with_inline_capability_returns_ok() {
        let reply = b"* OK [CAPABILITY IMAP4REV1 IDLE] hello\r\n";
        let ok = greeting(true, &[Read(reply)]).unwrap();

        assert!(!ok.pre_authenticated);
        assert_eq!(2, ok.capability.len());
    }

    #[test]
    fn ok_without_inline_capability_triggers_extra_round_trip() {
        let steps = [
            Read(b"* OK hello\r\n"),
            Write(b"A1 CAPABILITY\r\n"),
            Read(b"* CAPABILITY IMAP4REV1\r\nA1 OK done\r\n"),
        ];
        let ok = greeting(true, &steps).unwrap();

        assert_eq!([Capability::Imap4Rev1], *ok.capability);
    }

    #[test]
    fn preauth_sets_flag() {
        let reply = b"* PREAUTH [CAPABILITY IMAP4REV1] welcome\r\n";
        let ok = greeting(false, &[Read(reply)]).unwrap();

        assert!(ok.pre_authenticated);
    }

    #[test]
    fn bye_returns_bye_error() {
        let err = greeting(false, &[Read(b"* BYE service unavailable\r\n")]).unwrap_err();

        let ImapGreetingGetError::Bye(text) = err else {
            panic!("expected ImapGreetingGetError::Bye, got {err:?}");
        };
        assert_eq!(text, "service unavailable");
    }

    #[test]
    fn eof_returns_eof_error() {
        let err = greeting(false, &[Read(b"")]).unwrap_err();
        assert!(matches!(err, ImapGreetingGetError::Eof));
    }

    #[test]
    fn literal_returns_decoding_failure() {
        let err = greeting(false, &[Read(b"* OK {3}\r\nabc\r\n")]).unwrap_err();
        assert!(matches!(err, ImapGreetingGetError::DecodingFailure(_)));
    }

    #[test]
    fn literal_announcement_fails_before_its_octets() {
        let err = greeting(false, &[Read(b"* OK {4294967295}\r\n")]).unwrap_err();
        assert!(matches!(err, ImapGreetingGetError::DecodingFailure(_)));
    }

    /// The greeting is one line: the bytes past it stay for the next
    /// exchange, and a line cut across reads waits for its end.
    #[test]
    fn a_greeting_split_across_reads_leaves_the_bytes_past_it() {
        let steps = [Read(b"* OK hel"), Read(b"lo\r\n* 1 EXISTS\r\n")];
        let run = crate::scripted::run(
            imap_greeting_get(Io::<Imap>::new(), HANDLE, Default::default()),
            &steps,
        );

        assert!(run.output.is_ok());
        assert_eq!(b"* 1 EXISTS\r\n", &*run.unread);
    }

    #[test]
    fn an_endless_greeting_line_returns_too_long_error() {
        let line = [b'x'; 64 * 1024];
        let err = greeting(false, &[ReadForever(&line)]).unwrap_err();

        assert!(matches!(err, ImapGreetingGetError::MessageTooLong(_)));
    }
}

mod capability {
    use alloc::{borrow::ToOwned, vec::Vec};

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::capability::*,
        send::{ImapCommandError, ImapCommandFailure, ImapSendBudget, ImapSendError},
        types::{auth::AuthMechanism, response::Capability},
    };
    use io_sasl::mechanism::SaslMechanism;

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn capability(steps: &[Step<'_>]) -> Result<Vec<Capability<'static>>, ImapCapabilityGetError> {
        script(imap_capability_get(Io::<Imap>::new(), HANDLE), steps)
    }

    #[test]
    fn data_capability_returns_capabilities() {
        let reply = b"* CAPABILITY IMAP4REV1 STARTTLS IDLE\r\nA1 OK CAPABILITY completed\r\n";
        let caps = capability(&[Write(b"A1 CAPABILITY\r\n"), Read(reply)]).unwrap();

        assert_eq!(3, caps.len());
        assert!(caps.contains(&Capability::Imap4Rev1));
        assert!(caps.contains(&Capability::StartTls));
        assert!(caps.contains(&Capability::Idle));
    }

    #[test]
    fn tagged_code_capability_returns_capabilities() {
        let reply = b"A1 OK [CAPABILITY IMAP4REV1 IDLE] done\r\n";
        let caps = capability(&[Write(b"A1 CAPABILITY\r\n"), Read(reply)]).unwrap();

        assert_eq!(2, caps.len());
    }

    #[test]
    fn no_capability_returns_missing_error() {
        let reply = b"A1 OK CAPABILITY completed\r\n";
        let err = capability(&[Write(b"A1 CAPABILITY\r\n"), Read(reply)]).unwrap_err();

        assert!(matches!(err, ImapCapabilityGetError::MissingCapability));
    }

    #[test]
    fn endless_untagged_run_returns_too_long_error() {
        let reply = "* 1 EXISTS\r\n".repeat(2000);
        let steps = [Write(b"A1 CAPABILITY\r\n"), Read(reply.as_bytes())];
        let err = capability(&steps).unwrap_err();

        let ImapCapabilityGetError::Command(ImapCommandError {
            command: "CAPABILITY",
            failure: ImapCommandFailure::Send(ImapSendError::ResponseTooLong(budget)),
        }) = err
        else {
            panic!("expected ImapSendError::ResponseTooLong, got {err:?}");
        };
        assert_eq!(ImapSendBudget::PRE_AUTH, budget);
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO server is sulking\r\n";
        let err = capability(&[Write(b"A1 CAPABILITY\r\n"), Read(reply)]).unwrap_err();

        let ImapCapabilityGetError::Command(ImapCommandError {
            command: "CAPABILITY",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "server is sulking");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = capability(&[Write(b"A1 CAPABILITY\r\n"), Read(reply)]).unwrap_err();

        let ImapCapabilityGetError::Command(ImapCommandError {
            command: "CAPABILITY",
            failure: ImapCommandFailure::Bye(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    fn auth(name: &str) -> Capability<'static> {
        Capability::Auth(AuthMechanism::try_from(name.to_owned()).expect("valid mechanism"))
    }

    /// A perdition-style proxy: no AUTH=, no LOGINDISABLED.
    #[test]
    fn bare_capabilities_offer_only_the_login_command() {
        let caps = [Capability::Imap4Rev1];
        assert!(matches!(
            available_auth_mechanisms(&caps).as_slice(),
            [SaslMechanism::Login]
        ));
    }

    /// Advertisement order is PLAIN then SCRAM, but SCRAM outranks it and
    /// LOGIN always trails.
    #[test]
    fn advertised_mechanisms_are_ordered_by_preference_with_login_last() {
        let caps = [Capability::Imap4Rev1, auth("PLAIN"), auth("SCRAM-SHA-256")];
        assert!(matches!(
            available_auth_mechanisms(&caps).as_slice(),
            [
                SaslMechanism::ScramSha256,
                SaslMechanism::Plain,
                SaslMechanism::Login,
            ]
        ));
    }

    #[test]
    fn login_disabled_drops_the_login_command() {
        let caps = [auth("PLAIN"), Capability::LoginDisabled];
        assert!(matches!(
            available_auth_mechanisms(&caps).as_slice(),
            [SaslMechanism::Plain]
        ));
    }

    #[test]
    fn token_and_anonymous_mechanisms_are_recognised() {
        let caps = [auth("XOAUTH2"), auth("OAUTHBEARER"), auth("ANONYMOUS")];
        assert!(matches!(
            available_auth_mechanisms(&caps).as_slice(),
            [
                SaslMechanism::OAuthBearer,
                SaslMechanism::XOAuth2,
                SaslMechanism::Anonymous,
                SaslMechanism::Login,
            ]
        ));
    }
}

mod login {
    use alloc::vec::Vec;

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::login::*,
        send::{ImapCommandError, ImapCommandFailure},
        types::response::Capability,
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn login(
        password: &str,
        steps: &[Step<'_>],
    ) -> Result<Vec<Capability<'static>>, ImapLoginError> {
        let opts = ImapLoginOptions::default();
        script(
            imap_login(Io::<Imap>::new(), HANDLE, "alice", password, opts),
            steps,
        )
    }

    #[test]
    fn success_returns_ok() {
        let steps = [
            Write(b"A1 LOGIN alice secret\r\n"),
            Read(b"A1 OK LOGIN completed\r\n"),
        ];
        login("secret", &steps).unwrap();
    }

    #[test]
    fn invalid_credentials_returns_no_error() {
        let steps = [
            Write(b"A1 LOGIN alice wrong\r\n"),
            Read(b"A1 NO authentication failed\r\n"),
        ];
        let err = login("wrong", &steps).unwrap_err();

        let ImapLoginError::Command(ImapCommandError {
            command: "LOGIN",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "authentication failed");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let steps = [
            Write(b"A1 LOGIN alice secret\r\n"),
            Read(b"A1 BAD LOGIN disabled\r\n"),
        ];
        let err = login("secret", &steps).unwrap_err();

        let ImapLoginError::Command(ImapCommandError {
            command: "LOGIN",
            failure: ImapCommandFailure::Bad(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "LOGIN disabled");
    }

    #[test]
    fn success_with_capability_code_observes_capability() {
        let steps = [
            Write(b"A1 LOGIN alice secret\r\n"),
            Read(b"A1 OK [CAPABILITY IMAP4rev1 IDLE] LOGIN completed\r\n"),
        ];
        let caps = login("secret", &steps).unwrap();

        assert!(caps.iter().any(|c| matches!(c, Capability::Imap4Rev1)));
        assert!(caps.iter().any(|c| matches!(c, Capability::Idle)));
    }

    #[test]
    fn nul_in_password_fails_before_writing() {
        let err = login("bad\0password", &[]).unwrap_err();
        assert!(matches!(err, ImapLoginError::InvalidCredentials(_)));
    }

    #[test]
    fn line_break_in_password_goes_out_as_a_literal() {
        let steps = [
            Write(b"A1 LOGIN alice {10}\r\n"),
            Read(b"+ go\r\n"),
            Write(b"two\r\nlines"),
            Write(b"\r\n"),
            Read(b"A1 OK LOGIN completed\r\n"),
        ];
        login("two\r\nlines", &steps).unwrap();
    }
}

mod logout {
    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::logout::*,
        send::{ImapCommandError, ImapCommandFailure, ImapSendError},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn logout(steps: &[Step<'_>]) -> Result<(), ImapLogoutError> {
        script(imap_logout(Io::<Imap>::new(), HANDLE), steps)
    }

    #[test]
    fn success_returns_ok() {
        let reply = b"* BYE bye\r\nA1 OK LOGOUT completed\r\n";
        logout(&[Write(b"A1 LOGOUT\r\n"), Read(reply)]).unwrap();
    }

    #[test]
    fn bye_and_completion_in_two_reads_return_ok() {
        let steps = [
            Write(b"A1 LOGOUT\r\n"),
            Read(b"* BYE bye\r\n"),
            Read(b"A1 OK LOGOUT completed\r\n"),
        ];
        logout(&steps).unwrap();
    }

    #[test]
    fn bye_then_eof_returns_ok() {
        logout(&[Write(b"A1 LOGOUT\r\n"), Read(b"* BYE bye\r\n"), Read(b"")]).unwrap();
    }

    #[test]
    fn missing_bye_returns_missing_bye_error() {
        let reply = b"A1 OK LOGOUT completed\r\n";
        let err = logout(&[Write(b"A1 LOGOUT\r\n"), Read(reply)]).unwrap_err();

        assert!(matches!(err, ImapLogoutError::MissingBye));
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"* BYE bye\r\nA1 BAD LOGOUT not allowed\r\n";
        let err = logout(&[Write(b"A1 LOGOUT\r\n"), Read(reply)]).unwrap_err();

        let ImapLogoutError::Command(ImapCommandError {
            command: "LOGOUT",
            failure: ImapCommandFailure::Bad(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "LOGOUT not allowed");
    }

    /// Without a BYE, the end of the stream fails the exchange.
    #[test]
    fn eof_before_bye_returns_eof_error() {
        let err = logout(&[Write(b"A1 LOGOUT\r\n"), Read(b"")]).unwrap_err();

        assert!(matches!(
            err,
            ImapLogoutError::Command(ImapCommandError {
                command: "LOGOUT",
                failure: ImapCommandFailure::Send(ImapSendError::Eof)
            })
        ));
    }
}

mod noop {
    use alloc::{vec, vec::Vec};

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::{noop::*, updates::ImapMailboxUpdates},
        send::{ImapCommandError, ImapCommandFailure, ImapCommandOutput},
    };

    use crate::scripted::{HANDLE, Step, Step::*, run, script};

    fn noop(steps: &[Step<'_>]) -> Result<ImapCommandOutput<ImapMailboxUpdates>, ImapCommandError> {
        script(imap_noop(Io::<Imap>::new(), HANDLE), steps)
    }

    #[test]
    fn success_returns_ok() {
        noop(&[Write(b"A1 NOOP\r\n"), Read(b"A1 OK NOOP completed\r\n")]).unwrap();
    }

    #[test]
    fn success_returns_mailbox_updates() {
        let reply = b"* 3 EXPUNGE\r\n\
            * 3 EXPUNGE\r\n\
            * 5 EXISTS\r\n\
            * 1 RECENT\r\n\
            * 2 FETCH (FLAGS (\\Seen))\r\n\
            * 4 FETCH (FLAGS (OIB-Seen-[Gmail]/All Mail))\r\n\
            * OK [ALERT] maintenance at midnight\r\n\
            A1 OK NOOP completed\r\n";
        let out = noop(&[Write(b"A1 NOOP\r\n"), Read(reply)]).unwrap();

        assert!(out.skipped.is_empty());
        assert_eq!(4, out.partial[0].seq.get());
        assert_eq!(["maintenance at midnight"], *out.alerts);

        let updates = out.data;
        let expunged: Vec<u32> = updates.expunged.iter().map(|seq| seq.get()).collect();
        assert_eq!(vec![3, 3], expunged);
        assert_eq!(Some(5), updates.exists);
        assert_eq!(Some(1), updates.recent);
        assert_eq!(1, updates.fetched.len());
    }

    /// The updates arriving after the completion belong to the next
    /// command: they stay unread.
    #[test]
    fn bytes_past_completion_stay_unread() {
        let reply = b"* 5 EXISTS\r\nA1 OK NOOP completed\r\n* 6 EXISTS\r\n";
        let steps = [Write(b"A1 NOOP\r\n"), Read(reply)];
        let run = run(imap_noop(Io::<Imap>::new(), HANDLE), &steps);

        assert_eq!(Some(5), run.output.unwrap().data.exists);
        assert_eq!(b"* 6 EXISTS\r\n", run.unread.as_slice());
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD NOOP syntax error\r\n";
        let err = noop(&[Write(b"A1 NOOP\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bad(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "NOOP syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let err = noop(&[Write(b"A1 NOOP\r\n"), Read(b"* BYE going down\r\n")]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod starttls {
    use alloc::vec::Vec;

    use io_free::io::Io;
    use io_imap::{coroutine::Imap, rfc3501::starttls::*};

    use crate::scripted::{HANDLE, Step, Step::*, script};

    /// The longest response line STARTTLS reads before the upgrade, 64 KiB.
    const MAX_LINE_LEN: usize = 64 * 1024;

    fn starttls(steps: &[Step<'_>]) -> Result<(), ImapStartTlsError> {
        script(imap_start_tls(Io::<Imap>::new(), HANDLE), steps)
    }

    fn after_command<'a>(reads: &[Step<'a>]) -> Vec<Step<'a>> {
        let mut steps = Vec::from([Read(b"* OK ready\r\n"), Write(b"A1 STARTTLS\r\n")]);
        steps.extend_from_slice(reads);
        steps
    }

    #[test]
    fn tagged_response_completes_without_leftover() {
        let steps = after_command(&[Read(b"* CAPABILITY IMAP4rev1\r\nA1 OK begin TLS\r\n")]);
        starttls(&steps).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let steps = after_command(&[Read(b"A1 NO TLS not available\r\n")]);
        let res = starttls(&steps);

        assert!(matches!(res, Err(ImapStartTlsError::No(text)) if text == "TLS not available"));
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let steps = after_command(&[Read(b"A1 BAD unknown command\r\n")]);
        let res = starttls(&steps);

        assert!(matches!(res, Err(ImapStartTlsError::Bad(text)) if text == "unknown command"));
    }

    #[test]
    fn bye_greeting_returns_bye_error() {
        let res = starttls(&[Read(b"* BYE overloaded\r\n")]);
        assert!(matches!(res, Err(ImapStartTlsError::Bye(text)) if text == "overloaded"));
    }

    #[test]
    fn injected_bytes_refuse_the_upgrade() {
        let steps = after_command(&[Read(b"A1 OK begin TLS\r\n* injected\r\n")]);
        let run = crate::scripted::run(imap_start_tls(Io::<Imap>::new(), HANDLE), &steps);

        assert!(matches!(run.output, Err(ImapStartTlsError::Injection)));
        assert_eq!(b"* injected\r\n", &*run.unread);
    }

    #[test]
    fn tag_inside_a_line_is_not_the_tagged_response() {
        let steps = after_command(&[Read(b"* OK A1 OK fake\r\n"), Read(b"")]);
        let res = starttls(&steps);

        assert!(matches!(res, Err(ImapStartTlsError::Eof)));
    }

    #[test]
    fn endless_greeting_fails_past_the_cap() {
        let chunk = [b'x'; 1024];
        let err = starttls(&[ReadForever(&chunk)]).unwrap_err();

        assert!(matches!(err, ImapStartTlsError::LineTooLong(MAX_LINE_LEN)));
    }

    /// A tagged OK read with the greeting, before STARTTLS was written,
    /// is not its answer: the coroutine reads on for the server's own.
    #[test]
    fn an_ok_read_before_its_command_is_not_its_answer() {
        let steps = [
            Read(b"* OK ready\r\nA1 OK begin TLS\r\n"),
            Write(b"A1 STARTTLS\r\n"),
            Read(b"A1 OK real\r\n"),
        ];
        starttls(&steps).unwrap();
    }

    #[test]
    fn eof_returns_eof_error() {
        let err = starttls(&[Read(b"")]).unwrap_err();
        assert!(matches!(err, ImapStartTlsError::Eof));
    }
}

mod authenticate {
    use alloc::string::{String, ToString};

    use io_free::io::Io;
    use io_imap::{coroutine::Imap, rfc3501::authenticate::*};
    use io_sasl::{
        login::SaslLoginCreds,
        mechanism::{Sasl, SaslMechanism},
        rfc4422::external::SaslExternalCreds,
    };

    use crate::scripted::{HANDLE, Step::*, script};

    const IO: Io<Imap> = Io::new();

    /// LOGIN credentials run the SASL mechanism, not the LOGIN command.
    #[test]
    fn login_credentials_run_authenticate_login() {
        let sasl = Sasl::Login(SaslLoginCreds {
            username: String::from("alice"),
            password: String::from("secret").into(),
        });
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN\r\n"),
            Read(b"+ VXNlcm5hbWU6\r\n"),
            Write(b"YWxpY2U=\r\n"),
            Read(b"+ UGFzc3dvcmQ6\r\n"),
            Write(b"c2VjcmV0\r\n"),
            Read(b"A1 OK done\r\n"),
        ];

        script(
            imap_authenticate(IO, HANDLE, sasl, Default::default()),
            &steps,
        )
        .unwrap();
    }

    /// A mechanism this crate does not frame is named, nothing written.
    #[test]
    fn an_unsupported_mechanism_fails_unwritten() {
        let sasl = Sasl::External(SaslExternalCreds { authzid: None });
        let opts = ImapAuthenticateOptions::default();
        let err = script(imap_authenticate(IO, HANDLE, sasl, opts), &[]).unwrap_err();

        assert!(matches!(
            err,
            ImapAuthenticateError::UnsupportedMechanism(SaslMechanism::External)
        ));
        assert_eq!(
            err.to_string(),
            "EXTERNAL SASL mechanism is not supported by this crate"
        );
    }
}

mod raw {
    use alloc::{vec, vec::Vec};

    use io_free::io::Io;
    use io_imap::{coroutine::Imap, rfc3501::raw::*};

    use crate::scripted::{HANDLE, Step, Step::*, run, script};

    fn raw_with(
        command: &[u8],
        opts: ImapRawOptions,
        steps: &[Step<'_>],
    ) -> Result<Vec<Vec<u8>>, ImapRawError> {
        let raw = imap_raw(Io::<Imap>::new(), HANDLE, command.to_vec(), opts);
        script(raw, steps)
    }

    fn raw(command: &[u8], steps: &[Step<'_>]) -> Result<Vec<Vec<u8>>, ImapRawError> {
        raw_with(command, Default::default(), steps)
    }

    #[test]
    fn command_is_written_verbatim() {
        let input = b"a1 CAPABILITY\r\n";
        let steps = [Write(input), Read(b"a1 OK done\r\n")];
        let run = run(
            imap_raw(
                Io::<Imap>::new(),
                HANDLE,
                input.to_vec(),
                Default::default(),
            ),
            &steps,
        );

        run.output.unwrap();
        assert_eq!(0, run.tags);
    }

    #[test]
    fn success_returns_full_raw_response() {
        let input = b"a1 CAPABILITY\r\n";
        let reply = b"* CAPABILITY IMAP4REV1 IDLE\r\na1 OK CAPABILITY completed\r\n";
        let out = raw(input, &[Write(input), Read(reply)]).unwrap();

        assert_eq!(
            out,
            [
                b"* CAPABILITY IMAP4REV1 IDLE\r\n".to_vec(),
                b"a1 OK CAPABILITY completed\r\n".to_vec(),
            ]
        );
    }

    /// The server answers the second command before the first.
    #[test]
    fn batch_waits_for_every_tag_out_of_order() {
        let input = b"a1 SELECT INBOX\r\na2 CAPABILITY\r\n";
        let first = "* CAPABILITY IMAP4REV1\r\na2 OK CAPABILITY completed\r\n";
        let second = "* 3 EXISTS\r\na1 OK [READ-WRITE] SELECT completed\r\n";
        let steps = [
            Write(input),
            Read(first.as_bytes()),
            Read(second.as_bytes()),
        ];
        let out = raw(input, &steps).unwrap();

        assert_eq!(out.concat(), [first, second].concat().as_bytes());
        assert_eq!(out.len(), 4);
    }

    #[test]
    fn response_over_max_len_returns_too_long_error() {
        let opts = ImapRawOptions {
            max_response_len: 24,
            ..Default::default()
        };
        let steps = [
            Write(b"a1 NOOP\r\n"),
            Read(b"* 1 EXISTS\r\n* 2 EXISTS\r\n"),
            Read(b"* 3 EXISTS\r\n"),
        ];
        let err = raw_with(b"a1 NOOP\r\n", opts, &steps).unwrap_err();

        assert!(matches!(err, ImapRawError::ResponseTooLong(24)), "{err:?}");
    }

    #[test]
    fn tagged_no_is_returned_as_payload_not_error() {
        let reply = b"a1 NO mailbox does not exist\r\n";
        let steps = [Write(b"a1 SELECT INBOX\r\n"), Read(reply)];
        let out = raw(b"a1 SELECT INBOX\r\n", &steps).unwrap();

        assert_eq!(out, [reply.to_vec()]);
    }

    #[test]
    fn response_with_literal_is_captured_verbatim() {
        let input = b"a1 FETCH 1 BODY[]\r\n";
        let reply = b"* 1 FETCH (BODY[] {3}\r\nabc)\r\na1 OK FETCH completed\r\n";
        let out = raw(input, &[Write(input), Read(reply)]).unwrap();

        assert_eq!(out.concat(), reply);
        assert_eq!(out[0], b"* 1 FETCH (BODY[] {3}\r\nabc)\r\n");
    }

    #[test]
    fn response_with_8bit_literal_is_returned_exactly() {
        let input = b"a1 FETCH 1 BODY[]\r\n";
        let reply = b"* 1 FETCH (BODY[] {4}\r\nab\xe9c)\r\na1 OK done\r\n";
        let out = raw(input, &[Write(input), Read(reply)]).unwrap();

        assert_eq!(out.concat(), reply);
    }

    #[test]
    fn literal_line_spelling_a_completion_stays_in_its_response() {
        let input = b"A1 FETCH 1 BODY[]\r\n";

        let mut literal = [0xe9; 7].to_vec();
        literal.extend_from_slice(b"\r\nA1 NO forged");

        let mut fetch = b"* 1 FETCH (BODY[] {21}\r\n".to_vec();
        fetch.extend_from_slice(&literal);
        fetch.extend_from_slice(b")\r\n");

        let mut reply = fetch.clone();
        reply.extend_from_slice(b"A1 OK done\r\n");

        let out = raw(input, &[Write(input), Read(&reply)]).unwrap();
        assert_eq!(out, [fetch, b"A1 OK done\r\n".to_vec()]);
    }

    #[test]
    fn message_over_fragmentizer_limit_returns_error() {
        let opts = ImapRawOptions {
            max_message_len: 32,
            ..Default::default()
        };
        let input = b"a1 FETCH 1 BODY[]\r\n";
        let reply = b"* 1 FETCH (BODY[] {40}\r\n0123456789012345678901234567890123456789)\r\na1 OK done\r\n";
        let err = raw_with(input, opts, &[Write(input), Read(reply)]).unwrap_err();

        assert!(matches!(err, ImapRawError::MessageTooLong), "{err:?}");
    }

    /// The command itself spans a synchronizing literal; its single tag
    /// must still be extracted so exactly one completion is awaited.
    #[test]
    fn command_with_literal_is_parsed_for_its_tag() {
        let tags = imap_raw_tags(b"a1 LOGIN {5}\r\nADMIN {5}\r\nsesam\r\n").unwrap();

        assert_eq!(tags.len(), 1);
        assert!(tags.contains(b"a1".as_slice()));
    }

    #[test]
    fn missing_tag_is_rejected() {
        let err = raw(b"CAPABILITY\r\n", &[]).unwrap_err();
        assert!(matches!(err, ImapRawError::MissingTag));
    }

    #[test]
    fn duplicate_tag_is_rejected() {
        let err = raw(b"a1 NOOP\r\na1 NOOP\r\n", &[]).unwrap_err();
        assert!(matches!(err, ImapRawError::DuplicateTag(tag) if tag == "a1"));
    }

    #[test]
    fn unterminated_command_is_rejected() {
        let err = raw(b"a1 CAPABILITY", &[]).unwrap_err();
        assert!(matches!(err, ImapRawError::IncompleteCommand));
    }

    #[test]
    fn empty_input_is_rejected() {
        let err = raw(b"", &[]).unwrap_err();
        assert!(matches!(err, ImapRawError::NoCommand));
    }

    #[test]
    fn eof_before_tagged_returns_error() {
        let input = b"a1 CAPABILITY\r\n";
        let err = raw(input, &[Write(input), Read(b"")]).unwrap_err();

        assert!(matches!(err, ImapRawError::Eof));
    }

    /// The exchange ends on the last completion: the bytes past it stay
    /// unread, for the next exchange.
    #[test]
    fn bytes_past_last_completion_stay_unread() {
        let input = b"a1 NOOP\r\n";
        let steps = [Write(input), Read(b"a1 OK done\r\n* 4 EXISTS\r\n")];
        let run = run(
            imap_raw(
                Io::<Imap>::new(),
                HANDLE,
                input.to_vec(),
                Default::default(),
            ),
            &steps,
        );

        assert_eq!(run.output.unwrap(), vec![b"a1 OK done\r\n".to_vec()]);
        assert_eq!(b"* 4 EXISTS\r\n", run.unread.as_slice());
    }

    /// A response split across reads, inside its literal, is returned
    /// whole.
    #[test]
    fn response_split_across_reads_is_whole() {
        let input = b"a1 FETCH 1 BODY[]\r\n";
        let steps = [
            Write(input),
            Read(b"* 1 FETCH (BODY[] {6}\r\nab\r"),
            Read(b"\ncd)\r\na1 OK done\r\n"),
        ];
        let out = raw(input, &steps).unwrap();

        assert_eq!(out[0], b"* 1 FETCH (BODY[] {6}\r\nab\r\ncd)\r\n");
        assert_eq!(out.len(), 2);
    }
}

mod create {
    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::create::*,
        send::{ImapCommandError, ImapCommandFailure},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn create(steps: &[Step<'_>]) -> Result<(), ImapCommandError> {
        let mailbox = "Archive".try_into().expect("valid mailbox");
        script(
            imap_mailbox_create(Io::<Imap>::new(), HANDLE, mailbox),
            steps,
        )
    }

    #[test]
    fn success_returns_ok() {
        let reply = b"A1 OK CREATE completed\r\n";
        create(&[Write(b"A1 CREATE Archive\r\n"), Read(reply)]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox already exists\r\n";
        let err = create(&[Write(b"A1 CREATE Archive\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox already exists");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD CREATE syntax error\r\n";
        let err = create(&[Write(b"A1 CREATE Archive\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bad(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "CREATE syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = create(&[Write(b"A1 CREATE Archive\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod delete {
    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::delete::*,
        send::{ImapCommandError, ImapCommandFailure},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn delete(steps: &[Step<'_>]) -> Result<(), ImapCommandError> {
        let mailbox = "Archive".try_into().expect("valid mailbox");
        script(
            imap_mailbox_delete(Io::<Imap>::new(), HANDLE, mailbox),
            steps,
        )
    }

    #[test]
    fn success_returns_ok() {
        let reply = b"A1 OK DELETE completed\r\n";
        delete(&[Write(b"A1 DELETE Archive\r\n"), Read(reply)]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox does not exist\r\n";
        let err = delete(&[Write(b"A1 DELETE Archive\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox does not exist");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD DELETE syntax error\r\n";
        let err = delete(&[Write(b"A1 DELETE Archive\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bad(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "DELETE syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = delete(&[Write(b"A1 DELETE Archive\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod rename {
    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::rename::*,
        send::{ImapCommandError, ImapCommandFailure},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn rename(steps: &[Step<'_>]) -> Result<(), ImapCommandError> {
        let from = "Old".try_into().expect("valid mailbox");
        let to = "New".try_into().expect("valid mailbox");
        script(
            imap_mailbox_rename(Io::<Imap>::new(), HANDLE, from, to),
            steps,
        )
    }

    #[test]
    fn success_returns_ok() {
        let reply = b"A1 OK RENAME completed\r\n";
        rename(&[Write(b"A1 RENAME Old New\r\n"), Read(reply)]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO target mailbox already exists\r\n";
        let err = rename(&[Write(b"A1 RENAME Old New\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "target mailbox already exists");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = rename(&[Write(b"A1 RENAME Old New\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod subscribe {
    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::subscribe::*,
        send::{ImapCommandError, ImapCommandFailure},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn subscribe(steps: &[Step<'_>]) -> Result<(), ImapCommandError> {
        let mailbox = "Archive".try_into().expect("valid mailbox");
        script(
            imap_mailbox_subscribe(Io::<Imap>::new(), HANDLE, mailbox),
            steps,
        )
    }

    #[test]
    fn success_returns_ok() {
        let reply = b"A1 OK SUBSCRIBE completed\r\n";
        subscribe(&[Write(b"A1 SUBSCRIBE Archive\r\n"), Read(reply)]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox does not exist\r\n";
        let err = subscribe(&[Write(b"A1 SUBSCRIBE Archive\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox does not exist");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = subscribe(&[Write(b"A1 SUBSCRIBE Archive\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod unsubscribe {
    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::unsubscribe::*,
        send::{ImapCommandError, ImapCommandFailure},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn unsubscribe(steps: &[Step<'_>]) -> Result<(), ImapCommandError> {
        let mailbox = "Archive".try_into().expect("valid mailbox");
        script(
            imap_mailbox_unsubscribe(Io::<Imap>::new(), HANDLE, mailbox),
            steps,
        )
    }

    #[test]
    fn success_returns_ok() {
        let reply = b"A1 OK UNSUBSCRIBE completed\r\n";
        unsubscribe(&[Write(b"A1 UNSUBSCRIBE Archive\r\n"), Read(reply)]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO not subscribed\r\n";
        let steps = [Write(b"A1 UNSUBSCRIBE Archive\r\n"), Read(reply)];
        let err = unsubscribe(&steps).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "not subscribed");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let steps = [Write(b"A1 UNSUBSCRIBE Archive\r\n"), Read(reply)];
        let err = unsubscribe(&steps).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod list {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::list::*,
        send::{ImapCommandError, ImapCommandFailure, ImapCommandOutput},
        types::mailbox::Mailbox,
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn list(steps: &[Step<'_>]) -> Result<ImapCommandOutput<ImapMailboxListing>, ImapCommandError> {
        let reference = "".try_into().expect("valid reference");
        let pattern = "*".try_into().expect("valid pattern");
        script(
            imap_mailbox_list(Io::<Imap>::new(), HANDLE, reference, pattern),
            steps,
        )
    }

    #[test]
    fn success_returns_rows() {
        let reply = b"* LIST (\\HasNoChildren) \"/\" INBOX\r\n\
            * LIST (\\HasNoChildren) \"/\" Archive\r\n\
            A1 OK LIST completed\r\n";
        let rows = list(&[Write(b"A1 LIST \"\" \"*\"\r\n"), Read(reply)]).unwrap();

        assert_eq!(2, rows.data.len());
        assert!(rows.skipped.is_empty());
    }

    #[test]
    fn skipped_row_is_returned_beside_the_rows() {
        let skipped = b"* LIST (\\HasNoChildren) \"//\" Archive\r\n";
        let reply = [
            b"* LIST (\\HasNoChildren) \"/\" INBOX\r\n".as_slice(),
            skipped,
            b"A1 OK LIST completed\r\n",
        ]
        .concat();
        let rows = list(&[Write(b"A1 LIST \"\" \"*\"\r\n"), Read(&reply)]).unwrap();

        assert_eq!(1, rows.data.len());
        assert_eq!(1, rows.skipped.len());
        assert_eq!(skipped, &**rows.skipped[0].declassify());
    }

    #[test]
    fn modified_utf7_names_are_decoded() {
        let reply = b"* LIST () \"/\" \"Notes/&BBEEQAQ+BEgENQQ9BEs-\"\r\n\
            A1 OK LIST completed\r\n";
        let rows = list(&[Write(b"A1 LIST \"\" \"*\"\r\n"), Read(reply)]).unwrap();

        let expected = Mailbox::try_from("Notes/Брошены".to_string()).unwrap();
        assert_eq!(expected, rows.data[0].0);
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO not allowed\r\n";
        let err = list(&[Write(b"A1 LIST \"\" \"*\"\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "not allowed");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = list(&[Write(b"A1 LIST \"\" \"*\"\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod lsub {
    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::{list::ImapMailboxListing, lsub::*},
        send::{ImapCommandError, ImapCommandFailure, ImapCommandOutput},
        types::mailbox::Mailbox,
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn lsub(steps: &[Step<'_>]) -> Result<ImapCommandOutput<ImapMailboxListing>, ImapCommandError> {
        let reference = "".try_into().expect("valid reference");
        let pattern = "*".try_into().expect("valid pattern");
        script(
            imap_mailbox_lsub(Io::<Imap>::new(), HANDLE, reference, pattern),
            steps,
        )
    }

    #[test]
    fn success_returns_rows() {
        let reply = b"* LSUB () \"/\" INBOX\r\nA1 OK LSUB completed\r\n";
        let rows = lsub(&[Write(b"A1 LSUB \"\" \"*\"\r\n"), Read(reply)]).unwrap();

        assert_eq!(1, rows.data.len());
    }

    /// LIST and LSUB share their row reading: each keeps the rows of its
    /// own kind only.
    #[test]
    fn list_rows_are_not_lsub_rows() {
        let reply = b"* LIST () \"/\" Archive\r\n\
            * LSUB () \"/\" INBOX\r\n\
            A1 OK LSUB completed\r\n";
        let rows = lsub(&[Write(b"A1 LSUB \"\" \"*\"\r\n"), Read(reply)]).unwrap();

        assert_eq!(1, rows.data.len());
        assert_eq!(Mailbox::Inbox, rows.data[0].0);
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO not allowed\r\n";
        let err = lsub(&[Write(b"A1 LSUB \"\" \"*\"\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "not allowed");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = lsub(&[Write(b"A1 LSUB \"\" \"*\"\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod status {
    use alloc::{vec, vec::Vec};

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::status::*,
        send::{ImapCommandError, ImapCommandFailure, ImapCommandOutput},
        types::status::{StatusDataItem, StatusDataItemName},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn status(
        steps: &[Step<'_>],
    ) -> Result<ImapCommandOutput<Vec<StatusDataItem>>, ImapCommandError> {
        let mailbox = "INBOX".try_into().expect("valid mailbox");
        let items = vec![StatusDataItemName::Messages, StatusDataItemName::Recent];
        script(
            imap_mailbox_status(Io::<Imap>::new(), HANDLE, mailbox, items),
            steps,
        )
    }

    #[test]
    fn success_returns_items() {
        let reply = b"* STATUS INBOX (MESSAGES 42 RECENT 3)\r\nA1 OK STATUS completed\r\n";
        let steps = [Write(b"A1 STATUS INBOX (MESSAGES RECENT)\r\n"), Read(reply)];
        let out = status(&steps).unwrap();

        assert_eq!(2, out.data.len());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox does not exist\r\n";
        let steps = [Write(b"A1 STATUS INBOX (MESSAGES RECENT)\r\n"), Read(reply)];
        let err = status(&steps).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox does not exist");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let steps = [Write(b"A1 STATUS INBOX (MESSAGES RECENT)\r\n"), Read(reply)];
        let err = status(&steps).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod select {
    use core::num::NonZeroU32;

    use alloc::vec::Vec;

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::select::*,
        send::{ImapCommandError, ImapCommandFailure, ImapCommandOutput},
        types::mailbox::Mailbox,
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn select(
        steps: &[Step<'_>],
    ) -> Result<ImapCommandOutput<ImapMailboxSelectData>, ImapCommandError> {
        let opts = ImapMailboxSelectOptions::default();
        let select = imap_mailbox_select(Io::<Imap>::new(), HANDLE, Mailbox::Inbox, opts);
        script(select, steps)
    }

    #[test]
    fn success_collects_response() {
        let reply = b"* FLAGS (\\Seen)\r\n\
            * 42 EXISTS\r\n\
            * 7 RECENT\r\n\
            * OK [UIDVALIDITY 1700] uid validity\r\n\
            * OK [NOMODSEQ] no modification sequences\r\n\
            A1 OK [READ-WRITE] SELECT completed\r\n";
        let data = select(&[Write(b"A1 SELECT INBOX\r\n"), Read(reply)])
            .unwrap()
            .data;

        assert_eq!(Some(42), data.exists);
        assert_eq!(Some(7), data.recent);
        assert_eq!(1700, data.uid_validity.expect("uid validity").get());
        assert_eq!(Some(false), data.read_only);
        assert!(data.no_mod_seq);
    }

    /// Expanded, the first range would be four billion UIDs.
    #[test]
    fn vanished_earlier_keeps_ranges() {
        let reply = b"* VANISHED (EARLIER) 1:4294967295\r\n\
            * VANISHED (EARLIER) 9:3,12\r\n\
            A1 OK [READ-WRITE] SELECT completed\r\n";
        let data = select(&[Write(b"A1 SELECT INBOX\r\n"), Read(reply)])
            .unwrap()
            .data;

        let uid = |n| NonZeroU32::new(n).expect("non-zero");
        let expected = Vec::from([uid(1)..=NonZeroU32::MAX, uid(3)..=uid(9), uid(12)..=uid(12)]);
        assert_eq!(expected, data.vanished_earlier);
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox does not exist\r\n";
        let err = select(&[Write(b"A1 SELECT INBOX\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox does not exist");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = select(&[Write(b"A1 SELECT INBOX\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod examine {
    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::examine::*,
        send::{ImapCommandError, ImapCommandFailure, ImapCommandOutput},
        types::mailbox::Mailbox,
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn examine(steps: &[Step<'_>]) -> Result<ImapCommandOutput<ExamineData>, ImapCommandError> {
        let opts = ImapMailboxExamineOptions::default();
        let examine = imap_mailbox_examine(Io::<Imap>::new(), HANDLE, Mailbox::Inbox, opts);
        script(examine, steps)
    }

    #[test]
    fn success_collects_response() {
        let reply = b"* FLAGS (\\Seen)\r\n\
            * 42 EXISTS\r\n\
            * 7 RECENT\r\n\
            * OK [UIDVALIDITY 1700] uid validity\r\n\
            A1 OK [READ-ONLY] EXAMINE completed\r\n";
        let data = examine(&[Write(b"A1 EXAMINE INBOX\r\n"), Read(reply)])
            .unwrap()
            .data;

        assert_eq!(Some(42), data.exists);
        assert_eq!(Some(7), data.recent);
        assert_eq!(1700, data.uid_validity.expect("uid validity").get());
        assert!(data.flags.is_some());
        assert_eq!(Some(true), data.read_only);
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox does not exist\r\n";
        let err = examine(&[Write(b"A1 EXAMINE INBOX\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox does not exist");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD EXAMINE syntax error\r\n";
        let err = examine(&[Write(b"A1 EXAMINE INBOX\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bad(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "EXAMINE syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = examine(&[Write(b"A1 EXAMINE INBOX\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod check {
    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::{check::*, updates::ImapMailboxUpdates},
        send::{ImapCommandError, ImapCommandFailure, ImapCommandOutput},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn check(
        steps: &[Step<'_>],
    ) -> Result<ImapCommandOutput<ImapMailboxUpdates>, ImapCommandError> {
        script(imap_mailbox_check(Io::<Imap>::new(), HANDLE), steps)
    }

    #[test]
    fn success_returns_ok() {
        check(&[Write(b"A1 CHECK\r\n"), Read(b"A1 OK CHECK completed\r\n")]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO no mailbox selected\r\n";
        let err = check(&[Write(b"A1 CHECK\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD CHECK syntax error\r\n";
        let err = check(&[Write(b"A1 CHECK\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bad(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "CHECK syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let err = check(&[Write(b"A1 CHECK\r\n"), Read(b"* BYE going down\r\n")]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod close {
    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::close::*,
        send::{ImapCommandError, ImapCommandFailure},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn close(steps: &[Step<'_>]) -> Result<(), ImapCommandError> {
        script(imap_mailbox_close(Io::<Imap>::new(), HANDLE), steps)
    }

    #[test]
    fn success_returns_ok() {
        close(&[Write(b"A1 CLOSE\r\n"), Read(b"A1 OK CLOSE completed\r\n")]).unwrap();
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO no mailbox selected\r\n";
        let err = close(&[Write(b"A1 CLOSE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn tagged_bad_returns_bad_error() {
        let reply = b"A1 BAD CLOSE syntax error\r\n";
        let err = close(&[Write(b"A1 CLOSE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bad(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "CLOSE syntax error");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = close(&[Write(b"A1 CLOSE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod expunge {
    use core::num::NonZeroU32;

    use alloc::vec::Vec;

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::expunge::*,
        send::{ImapCommandError, ImapCommandFailure},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn expunge(steps: &[Step<'_>]) -> Result<Vec<NonZeroU32>, ImapCommandError> {
        Ok(script(imap_mailbox_expunge(Io::<Imap>::new(), HANDLE), steps)?.data)
    }

    #[test]
    fn success_collects_expunged_seqs() {
        let reply = b"* 3 EXPUNGE\r\n* 3 EXPUNGE\r\n* 7 EXPUNGE\r\nA1 OK EXPUNGE completed\r\n";
        let seqs = expunge(&[Write(b"A1 EXPUNGE\r\n"), Read(reply)]).unwrap();

        assert_eq!(3, seqs.len());
        assert_eq!(3, seqs[0].get());
        assert_eq!(3, seqs[1].get());
        assert_eq!(7, seqs[2].get());
    }

    #[test]
    fn empty_returns_empty_vec() {
        let reply = b"A1 OK EXPUNGE completed\r\n";
        let seqs = expunge(&[Write(b"A1 EXPUNGE\r\n"), Read(reply)]).unwrap();
        assert!(seqs.is_empty());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO mailbox is read-only\r\n";
        let err = expunge(&[Write(b"A1 EXPUNGE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox is read-only");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = expunge(&[Write(b"A1 EXPUNGE\r\n"), Read(reply)]).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}
