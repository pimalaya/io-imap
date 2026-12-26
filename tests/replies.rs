//! # Replies
//!
//! How the commands read responses over one read buffer, whatever the
//! server's bytes are cut into, and what they leave unread for the next
//! command; then the command exchange every coroutine runs on, on the
//! scripted host.

#![cfg(feature = "client")]

mod scripted;

use std::{collections::BTreeMap, num::NonZeroU32};

use io_free::{buffer::HostBuffers, io::Io};
use io_imap::{
    client::error::ImapClientError,
    coroutine::Imap,
    rfc3501::{
        fetch::imap_message_fetch,
        greeting::{ImapGreetingGetOptions, imap_greeting_get},
        noop::imap_noop,
        raw::imap_raw,
    },
    types::{
        core::Vec1,
        fetch::{MacroOrMessageDataItemNames, MessageDataItem, MessageDataItemName},
        response::Capability,
        sequence::SequenceSet,
    },
};

use crate::scripted::{HANDLE, Host, new_buffer};

const IO: Io<Imap> = Io::new();

/// A greeting.
const GREETING: &[u8] = b"* OK [CAPABILITY IMAP4rev1] ready\r\n";

/// The response to a FETCH of a body literal.
const RESPONSE: &[u8] = b"* 12 FETCH (FLAGS (\\Seen) BODY[] {5}\r\nhello)\r\n\
    A1 OK FETCH completed\r\n";

/// What [`greeting_then_fetch`] saw: the capabilities of the greeting,
/// the FETCH data, the bytes written and the bytes left unread.
type Seen = (
    Vec<Capability<'static>>,
    BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>,
    Vec<u8>,
    Vec<u8>,
);

/// Reads the greeting then FETCHes the flags and body of message 12 over
/// `chunks`, both on one read buffer.
fn greeting_then_fetch(chunks: Vec<&[u8]>) -> Seen {
    let mut buffer = new_buffer();
    let mut host = Host::new(chunks);
    let opts = ImapGreetingGetOptions {
        ensure_capabilities: true,
    };
    let greeting = host
        .pump(&mut buffer, imap_greeting_get(IO, HANDLE, opts))
        .expect("greeting");

    let set = SequenceSet::try_from("12").unwrap();
    let body = MessageDataItemName::BodyExt {
        section: None,
        partial: None,
        peek: false,
    };
    let items =
        MacroOrMessageDataItemNames::MessageDataItemNames(vec![MessageDataItemName::Flags, body]);
    let fetch = imap_message_fetch(IO, HANDLE, set, items, Default::default());
    let fetched = host.pump(&mut buffer, fetch).expect("FETCH");

    (
        greeting.capability,
        fetched.data,
        host.written(),
        buffer.view(HANDLE).data().to_vec(),
    )
}

/// The greeting and the FETCH end the same whether each comes in one
/// read, cut in two at any octet (inside a line, between CR and LF,
/// inside the literal), or one octet per read.
#[test]
fn a_response_ends_the_same_whatever_the_reads() {
    let whole = greeting_then_fetch(vec![GREETING, RESPONSE]);

    let (capability, data, written, unread) = &whole;
    assert_eq!(&vec![Capability::Imap4Rev1], capability);
    assert_eq!(b"A1 FETCH 12 (FLAGS BODY[])\r\n".as_slice(), written);
    assert!(unread.is_empty());

    let items = &data[&NonZeroU32::new(12).unwrap()];
    assert_eq!(2, items.as_ref().len());

    for at in 1..GREETING.len() {
        let (head, tail) = GREETING.split_at(at);
        let split = greeting_then_fetch(vec![head, tail, RESPONSE]);
        assert_eq!(whole, split, "greeting cut at octet {at}");
    }

    for at in 1..RESPONSE.len() {
        let (head, tail) = RESPONSE.split_at(at);
        let split = greeting_then_fetch(vec![GREETING, head, tail]);
        assert_eq!(whole, split, "response cut at octet {at}");
    }

    let mut octets: Vec<&[u8]> = GREETING.chunks(1).collect();
    octets.extend(RESPONSE.chunks(1));
    assert_eq!(whole, greeting_then_fetch(octets), "one octet per read");
}

/// The untagged data the server sent past the completion of a NOOP joins
/// the next NOOP, whose own completion then comes.
#[test]
fn bytes_past_a_completion_reach_the_next_command() {
    let first: &[u8] = b"A1 OK done\r\n* 3 EXISTS\r\n";
    let mut buffer = new_buffer();
    let mut host = Host::new([first, b"A2 OK done\r\n".as_slice()]);

    let noop = host
        .pump(&mut buffer, imap_noop(IO, HANDLE))
        .expect("first NOOP");
    assert_eq!(None, noop.data.exists);
    assert_eq!(b"* 3 EXISTS\r\n".as_slice(), buffer.view(HANDLE).data());

    let noop = host
        .pump(&mut buffer, imap_noop(IO, HANDLE))
        .expect("second NOOP");
    assert_eq!(Some(3), noop.data.exists);
    assert!(buffer.view(HANDLE).data().is_empty());

    assert_eq!(2, host.read_count);
    assert_eq!(b"A1 NOOP\r\nA2 NOOP\r\n".as_slice(), host.written());
}

/// RAW ends on the completion of its last command: the responses read
/// past it in the same read stay unread, for the next command.
#[test]
fn raw_leaves_the_bytes_past_its_completion_unread() {
    let raw: &[u8] = b"raw1 OK done\r\n* 2 EXISTS\r\n";
    let mut buffer = new_buffer();
    let mut host = Host::new([raw, b"A1 OK done\r\n".as_slice()]);

    let command = b"raw1 NOOP\r\n".to_vec();
    let raw = imap_raw(IO, HANDLE, command, Default::default());
    let responses = host.pump(&mut buffer, raw).expect("RAW");
    assert_eq!(vec![b"raw1 OK done\r\n".to_vec()], responses);

    let noop = host.pump(&mut buffer, imap_noop(IO, HANDLE)).expect("NOOP");
    assert_eq!(Some(2), noop.data.exists);
    assert_eq!(2, host.read_count);
}

/// A greeting followed by the end of the stream fails the next command,
/// its read answered with nothing, and loses the connection.
#[test]
fn the_end_of_the_stream_fails_the_next_command() {
    let mut buffer = new_buffer();
    let mut host = Host::new([GREETING]);
    let opts = ImapGreetingGetOptions {
        ensure_capabilities: true,
    };
    host.pump(&mut buffer, imap_greeting_get(IO, HANDLE, opts))
        .expect("greeting");

    let err = host
        .pump(&mut buffer, imap_noop(IO, HANDLE))
        .expect_err("NOOP after the end of the stream");
    let err = ImapClientError::from(err);
    assert!(err.is_connection_lost(), "{err:?}");
}

mod send {
    use core::error::Error;

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::select::imap_mailbox_select,
        send::*,
        types::{
            command::CommandBody,
            core::{Literal, LiteralMode},
            extensions::binary::LiteralOrLiteral8,
            mailbox::Mailbox,
            response::{Data, StatusKind},
        },
    };
    use io_net::NetError;

    use crate::scripted::{HANDLE, Step::*, run, script};

    const IO: Io<Imap> = Io::new();

    fn noop_with(steps: &[crate::scripted::Step<'_>]) -> ImapSendOutput {
        script(imap_send(IO, HANDLE, CommandBody::Noop), steps).unwrap()
    }

    fn append_hi(mode: LiteralMode) -> CommandBody<'static> {
        let literal = match mode {
            LiteralMode::Sync => Literal::unvalidated(b"hi".to_vec()),
            LiteralMode::NonSync => Literal::unvalidated_non_sync(b"hi".to_vec()),
        };

        CommandBody::Append {
            mailbox: Mailbox::Inbox,
            flags: Vec::new(),
            date: None,
            message: LiteralOrLiteral8::Literal(literal),
        }
    }

    /// Each message of a failure chain says its own level once: the
    /// wrapped error is reached through `source()` only.
    #[test]
    fn a_failure_chain_says_each_level_once() {
        let steps = [Write(b"A1 SELECT INBOX\r\n"), Fail(NetError::TimedOut)];
        let select = imap_mailbox_select(IO, HANDLE, Mailbox::Inbox, Default::default());
        let err = script(select, &steps).unwrap_err();
        let mut chain: Vec<String> = Vec::new();
        let mut level: Option<&dyn Error> = Some(&err);

        while let Some(err) = level {
            chain.push(err.to_string());
            level = err.source();
        }

        assert_eq!(
            chain,
            [
                "IMAP SELECT failed",
                "IMAP command failed",
                "Network request timed out",
            ]
        );
    }

    #[test]
    fn command_tag_answered_writes_tagged_command() {
        let steps = [Write(b"A1 NOOP\r\n"), Read(b"A1 OK NOOP completed\r\n")];
        let run = run(imap_send(IO, HANDLE, CommandBody::Noop), &steps);

        assert_eq!(1, run.tags);
        assert_eq!(
            StatusKind::Ok,
            run.output.unwrap().tagged.unwrap().body.kind
        );
    }

    /// The foreign completion arrives alone, so that taking it would end
    /// the exchange before the right one is read.
    #[test]
    fn foreign_tagged_completion_is_skipped() {
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(b"B9 NO not yours\r\n"),
            Read(b"A1 OK NOOP completed\r\n"),
        ];
        let tagged = noop_with(&steps).tagged.expect("tagged completion");

        assert_eq!("A1", tagged.tag.as_ref());
        assert_eq!(StatusKind::Ok, tagged.body.kind);
    }

    /// Dovecot echoes a UTF-8 mailbox name in the text of a `NO`, which
    /// IMAP4rev1 keeps ASCII: the completion still ends the exchange.
    #[test]
    fn a_completion_holding_8bit_text_is_read() {
        let reply = "A1 NO [NONEXISTENT] Mailbox doesn't exist: Été\r\n";
        let steps = [Write(b"A1 NOOP\r\n"), Read(reply.as_bytes())];
        let tagged = noop_with(&steps).tagged.expect("tagged completion");

        assert_eq!(StatusKind::No, tagged.body.kind);
        assert!(tagged.body.text.as_ref().ends_with("exist: ??t??"));
    }

    #[test]
    fn a_foreign_completion_holding_8bit_text_is_skipped() {
        let foreign = "B9 NO [NONEXISTENT] Mailbox doesn't exist: Été\r\n";
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(foreign.as_bytes()),
            Read(b"A1 OK NOOP completed\r\n"),
        ];
        let tagged = noop_with(&steps).tagged.expect("tagged completion");

        assert_eq!(StatusKind::Ok, tagged.body.kind);
    }

    #[test]
    fn skipped_untagged_response_is_kept_in_output() {
        let line = b"* FLAGS (OIB-Seen-[Gmail]/All Mail)\r\n";
        let reply = [line.as_slice(), b"A1 OK NOOP completed\r\n"].concat();
        let out = noop_with(&[Write(b"A1 NOOP\r\n"), Read(&reply)]);

        assert_eq!(1, out.skipped.len());
        assert_eq!(line, &**out.skipped[0].declassify());
    }

    /// A response cut by a newline leaves nothing to the next command: the
    /// lines of no kind it is cut into are skipped, the completion read.
    #[test]
    fn a_response_cut_by_a_newline_is_read_to_its_completion() {
        let cut = b"* 1 FETCH (ENVELOPE (NIL \"a subject\r\ncut by a newline\" NIL))\r\n";
        let reply = [cut.as_slice(), b"* 4 EXISTS\r\nA1 OK NOOP completed\r\n"].concat();
        let out = noop_with(&[Write(b"A1 NOOP\r\n"), Read(&reply)]);

        assert_eq!(2, out.skipped.len());
        assert_eq!([Data::Exists(4)], out.data[..]);
        assert!(out.tagged.is_some());
    }

    #[test]
    fn undecodable_response_error_carries_its_first_octets() {
        let mut reply = b"A1 ".to_vec();
        reply.resize(64 * 1024, b'x');
        reply.extend_from_slice(b"\r\n");

        let steps = [Write(b"A1 NOOP\r\n"), Read(&reply)];
        let err = script(imap_send(IO, HANDLE, CommandBody::Noop), &steps).unwrap_err();

        let ImapSendError::DecodingFailure(bytes) = err else {
            panic!("expected ImapSendError::DecodingFailure, got {err:?}");
        };
        assert_eq!(&reply[..1024], &**bytes.declassify());
    }

    #[test]
    fn alerts_are_read_off_untagged_and_tagged_statuses() {
        let reply = b"* OK [ALERT] disk almost full\r\n\
            * OK still here\r\n\
            A1 OK [ALERT] maintenance at midnight\r\n";
        let out = noop_with(&[Write(b"A1 NOOP\r\n"), Read(reply)]);

        let expected = ["disk almost full", "maintenance at midnight"];
        assert_eq!(expected, *out.alerts());
    }

    #[test]
    fn responses_over_budget_return_too_long_error() {
        for budget in [
            ImapSendBudget {
                responses: 2,
                ..Default::default()
            },
            ImapSendBudget {
                octets: 24,
                ..Default::default()
            },
        ] {
            let steps = [
                Write(b"A1 NOOP\r\n"),
                Read(b"* 1 EXISTS\r\n* 2 EXISTS\r\n"),
                Read(b"* 3 EXISTS\r\n"),
            ];
            let send = imap_send_with(IO, HANDLE, CommandBody::Noop, budget);
            let err = script(send, &steps).unwrap_err();

            let ImapSendError::ResponseTooLong(exceeded) = err else {
                panic!("expected ImapSendError::ResponseTooLong, got {err:?}");
            };
            assert_eq!(budget, exceeded);
        }
    }

    #[test]
    fn responses_filling_budget_are_collected() {
        let budget = ImapSendBudget {
            responses: 2,
            octets: 24,
            ..Default::default()
        };
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(b"* 1 EXISTS\r\n* 2 EXISTS\r\nA1 OK NOOP completed\r\n"),
        ];
        let send = imap_send_with(IO, HANDLE, CommandBody::Noop, budget);

        assert_eq!(2, script(send, &steps).unwrap().data.len());
    }

    /// A response past the bound fails before it ends, whatever reads it
    /// came in, and so does a literal announced past it.
    #[test]
    fn a_response_past_its_bound_returns_too_long_error() {
        let budget = ImapSendBudget {
            message: 32,
            ..Default::default()
        };

        let line = [b"* OK ".as_slice(), &[b'x'; 40]].concat();
        let literal = b"* 1 FETCH (BODY[] {99999999999999999999}\r\n";

        for reads in [vec![&line[..20], &line[20..]], vec![&literal[..]]] {
            let mut steps = vec![Write(b"A1 NOOP\r\n")];
            steps.extend(reads.into_iter().map(Read));

            let send = imap_send_with(IO, HANDLE, CommandBody::Noop, budget);
            let err = script(send, &steps).unwrap_err();

            let ImapSendError::MessageTooLong(bytes) = err else {
                panic!("expected ImapSendError::MessageTooLong, got {err:?}");
            };
            assert!(bytes.declassify().starts_with(b"* "));
        }
    }

    #[test]
    fn sync_literal_waits_through_untagged_line() {
        let steps = [
            Write(b"A1 APPEND INBOX {2}\r\n"),
            Read(b"* OK [ALERT] mailbox almost full\r\n"),
            Read(b"+ go\r\n"),
            Write(b"hi"),
            Write(b"\r\n"),
            Read(b"A1 OK APPEND completed\r\n"),
        ];
        let send = imap_send(IO, HANDLE, append_hi(LiteralMode::Sync));
        let out = script(send, &steps).unwrap();

        assert_eq!(StatusKind::Ok, out.tagged.unwrap().body.kind);
        assert_eq!(1, out.untagged.len());
        assert!(out.continuation_request.is_none());
    }

    /// A continuation request releases the literal whatever its text: the
    /// server waits for it, and would file the next command as the mail.
    #[test]
    fn sync_literal_goes_on_a_continuation_request_of_8bit_text() {
        let steps = [
            Write(b"A1 APPEND INBOX {2}\r\n"),
            Read(b"+ Pr\xeat\r\n"),
            Write(b"hi"),
            Write(b"\r\n"),
            Read(b"A1 OK APPEND completed\r\n"),
        ];
        let send = imap_send(IO, HANDLE, append_hi(LiteralMode::Sync));
        let tagged = script(send, &steps).unwrap().tagged.unwrap();

        assert_eq!(StatusKind::Ok, tagged.body.kind);
    }

    /// The literal is a write of its own, never copied behind or before a
    /// line.
    #[test]
    fn sync_literal_waits_through_split_continuation_request() {
        let steps = [
            Write(b"A1 APPEND INBOX {2}\r\n"),
            Read(b"+ g"),
            Read(b"o\r\n"),
            Write(b"hi"),
            Write(b"\r\n"),
            Read(b"A1 OK APPEND completed\r\n"),
        ];
        let send = imap_send(IO, HANDLE, append_hi(LiteralMode::Sync));
        let tagged = script(send, &steps).unwrap().tagged.unwrap();

        assert_eq!(StatusKind::Ok, tagged.body.kind);
    }

    #[test]
    fn sync_literal_stays_unsent_on_split_no() {
        let steps = [
            Write(b"A1 APPEND INBOX {2}\r\n"),
            Read(b"A1 NO [OVERQUOTA] quota exc"),
            Read(b"eeded\r\n"),
        ];
        let send = imap_send(IO, HANDLE, append_hi(LiteralMode::Sync));
        let tagged = script(send, &steps).unwrap().tagged.unwrap();

        assert_eq!(StatusKind::No, tagged.body.kind);
    }

    #[test]
    fn nonsync_literal_is_written_in_three_writes_without_reading() {
        let steps = [
            Write(b"A1 APPEND INBOX {2+}\r\n"),
            Write(b"hi"),
            Write(b"\r\n"),
            Read(b"A1 OK APPEND completed\r\n"),
        ];
        let send = imap_send(IO, HANDLE, append_hi(LiteralMode::NonSync));

        assert!(script(send, &steps).unwrap().tagged.is_some());
    }

    /// The untagged data read past a completion joins the next command,
    /// and the bytes of an unended response stay unread past it.
    #[test]
    fn bytes_past_the_completion_are_left_for_the_next_exchange() {
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(b"A1 OK done\r\n* 4 EXISTS\r\n"),
            Write(b"A2 NOOP\r\n"),
            Read(b"A2 OK done\r\n* BYE"),
        ];
        let sends = async {
            let first = imap_send(IO, HANDLE, CommandBody::Noop).await;
            let second = imap_send(IO, HANDLE, CommandBody::Noop).await;
            (first, second)
        };
        let run = run(sends, &steps);
        let (first, second) = run.output;

        assert!(first.unwrap().data.is_empty());
        assert!(matches!(second.unwrap().data[..], [Data::Exists(4)]));
        assert_eq!(b"* BYE", &*run.unread);
    }

    /// A LOGOUT reads past its BYE, to its completion or to the end of
    /// the stream.
    #[test]
    fn logout_reads_past_bye() {
        let steps = [
            Write(b"A1 LOGOUT\r\n"),
            Read(b"* BYE bye\r\n"),
            Read(b"A1 OK LOGOUT completed\r\n"),
        ];
        let out = script(imap_send(IO, HANDLE, CommandBody::Logout), &steps).unwrap();
        assert!(out.bye.is_some() && out.tagged.is_some());

        let steps = [Write(b"A1 LOGOUT\r\n"), Read(b"* BYE bye\r\n"), Read(b"")];
        let out = script(imap_send(IO, HANDLE, CommandBody::Logout), &steps).unwrap();
        assert!(out.bye.is_some() && out.tagged.is_none());
    }

    /// A continuation request read before a command was written answers
    /// no line of it: the synchronising literal waits for one read after
    /// its line.
    #[test]
    fn a_stale_continuation_request_releases_no_literal() {
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(b"A1 OK done\r\n+ go\r\n"),
            Write(b"A2 APPEND INBOX {2}\r\n"),
            Read(b"+ ok\r\n"),
            Write(b"hi"),
            Write(b"\r\n"),
            Read(b"A2 OK APPEND completed\r\n"),
        ];
        let sends = async {
            imap_send(IO, HANDLE, CommandBody::Noop).await.unwrap();
            imap_send(IO, HANDLE, append_hi(LiteralMode::Sync)).await
        };
        let tagged = script(sends, &steps).unwrap().tagged.unwrap();

        assert_eq!("APPEND completed", tagged.body.text.as_ref());
    }

    /// A completion read before its command was written cannot be its
    /// answer, whatever its tag.
    #[test]
    fn a_stale_completion_ends_no_command() {
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(b"A1 OK done\r\nA2 OK early\r\n"),
            Write(b"A2 NOOP\r\n"),
            Read(b"A2 OK real\r\n"),
        ];
        let sends = async {
            imap_send(IO, HANDLE, CommandBody::Noop).await.unwrap();
            imap_send(IO, HANDLE, CommandBody::Noop).await
        };
        let tagged = script(sends, &steps).unwrap().tagged.unwrap();

        assert_eq!("real", tagged.body.text.as_ref());
    }

    /// A LOGOUT completed before its BYE, both in one read, takes the BYE
    /// it already holds rather than leaving it to no one.
    #[test]
    fn logout_takes_a_bye_read_past_its_completion() {
        let steps = [
            Write(b"A1 LOGOUT\r\n"),
            Read(b"A1 OK LOGOUT completed\r\n* BYE bye\r\n"),
        ];
        let run = run(imap_send(IO, HANDLE, CommandBody::Logout), &steps);
        let out = run.output.unwrap();

        assert!(out.bye.is_some() && out.tagged.is_some());
        assert!(run.unread.is_empty());
    }

    /// Over TLS, a server closing after its BYE may fail the read rather
    /// than end the stream: the LOGOUT is done all the same.
    #[test]
    fn logout_completes_on_a_failed_read_after_its_bye() {
        let reset = core::fmt::Error;
        let steps = [
            Write(b"A1 LOGOUT\r\n"),
            Read(b"* BYE bye\r\n"),
            Fail(NetError::failed(reset)),
        ];
        let out = script(imap_send(IO, HANDLE, CommandBody::Logout), &steps).unwrap();

        assert!(out.bye.is_some() && out.tagged.is_none());
    }

    /// A response reaching the bound unended fails at once: a host whose
    /// buffer is as large as the bound would refuse the next read.
    #[test]
    fn a_response_reaching_its_bound_fails_without_reading_on() {
        let budget = ImapSendBudget {
            message: 32,
            ..Default::default()
        };
        let line = [b"* OK ".as_slice(), &[b'x'; 27]].concat();
        let steps = [Write(b"A1 NOOP\r\n"), Read(&line)];
        let send = imap_send_with(IO, HANDLE, CommandBody::Noop, budget);

        let err = script(send, &steps).unwrap_err();
        assert!(matches!(err, ImapSendError::MessageTooLong(_)));
    }

    #[test]
    fn eof_before_completion_returns_eof_error() {
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(b"* 1 EXISTS\r\nA1 O"),
            Read(b""),
        ];
        let err = script(imap_send(IO, HANDLE, CommandBody::Noop), &steps).unwrap_err();

        assert!(matches!(err, ImapSendError::Eof));
    }

    #[test]
    fn a_failed_read_returns_the_host_error() {
        let steps = [Write(b"A1 NOOP\r\n"), Fail(NetError::Interrupted)];
        let err = script(imap_send(IO, HANDLE, CommandBody::Noop), &steps).unwrap_err();

        assert!(matches!(err, ImapSendError::Net(NetError::Interrupted)));
    }

    /// A tag the host cannot draw fails the command before a byte is
    /// written, the random error as its source, and keeps the session:
    /// the next command, its tag drawn, runs.
    #[test]
    fn a_tag_never_drawn_fails_the_command_unwritten() {
        use io_imap::{client::error::ImapClientError, rfc3501::noop::imap_noop};
        use io_random::RandomError;

        use crate::scripted::Scripted;

        let mut scripted =
            Scripted::new(&[Unavailable, Write(b"A1 NOOP\r\n"), Read(b"A1 OK done\r\n")]);

        let err = scripted.pump(imap_noop(IO, HANDLE)).unwrap_err();
        assert!(
            matches!(
                &err,
                ImapCommandError {
                    command: "NOOP",
                    failure: ImapCommandFailure::Send(ImapSendError::Random(
                        RandomError::Unavailable
                    )),
                }
            ),
            "{err:?}"
        );

        let err = ImapClientError::from(err);
        let mut chain = Vec::new();
        let mut level: Option<&dyn Error> = Some(&err);

        while let Some(err) = level {
            chain.push(err.to_string());
            level = err.source();
        }

        assert_eq!(
            chain,
            [
                "IMAP NOOP failed",
                "Draw IMAP command tag error",
                "No secure source of random bytes on the host",
            ]
        );
        assert_eq!(None, err.status());
        assert!(!err.is_connection_lost(), "{err:?}");

        scripted.pump(imap_noop(IO, HANDLE)).unwrap();
        assert!(scripted.finish().is_empty());
    }
}
