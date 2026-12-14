//! # Message commands
//!
//! APPEND, COPY, FETCH (whole and streamed), SEARCH and STORE run on the
//! scripted hosts. No network connection is made.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod append {
    use alloc::string::ToString;

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::append::*,
        send::{ImapCommandError, ImapCommandFailure},
        types::{
            mailbox::Mailbox,
            response::{Code, StatusKind},
        },
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn append(
        opts: ImapMessageAppendOptions,
        steps: &[Step<'_>],
    ) -> Result<ImapMessageAppendOutput, ImapCommandError> {
        let io = Io::<Imap>::new();
        let append = imap_message_append(io, HANDLE, Mailbox::Inbox, b"hi", opts);
        script(append, steps)
    }

    /// Synchronising literal: the body waits for `+`, a write of its
    /// own.
    #[test]
    fn sync_success_with_appenduid_returns_pair() {
        let steps = [
            Write(b"A1 APPEND INBOX {2}\r\n"),
            Read(b"+ go\r\n"),
            Write(b"hi"),
            Write(b"\r\n"),
            Read(b"* 1 EXISTS\r\nA1 OK [APPENDUID 1700000000 7] APPEND completed\r\n"),
        ];
        let (exists, appenduid) = append(Default::default(), &steps).unwrap();

        assert_eq!(Some(1), exists);
        assert_eq!(Some((1700000000, 7)), appenduid);
    }

    #[test]
    fn non_sync_sends_body_without_waiting() {
        let opts = ImapMessageAppendOptions {
            non_sync: true,
            ..Default::default()
        };
        let steps = [
            Write(b"A1 APPEND INBOX {2+}\r\n"),
            Write(b"hi"),
            Write(b"\r\n"),
            Read(b"A1 OK APPEND completed\r\n"),
        ];
        let (exists, appenduid) = append(opts, &steps).unwrap();

        assert!(exists.is_none());
        assert!(appenduid.is_none());
    }

    /// The server rejects at the continuation point.
    #[test]
    fn tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 APPEND INBOX {2}\r\n"),
            Read(b"A1 NO [TRYCREATE] mailbox does not exist\r\n"),
        ];
        let err = append(Default::default(), &steps).unwrap_err();

        assert_eq!(
            "IMAP APPEND failed: NO mailbox does not exist",
            err.to_string()
        );

        let ImapCommandFailure::No(status) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(StatusKind::No, status.kind);
        assert_eq!(Some(Code::TryCreate), status.code);
        assert_eq!(status.text, "mailbox does not exist");
    }

    #[test]
    fn bye_returns_bye_error() {
        let steps = [
            Write(b"A1 APPEND INBOX {2}\r\n"),
            Read(b"* BYE shutting down\r\n"),
        ];
        let err = append(Default::default(), &steps).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "shutting down");
    }
}

mod append_stream {
    use core::error::Error;

    use alloc::{
        string::{String, ToString},
        vec,
        vec::Vec,
    };

    use io_free::io::Io;
    use io_imap::{
        client::error::ImapClientError,
        rfc3501::{
            append::{ImapMessageAppendOptions, ImapMessageAppendOutput},
            append_stream::*,
        },
        send::{ImapCommandError, ImapCommandFailure},
        types::{
            mailbox::Mailbox,
            response::{Code, StatusKind},
        },
    };

    use crate::scripted::{
        HANDLE,
        stream::{ImapStream, Step, Step::*, script},
    };

    fn append(
        opts: ImapMessageAppendOptions,
        steps: &[Step<'_>],
    ) -> Result<ImapMessageAppendOutput, ImapMessageAppendStreamError> {
        let io = Io::<ImapStream>::new();
        let append = imap_message_append_stream(io, HANDLE, Mailbox::Inbox, 15, opts);
        script(append, steps)
    }

    fn non_sync() -> ImapMessageAppendOptions {
        ImapMessageAppendOptions {
            non_sync: true,
            ..Default::default()
        }
    }

    #[test]
    fn sync_success_with_appenduid_returns_pair() {
        let steps = [
            Write(b"A1 APPEND INBOX {15}\r\n"),
            Read(b"+ Ready for literal data\r\n"),
            Upload(15),
            Write(b"\r\n"),
            Read(b"* 42 EXISTS\r\nA1 OK [APPENDUID 1700000000 7] APPEND completed\r\n"),
        ];
        let (exists, appenduid) = append(Default::default(), &steps).unwrap();

        assert_eq!(Some(42), exists);
        assert_eq!(Some((1700000000, 7)), appenduid);
    }

    /// No continuation read: the body streams straight away.
    #[test]
    fn non_sync_streams_without_continuation() {
        let steps = [
            Write(b"A1 APPEND INBOX {15+}\r\n"),
            Upload(15),
            Write(b"\r\n"),
            Read(b"A1 OK APPEND completed\r\n"),
        ];
        let (exists, appenduid) = append(non_sync(), &steps).unwrap();

        assert!(exists.is_none());
        assert!(appenduid.is_none());
    }

    #[test]
    fn continuation_no_returns_no_error() {
        let steps = [
            Write(b"A1 APPEND INBOX {15}\r\n"),
            Read(b"A1 NO [OVERQUOTA] over quota\r\n"),
        ];
        let err = append(Default::default(), &steps).unwrap_err();

        assert_eq!("IMAP APPEND failed: NO over quota", err.to_string());

        let ImapMessageAppendStreamError::Command(ImapCommandError {
            command: "APPEND",
            failure: ImapCommandFailure::No(status),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(StatusKind::No, status.kind);
        assert_eq!(Some(Code::OverQuota), status.code);
        assert_eq!("over quota", status.text);
    }

    /// The host's source holds fewer octets than declared.
    #[test]
    fn short_stream_returns_short_message_error() {
        let steps = [
            Write(b"A1 APPEND INBOX {15}\r\n"),
            Read(b"+ go\r\n"),
            UploadShort(15),
        ];
        let err = append(Default::default(), &steps).unwrap_err();

        assert!(matches!(err, ImapMessageAppendStreamError::ShortMessage));
    }

    #[test]
    fn bye_returns_bye_error() {
        let steps = [
            Write(b"A1 APPEND INBOX {15}\r\n"),
            Read(b"+ go\r\n"),
            Upload(15),
            Write(b"\r\n"),
            Read(b"* BYE shutting down\r\n"),
        ];
        let err = append(Default::default(), &steps).unwrap_err();

        let ImapMessageAppendStreamError::Command(ImapCommandError {
            command: "APPEND",
            failure: ImapCommandFailure::Bye(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "shutting down");
    }

    /// An untagged response before the continuation request leaves the
    /// body waiting: it streams once `+` is read.
    #[test]
    fn untagged_before_continuation_keeps_waiting() {
        let steps = [
            Write(b"A1 APPEND INBOX {15}\r\n"),
            Read(b"* OK [ALERT] mailbox almost full\r\n"),
            Read(b"+ go\r\n"),
            Upload(15),
            Write(b"\r\n"),
            Read(b"A1 OK done\r\n"),
        ];

        append(Default::default(), &steps).unwrap();
    }

    /// An OK in place of the continuation request refuses the append,
    /// the literal never sent.
    #[test]
    fn ok_before_continuation_returns_bad_error() {
        let steps = [
            Write(b"A1 APPEND INBOX {15}\r\n"),
            Read(b"A1 OK nothing to do\r\n"),
        ];
        let err = append(Default::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapMessageAppendStreamError::Command(ImapCommandError {
                command: "APPEND",
                failure: ImapCommandFailure::Bad(_)
            })
        ));
    }

    /// The script failing an APPEND, the messages of its error, the kind
    /// of its status and whether the connection is lost.
    type Failure<'a> = (Vec<Step<'a>>, &'a [&'a str], Option<StatusKind>, bool);

    /// A failed streamed APPEND names the command and says each level
    /// once, before its literal and after it; the client reads its status
    /// and its lost connection.
    #[test]
    fn a_failed_append_names_itself_and_says_each_level_once() {
        const NO: Option<StatusKind> = Some(StatusKind::No);
        const BAD: Option<StatusKind> = Some(StatusKind::Bad);

        let refused = |reply| vec![Write(b"A1 APPEND INBOX {15}\r\n"), Read(reply)];
        let sent = |reply| {
            vec![
                Write(b"A1 APPEND INBOX {15}\r\n"),
                Read(b"+ go\r\n"),
                Upload(15),
                Write(b"\r\n"),
                Read(reply),
            ]
        };

        let rows: [Failure<'_>; 11] = [
            (
                refused(b"A1 NO [OVERQUOTA] refused\r\n"),
                &["IMAP APPEND failed: NO refused"],
                NO,
                false,
            ),
            (
                refused(b"A1 BAD refused\r\n"),
                &["IMAP APPEND failed: BAD refused"],
                BAD,
                false,
            ),
            (
                refused(b"* BYE going down\r\n"),
                &["IMAP APPEND failed: BYE going down"],
                None,
                true,
            ),
            (
                refused(b""),
                &[
                    "IMAP APPEND failed",
                    "Reached unexpected EOF on IMAP stream",
                ],
                None,
                true,
            ),
            (
                refused(b"A1 ?\r\n"),
                &["IMAP APPEND failed", "Decode IMAP response error"],
                None,
                false,
            ),
            (
                sent(b"A1 NO [OVERQUOTA] refused\r\n"),
                &["IMAP APPEND failed: NO refused"],
                NO,
                false,
            ),
            (
                sent(b"A1 BAD refused\r\n"),
                &["IMAP APPEND failed: BAD refused"],
                BAD,
                false,
            ),
            (
                sent(b"* BYE going down\r\n"),
                &["IMAP APPEND failed: BYE going down"],
                None,
                true,
            ),
            (
                sent(b"+ go ahead\r\n"),
                &["IMAP APPEND failed: server did not return a tagged response"],
                None,
                false,
            ),
            (
                sent(b""),
                &[
                    "IMAP APPEND failed",
                    "Reached unexpected EOF on IMAP stream",
                ],
                None,
                true,
            ),
            (
                sent(b"A1 ?\r\n"),
                &["IMAP APPEND failed", "Decode IMAP response error"],
                None,
                false,
            ),
        ];

        for (steps, messages, status, lost) in rows {
            let err = append(Default::default(), &steps).unwrap_err();
            let mut chain: Vec<String> = Vec::new();
            let mut level: Option<&dyn Error> = Some(&err);

            while let Some(err) = level {
                chain.push(err.to_string());
                level = err.source();
            }

            assert_eq!(messages, chain, "{err:?}");

            let err = ImapClientError::from(err);
            let kind = err.status().map(|status| status.kind);

            assert_eq!(status, kind, "status of {err:?}");
            assert_eq!(lost, err.is_connection_lost(), "lost on {err:?}");
        }
    }

    /// The completion's bytes are read up to its line end: what follows
    /// stays unread for the next exchange.
    #[test]
    fn bytes_past_completion_stay_unread() {
        let steps = [
            Write(b"A1 APPEND INBOX {15+}\r\n"),
            Upload(15),
            Write(b"\r\n"),
            Read(b"A1 OK done\r\n* 3 EXISTS\r\n"),
        ];
        let io = Io::<ImapStream>::new();
        let append = imap_message_append_stream(io, HANDLE, Mailbox::Inbox, 15, non_sync());
        let run = crate::scripted::stream::run(append, &steps);

        run.output.unwrap();
        assert_eq!(b"* 3 EXISTS\r\n", run.unread.as_slice());
    }
}

mod copy {
    use core::num::NonZeroU32;

    use alloc::{vec, vec::Vec};

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::copy::*,
        send::{ImapCommandError, ImapCommandFailure},
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn copy(
        sequence_set: &str,
        uid: bool,
        steps: &[Step<'_>],
    ) -> Result<Option<ImapCopyUid>, ImapCommandError> {
        let sequence_set = sequence_set.try_into().expect("valid sequence set");
        let mailbox = "Archive".try_into().expect("valid mailbox");
        let opts = ImapMessageCopyOptions { uid };
        let copy = imap_message_copy(Io::<Imap>::new(), HANDLE, sequence_set, mailbox, opts);
        script(copy, steps)
    }

    #[test]
    fn success_with_copyuid_returns_uids() {
        let steps = [
            Write(b"A1 COPY 1:3 Archive\r\n"),
            Read(b"A1 OK [COPYUID 1700 1:3 10:12] COPY completed\r\n"),
        ];
        let copyuid = copy("1:3", false, &steps)
            .unwrap()
            .expect("server returned COPYUID");

        assert_eq!(1700, copyuid.uid_validity);
        assert_eq!(vec![(1, 10), (2, 11), (3, 12)], pairs(&copyuid));
    }

    /// Mailo's answer (pimalaya/himalaya#781): RFC 4315 forbids the
    /// UIDVALIDITY 0, so imap-codec leaves the code unparsed.
    #[test]
    fn success_with_uidvalidity_zero_returns_uids() {
        let steps = [
            Write(b"A1 UID COPY 1582 Archive\r\n"),
            Read(b"A1 OK [COPYUID 0 1582 22704] UID COPY done\r\n"),
        ];
        let copyuid = copy("1582", true, &steps)
            .unwrap()
            .expect("UIDVALIDITY 0 COPYUID read");

        assert_eq!(0, copyuid.uid_validity);
        assert_eq!(vec![(1582, 22704)], pairs(&copyuid));
    }

    #[test]
    fn success_with_garbage_copyuid_returns_none() {
        let steps = [
            Write(b"A1 UID COPY 1 Archive\r\n"),
            Read(b"A1 OK [COPYUID 0 0 22704] UID COPY done\r\n"),
        ];
        assert!(copy("1", true, &steps).unwrap().is_none());
    }

    #[test]
    fn copyuid_ranges_stay_unexpanded() {
        let steps = [
            Write(b"A1 COPY 1 Archive\r\n"),
            Read(b"A1 OK [COPYUID 1 1:4294967295 4294967295:1] done\r\n"),
        ];
        let copyuid = copy("1", false, &steps).unwrap().expect("COPYUID");

        let whole = NonZeroU32::MIN..=NonZeroU32::MAX;
        assert_eq!(vec![whole.clone()], copyuid.source);
        assert_eq!(vec![whole], copyuid.destination);
        assert_eq!(4294967295, copyuid.count());
    }

    #[test]
    fn copyuid_pairs_follow_wire_order() {
        let steps = [
            Write(b"A1 UID COPY 3,5 Archive\r\n"),
            Read(b"A1 OK [COPYUID 7 5,3 10:11] done\r\n"),
        ];
        let copyuid = copy("5,3", true, &steps).unwrap().expect("COPYUID");

        assert_eq!(vec![(5, 10), (3, 11)], pairs(&copyuid));
    }

    #[test]
    fn copyuid_sets_of_different_lengths_give_none() {
        let steps = [
            Write(b"A1 UID COPY 1:3 Archive\r\n"),
            Read(b"A1 OK [COPYUID 7 1:3 10:11] done\r\n"),
        ];
        assert_eq!(None, copy("1:3", true, &steps).unwrap());
    }

    #[test]
    fn uid_variant_sends_uid_copy() {
        let steps = [
            Write(b"A1 UID COPY 42 Archive\r\n"),
            Read(b"A1 OK COPY completed\r\n"),
        ];
        assert!(copy("42", true, &steps).unwrap().is_none());
    }

    #[test]
    fn success_without_copyuid_returns_none() {
        let steps = [
            Write(b"A1 COPY 1 Archive\r\n"),
            Read(b"A1 OK COPY completed\r\n"),
        ];
        assert!(copy("1", false, &steps).unwrap().is_none());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 COPY 1 Archive\r\n"),
            Read(b"A1 NO destination mailbox does not exist\r\n"),
        ];
        let err = copy("1", false, &steps).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "destination mailbox does not exist");
    }

    #[test]
    fn bye_returns_bye_error() {
        let steps = [
            Write(b"A1 COPY 1 Archive\r\n"),
            Read(b"* BYE going down\r\n"),
        ];
        let err = copy("1", false, &steps).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    fn pairs(copyuid: &ImapCopyUid) -> Vec<(u32, u32)> {
        let pairs = copyuid.pairs();
        pairs.map(|(src, dst)| (src.get(), dst.get())).collect()
    }
}

mod fetch {
    use core::num::NonZeroU32;

    use alloc::{borrow::ToOwned, collections::BTreeMap, format, string::String, vec::Vec};

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::fetch::*,
        send::{ImapCommandError, ImapCommandFailure, ImapCommandOutput},
        types::{
            core::Vec1,
            fetch::{Macro, MacroOrMessageDataItemNames, MessageDataItem, MessageDataItemName},
        },
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    type FetchOutput = ImapCommandOutput<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>>;

    fn fetch_with(
        sequence_set: &str,
        items: Macro,
        opts: ImapMessageFetchOptions,
        steps: &[Step<'_>],
    ) -> Result<FetchOutput, ImapMessageFetchError> {
        let sequence_set = sequence_set.try_into().expect("valid sequence set");
        let items = MacroOrMessageDataItemNames::Macro(items);
        let fetch = imap_message_fetch(Io::<Imap>::new(), HANDLE, sequence_set, items, opts);
        script(fetch, steps)
    }

    /// Runs a FETCH of `1:*` tagged `A1` over `reply`.
    fn fetch_reply(reply: &[u8]) -> FetchOutput {
        let steps = [Write(b"A1 FETCH 1:* FULL\r\n"), Read(reply)];
        fetch_with("1:*", Macro::Full, Default::default(), &steps).unwrap()
    }

    /// The FETCH of message 42, by UID when `uid` holds, asking for its
    /// UID, flags and envelope, over `reply`.
    fn first_with(
        uid: bool,
        names: Option<Vec<MessageDataItemName<'static>>>,
        reply: &[u8],
    ) -> Result<Vec1<MessageDataItem<'static>>, ImapMessageFetchError> {
        let (items, command): (_, &[u8]) = match (names, uid) {
            (Some(names), false) => (
                MacroOrMessageDataItemNames::MessageDataItemNames(names),
                b"A1 FETCH 42 (UID FLAGS ENVELOPE)\r\n",
            ),
            (Some(names), true) => (
                MacroOrMessageDataItemNames::MessageDataItemNames(names),
                b"A1 UID FETCH 42 (UID FLAGS ENVELOPE)\r\n",
            ),
            (None, false) => (
                MacroOrMessageDataItemNames::Macro(Macro::All),
                b"A1 FETCH 42 ALL\r\n",
            ),
            (None, true) => (
                MacroOrMessageDataItemNames::Macro(Macro::All),
                b"A1 UID FETCH 42 ALL\r\n",
            ),
        };
        let opts = ImapMessageFetchOptions {
            uid,
            ..Default::default()
        };
        let id = NonZeroU32::new(42).expect("non-zero");
        let fetch = imap_message_fetch_first(Io::<Imap>::new(), HANDLE, id, items, opts);
        script(fetch, &[Write(command), Read(reply)])
    }

    fn names() -> Option<Vec<MessageDataItemName<'static>>> {
        Some(Vec::from([
            MessageDataItemName::Uid,
            MessageDataItemName::Flags,
            MessageDataItemName::Envelope,
        ]))
    }

    #[test]
    fn fetch_success_groups_by_seq() {
        let steps = [
            Write(b"A1 FETCH 1:3 ALL\r\n"),
            Read(b"* 1 FETCH (UID 100)\r\n* 2 FETCH (UID 101)\r\nA1 OK FETCH completed\r\n"),
        ];
        let out = fetch_with("1:3", Macro::All, Default::default(), &steps).unwrap();
        assert_eq!(2, out.data.len());
    }

    /// Mail.ru sends an empty quoted display name and a `NIL` body
    /// parameter value (`("boundary" NIL)`), see pimalaya/himalaya#649.
    #[test]
    fn fetch_keeps_bodystructure_with_nil_param_value() {
        let reply = b"* 2010 FETCH (UID 154395 FLAGS (\\Seen) ENVELOPE (\"Fri, 17 Apr 2026 14:15:28 +0000\" \"subject\" ((\"name\" NIL \"local\" \"example.org\")) NIL NIL ((\"\" NIL \"local\" \"example.org\")) NIL NIL NIL \"<id@example.org>\") BODYSTRUCTURE ((\"text\" \"plain\" (\"charset\" \"US-ASCII\") NIL NIL \"8bit\" 7078 0 NIL NIL NIL NIL)(\"text\" \"html\" (\"charset\" \"utf-8\") NIL NIL \"quoted-printable\" 37865 0 NIL NIL NIL NIL) \"alternative\" (\"boundary\" NIL)))\r\nA1 OK FETCH completed\r\n";
        let steps = [Write(b"A1 FETCH 2010 ALL\r\n"), Read(reply)];
        let out = fetch_with("2010", Macro::All, Default::default(), &steps).unwrap();

        let id = NonZeroU32::new(2010).expect("non-zero");
        let items = out.data.get(&id).expect("fetched message");
        assert_eq!(4, items.as_ref().len());
    }

    #[test]
    fn fetch_returns_partial_lines_and_alerts() {
        let reply = b"* 1 FETCH (FLAGS (\\Seen))\r\n\
            * 2 FETCH (FLAGS (OIB-Seen-[Gmail]/All Mail))\r\n\
            * OK [ALERT] quota almost reached\r\n\
            A1 OK FETCH completed\r\n";
        let out = fetch_reply(reply);

        assert_eq!(1, out.data.len());
        assert!(out.skipped.is_empty());
        assert_eq!(1, out.partial.len());
        assert_eq!(2, out.partial[0].seq.get());
        assert_eq!(None, out.partial[0].uid);
        assert_eq!(1, out.partial[0].failed.len());
        assert_eq!("FLAGS", out.partial[0].failed[0].name);
        assert_eq!(
            b"FLAGS (OIB-Seen-[Gmail]/All Mail)",
            &**out.partial[0].failed[0].raw.declassify()
        );
        assert_eq!(["quota almost reached"], *out.alerts);
    }

    /// pimalaya/himalaya#801: imap-codec parses no more than six nested
    /// multiparts.
    #[test]
    fn fetch_keeps_items_beside_a_bodystructure_nested_too_deep() {
        let reply = format!(
            "* 7 FETCH (UID 34 FLAGS (\\Seen) ENVELOPE ({ENVELOPE}) BODYSTRUCTURE {})\r\n\
             A1 OK FETCH completed\r\n",
            nested_bodystructure(7),
        );
        let out = fetch_reply(reply.as_bytes());

        let id = NonZeroU32::new(7).expect("non-zero");
        let items = out.data.get(&id).expect("fetched message").as_ref();
        assert!(matches!(
            items,
            [
                MessageDataItem::Uid(uid),
                MessageDataItem::Flags(_),
                MessageDataItem::Envelope(_),
            ] if uid.get() == 34
        ));

        assert_eq!(1, out.partial.len());
        assert_eq!(7, out.partial[0].seq.get());
        assert_eq!(Some(34), out.partial[0].uid.map(NonZeroU32::get));
        assert_eq!(1, out.partial[0].failed.len());
        assert_eq!("BODYSTRUCTURE", out.partial[0].failed[0].name);
    }

    #[test]
    fn fetch_keeps_items_beside_a_literal() {
        let reply = b"* 3 FETCH (UID 9 BODY[HEADER] {14}\r\nSubject: hey\r\n \
            FLAGS (OIB-Seen-[Gmail]/All Mail))\r\n\
            A1 OK FETCH completed\r\n";
        let out = fetch_reply(reply);

        let id = NonZeroU32::new(3).expect("non-zero");
        let items = out.data.get(&id).expect("fetched message").as_ref();
        let [
            MessageDataItem::Uid(uid),
            MessageDataItem::BodyExt { data, .. },
        ] = items
        else {
            panic!("expected UID and BODY[HEADER], got {items:?}");
        };
        assert_eq!(9, uid.get());
        let header: &[u8] = data.0.as_ref().expect("header").as_ref();
        assert_eq!(b"Subject: hey\r\n", header);

        assert_eq!(1, out.partial.len());
        assert_eq!("FLAGS", out.partial[0].failed[0].name);
    }

    /// The line arrives in three reads, cut inside its literal: the
    /// literal is framed whole and the completion behind it is read.
    #[test]
    fn fetch_reads_a_literal_split_across_reads() {
        let steps = [
            Write(b"A1 FETCH 1:* FULL\r\n"),
            Read(b"* 3 FETCH (UID 9 BODY[HEADER] {14}\r\nSubj"),
            Read(b"ect: hey\r\n)\r\nA1 OK"),
            Read(b" FETCH completed\r\n"),
        ];
        let out = fetch_with("1:*", Macro::Full, Default::default(), &steps).unwrap();

        let id = NonZeroU32::new(3).expect("non-zero");
        let items = out.data.get(&id).expect("fetched message").as_ref();
        assert!(matches!(
            items,
            [MessageDataItem::Uid(_), MessageDataItem::BodyExt { .. }]
        ));
    }

    #[test]
    fn fetch_skips_a_line_that_does_not_scan() {
        let line = b"* 2 FETCH (UID 5 FLAGS (\\Seen)\r\n";
        let reply = [line.as_slice(), b"A1 OK FETCH completed\r\n"].concat();
        let out = fetch_reply(&reply);

        assert!(out.data.is_empty());
        assert!(out.partial.is_empty());
        assert_eq!(1, out.skipped.len());
        assert_eq!(line, &**out.skipped[0].declassify());
    }

    #[test]
    fn fetch_merges_a_line_recovered_in_part_with_another() {
        let reply = format!(
            "* 4 FETCH (UID 8)\r\n\
             * 4 FETCH (FLAGS (\\Seen) BODYSTRUCTURE {})\r\n\
             A1 OK FETCH completed\r\n",
            nested_bodystructure(7),
        );
        let out = fetch_reply(reply.as_bytes());

        let id = NonZeroU32::new(4).expect("non-zero");
        let items = out.data.get(&id).expect("fetched message").as_ref();
        assert!(matches!(
            items,
            [MessageDataItem::Uid(_), MessageDataItem::Flags(_)]
        ));

        assert_eq!(1, out.partial.len());
        assert_eq!(4, out.partial[0].seq.get());
        assert_eq!(None, out.partial[0].uid);
    }

    #[test]
    fn uid_variant_sends_uid_fetch() {
        let opts = ImapMessageFetchOptions {
            uid: true,
            ..Default::default()
        };
        let steps = [
            Write(b"A1 UID FETCH 42 ALL\r\n"),
            Read(b"A1 OK FETCH completed\r\n"),
        ];
        let out = fetch_with("42", Macro::All, opts, &steps).unwrap();
        assert!(out.data.is_empty());
    }

    /// Runs a `UID FETCH 1:*` tagged `A1` over `reply`.
    fn uid_fetch_reply(reply: &[u8]) -> FetchOutput {
        let opts = ImapMessageFetchOptions {
            uid: true,
            ..Default::default()
        };
        let steps = [Write(b"A1 UID FETCH 1:* ALL\r\n"), Read(reply)];
        fetch_with("1:*", Macro::All, opts, &steps).unwrap()
    }

    /// The UIDs the entry of each sequence number names, in order.
    fn uids_by_seq(out: &FetchOutput) -> Vec<(u32, Vec<u32>)> {
        out.data
            .iter()
            .map(|(seq, items)| {
                let uids = items.as_ref().iter().filter_map(|item| match item {
                    MessageDataItem::Uid(uid) => Some(uid.get()),
                    _ => None,
                });
                (seq.get(), uids.collect())
            })
            .collect()
    }

    #[test]
    fn an_expunge_between_lines_renumbers_the_messages_read() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              * 1 EXPUNGE\r\n\
              * 2 FETCH (UID 7 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([6])), (2, Vec::from([7]))]);
        assert_eq!(expected, uids_by_seq(&out));
    }

    #[test]
    fn a_vanished_between_lines_renumbers_the_messages_read() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              * VANISHED 5\r\n\
              * 2 FETCH (UID 7 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([6])), (2, Vec::from([7]))]);
        assert_eq!(expected, uids_by_seq(&out));
    }

    #[test]
    fn a_message_read_in_two_lines_across_an_expunge_stays_one() {
        let out = uid_fetch_reply(
            b"* 3 FETCH (UID 9)\r\n\
              * 1 EXPUNGE\r\n\
              * 2 FETCH (FLAGS (\\Seen))\r\n\
              A1 OK FETCH completed\r\n",
        );

        let id = NonZeroU32::new(2).expect("non-zero");
        let items = out.data.get(&id).expect("fetched message").as_ref();
        assert!(matches!(
            items,
            [MessageDataItem::Uid(_), MessageDataItem::Flags(_)]
        ));
        assert_eq!(1, out.data.len());
    }

    #[test]
    fn a_vanished_earlier_renumbers_nothing() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              * VANISHED (EARLIER) 1:4\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([5])), (2, Vec::from([6]))]);
        assert_eq!(expected, uids_by_seq(&out));
    }

    #[test]
    fn a_vanished_range_below_a_message_moves_it_by_its_length() {
        let out = uid_fetch_reply(
            b"* 4 FETCH (UID 10 FLAGS ())\r\n\
              * VANISHED 2:4,20\r\n\
              * 2 FETCH (UID 11 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([10])), (2, Vec::from([11]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert!(out.skipped.is_empty());
    }

    #[test]
    fn a_uid_vanished_twice_moves_a_message_once() {
        let out = uid_fetch_reply(
            b"* 6 FETCH (UID 10 FLAGS ())\r\n\
              * VANISHED 2:4,3,5,5\r\n\
              * 3 FETCH (UID 11 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(2, Vec::from([10])), (3, Vec::from([11]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert!(out.skipped.is_empty());
    }

    #[test]
    fn a_vanished_naming_a_uid_not_held_keeps_every_number_and_is_skipped() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * VANISHED 3\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              * 3 FETCH (UID 7 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([
            (1, Vec::from([5])),
            (2, Vec::from([6])),
            (3, Vec::from([7])),
        ]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(1, out.skipped.len());
    }

    #[test]
    fn a_line_without_uid_before_a_vanished_is_skipped() {
        let out = uid_fetch_reply(
            b"* 2 FETCH (FLAGS (\\Seen))\r\n\
              * VANISHED 1\r\n\
              * 1 FETCH (UID 6 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([6]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(1, out.skipped.len());
    }

    #[test]
    fn several_expunges_in_a_row_renumber_in_turn() {
        let out = uid_fetch_reply(
            b"* 2 FETCH (UID 6 FLAGS ())\r\n\
              * 3 FETCH (UID 7 FLAGS ())\r\n\
              * 4 FETCH (UID 8 FLAGS ())\r\n\
              * 1 EXPUNGE\r\n\
              * 2 EXPUNGE\r\n\
              * 2 FETCH (UID 8 FLAGS (\\Seen))\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([6])), (2, Vec::from([8, 8]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert!(out.skipped.is_empty());
    }

    #[test]
    fn an_expunge_above_every_message_read_moves_none() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              * 9 EXPUNGE\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([5])), (2, Vec::from([6]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert!(out.skipped.is_empty());
    }

    #[test]
    fn a_line_naming_two_uids_is_skipped() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS () UID 7)\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(2, Vec::from([6]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(1, out.skipped.len());
    }

    #[test]
    fn a_line_adding_another_uid_to_its_message_is_skipped() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 1 FETCH (UID 5 UID 7)\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([5]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(1, out.skipped.len());
    }

    #[test]
    fn an_expunge_moving_a_number_past_the_last_renumbers_nothing_and_is_skipped() {
        let out = uid_fetch_reply(
            b"* 5 FETCH (UID 50 FLAGS ())\r\n\
              * 1 EXPUNGE\r\n\
              * 4294967295 EXPUNGE\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(5, Vec::from([50]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(2, out.skipped.len());
    }

    #[test]
    fn a_reply_holding_expunge_and_vanished_renumbers_nothing_and_is_skipped() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 2 FETCH (UID 6 FLAGS ())\r\n\
              * 1 EXPUNGE\r\n\
              * VANISHED 6\r\n\
              * 3 FETCH (UID 9 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([
            (1, Vec::from([5])),
            (2, Vec::from([6])),
            (3, Vec::from([9])),
        ]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(2, out.skipped.len());
    }

    #[test]
    fn a_line_naming_another_uid_than_its_number_holds_is_skipped() {
        let out = uid_fetch_reply(
            b"* 1 FETCH (UID 5 FLAGS ())\r\n\
              * 1 FETCH (UID 6 FLAGS ())\r\n\
              A1 OK FETCH completed\r\n",
        );

        let expected = Vec::from([(1, Vec::from([5]))]);
        assert_eq!(expected, uids_by_seq(&out));
        assert_eq!(1, out.skipped.len());
    }

    #[test]
    fn fetch_tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 FETCH 1 ALL\r\n"),
            Read(b"A1 NO no mailbox selected\r\n"),
        ];
        let err = fetch_with("1", Macro::All, Default::default(), &steps).unwrap_err();

        let ImapMessageFetchError::Command(ImapCommandError {
            command: "FETCH",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn fetch_bye_returns_bye_error() {
        let steps = [Write(b"A1 FETCH 1 ALL\r\n"), Read(b"* BYE going down\r\n")];
        let err = fetch_with("1", Macro::All, Default::default(), &steps).unwrap_err();

        let ImapMessageFetchError::Command(ImapCommandError {
            command: "FETCH",
            failure: ImapCommandFailure::Bye(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    #[test]
    fn first_success_returns_items() {
        let reply = b"* 42 FETCH (UID 100)\r\nA1 OK FETCH completed\r\n";
        let items = first_with(false, None, reply).unwrap();
        assert_eq!(1, items.as_ref().len());
    }

    #[test]
    fn first_skips_fetch_of_another_message() {
        let unsolicited = "* 9 FETCH (FLAGS (\\Seen))\r\n";

        for (uid, requested) in [
            (false, "* 42 FETCH (UID 100)\r\n"),
            (true, "* 7 FETCH (UID 42)\r\n"),
        ] {
            let reply = format!("{requested}{unsolicited}A1 OK FETCH completed\r\n");
            let items = first_with(uid, None, reply.as_bytes()).unwrap();
            assert!(
                matches!(items.as_ref(), [MessageDataItem::Uid(_)]),
                "{items:?}"
            );
        }
    }

    #[test]
    fn first_with_only_another_message_returns_missing_data_error() {
        let reply = b"* 9 FETCH (FLAGS (\\Seen))\r\nA1 OK FETCH completed\r\n";
        let err = first_with(true, None, reply).unwrap_err();
        assert!(matches!(err, ImapMessageFetchError::MissingData));
    }

    #[test]
    fn first_with_an_item_that_does_not_decode_returns_missing_data_error() {
        for (uid, line) in [
            (
                false,
                "* 42 FETCH (UID 100 FLAGS (\\Seen) ENVELOPE (NIL))\r\n",
            ),
            (true, "* 7 FETCH (UID 42 FLAGS (\\Seen) ENVELOPE (NIL))\r\n"),
        ] {
            let reply = format!("{line}A1 OK FETCH completed\r\n");
            let err = first_with(uid, names(), reply.as_bytes()).unwrap_err();
            assert!(matches!(err, ImapMessageFetchError::MissingData), "{err:?}");
        }
    }

    #[test]
    fn first_ignores_another_message_recovered_in_part() {
        let unsolicited = "* 9 FETCH (FLAGS (\\Seen) ENVELOPE (NIL))\r\n";

        for (uid, requested) in [
            (false, "* 42 FETCH (UID 100)\r\n"),
            (true, "* 7 FETCH (UID 42)\r\n"),
        ] {
            let reply = format!("{requested}{unsolicited}A1 OK FETCH completed\r\n");
            let items = first_with(uid, names(), reply.as_bytes()).unwrap();
            assert!(
                matches!(items.as_ref(), [MessageDataItem::Uid(_)]),
                "{items:?}"
            );
        }
    }

    #[test]
    fn first_missing_data_returns_missing_data_error() {
        let err = first_with(false, None, b"A1 OK FETCH completed\r\n").unwrap_err();
        assert!(matches!(err, ImapMessageFetchError::MissingData));
    }

    const ENVELOPE: &str = "\"Fri, 17 Apr 2026 14:15:28 +0000\" \"subject\" \
        NIL NIL NIL NIL NIL NIL NIL \"<id@example.org>\"";

    /// A BODYSTRUCTURE of `levels` multiparts nested around a text part.
    fn nested_bodystructure(levels: usize) -> String {
        let text = "(\"text\" \"plain\" (\"charset\" \"us-ascii\") NIL NIL \"7bit\" 2 1)";
        let mut body = text.to_owned();

        for _ in 0..levels {
            body = format!("({body} \"mixed\")");
        }

        body
    }
}

mod fetch_stream {
    use core::num::NonZeroU32;

    use alloc::vec;

    use io_free::{buffer::Handle, io::Io};
    use io_imap::{
        rfc3501::{fetch_stream::*, fetch_stream_batch::DEFAULT_MAX_LITERAL_LEN},
        types::response::{Code, StatusKind},
    };
    use io_net::NetError;

    use crate::scripted::stream::{ImapStream, Run, Step, Step::*, run};

    /// The longest response line the streamed FETCHes accept, 1 MiB.
    const MAX_LINE_LEN: usize = 1024 * 1024;

    fn fetch(
        id: u32,
        opts: ImapMessageFetchStreamOptions,
        steps: &[Step<'_>],
    ) -> Run<Result<(), ImapMessageFetchStreamError>> {
        let id = NonZeroU32::new(id).unwrap();
        let io = Io::<ImapStream>::new();
        run(imap_message_fetch_stream(io, HANDLE, id, opts), steps)
    }

    fn fetch_err(steps: &[Step<'_>]) -> ImapMessageFetchStreamError {
        fetch(1, uid_opts(), steps).output.unwrap_err()
    }

    fn uid_opts() -> ImapMessageFetchStreamOptions {
        ImapMessageFetchStreamOptions {
            uid: true,
            ..Default::default()
        }
    }

    const HANDLE: Handle = crate::scripted::HANDLE;
    const UID_FETCH_1: Step<'static> = Write(b"A1 UID FETCH 1 BODY.PEEK[]\r\n");

    /// Header, whole body and trailer arrive together: the body is one
    /// chunk, no octet streamed.
    #[test]
    fn streams_body_in_one_read() {
        let steps = [
            UID_FETCH_1,
            Read(b"* 1 FETCH (BODY[] {5}\r\nhello)\r\nA1 OK FETCH completed\r\n"),
            Chunk(b"hello"),
        ];
        let run = fetch(1, uid_opts(), &steps);

        run.output.unwrap();
        assert_eq!(run.bodies, [(None, b"hello".to_vec())]);
    }

    /// Only the header line arrives: the body is streamed whole.
    #[test]
    fn streams_body_via_wants_stream() {
        let steps = [
            Write(b"A1 FETCH 9 BODY.PEEK[]\r\n"),
            Read(b"* 9 FETCH (BODY[] {12}\r\n"),
            Stream(b"hello world!"),
            Read(b")\r\nA1 OK FETCH completed\r\n"),
        ];
        let run = fetch(9, Default::default(), &steps);

        run.output.unwrap();
        assert_eq!(run.bodies, [(None, b"hello world!".to_vec())]);
    }

    /// The header line plus the first 3 of 5 body octets: a chunk, then
    /// the remaining 2 streamed.
    #[test]
    fn partial_body_in_header_read_chunks_then_streams() {
        let steps = [
            UID_FETCH_1,
            Read(b"* 1 FETCH (BODY[] {5}\r\nhel"),
            Chunk(b"hel"),
            Stream(b"lo"),
            Read(b")\r\nA1 OK done\r\n"),
        ];
        let run = fetch(1, uid_opts(), &steps);

        run.output.unwrap();
        assert_eq!(run.bodies, [(None, b"hello".to_vec())]);
    }

    /// No untagged FETCH: the id did not exist.
    #[test]
    fn missing_message_returns_ok_without_body() {
        let steps = [
            Write(b"A1 UID FETCH 7 BODY.PEEK[]\r\n"),
            Read(b"A1 OK FETCH completed\r\n"),
        ];
        let run = fetch(7, uid_opts(), &steps);

        run.output.unwrap();
        assert!(run.bodies.is_empty());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 UID FETCH 7 BODY.PEEK[]\r\n"),
            Read(b"A1 NO [ALERT] mailbox not selected\r\n"),
        ];
        let err = fetch(7, uid_opts(), &steps).output.unwrap_err();

        let ImapMessageFetchStreamError::No(status) = err else {
            panic!("expected ImapMessageFetchStreamError::No, got {err:?}");
        };
        assert_eq!(StatusKind::No, status.kind);
        assert_eq!(Some(Code::Alert), status.code);
        assert_eq!("mailbox not selected", status.text);
    }

    /// The stream ends mid-body: the host answers the stream short.
    #[test]
    fn short_stream_returns_short_body() {
        let steps = [UID_FETCH_1, Read(b"* 1 FETCH (BODY[] {12}\r\n"), Short(12)];
        let err = fetch_err(&steps);

        assert!(matches!(err, ImapMessageFetchStreamError::ShortBody));
    }

    #[test]
    fn endless_line_fails_past_the_cap() {
        let chunk = [b'x'; 64 * 1024];
        let mut steps = vec![UID_FETCH_1];
        steps.extend((0..=MAX_LINE_LEN / chunk.len()).map(|_| Read(&chunk)));
        let err = fetch_err(&steps);

        assert!(matches!(
            err,
            ImapMessageFetchStreamError::LineTooLong(MAX_LINE_LEN)
        ));
    }

    #[test]
    fn line_split_across_reads_is_found() {
        let steps = [
            UID_FETCH_1,
            Read(b"* 1 FETCH (BO"),
            Read(b"DY[] {2}\r\nhi"),
            Chunk(b"hi"),
            Read(b")\r\n"),
            Read(b"A1 OK done\r\n"),
        ];
        let run = fetch(1, uid_opts(), &steps);

        run.output.unwrap();
        assert_eq!(run.bodies, [(None, b"hi".to_vec())]);
    }

    /// The announcement fails before any body octet is asked for.
    #[test]
    fn literal_over_max_fails() {
        let steps = [UID_FETCH_1, Read(b"* 1 FETCH (BODY[] {4294967295}\r\n")];
        let err = fetch_err(&steps);

        let ImapMessageFetchStreamError::LiteralTooLong { len, max } = err else {
            panic!("expected LiteralTooLong, got {err:?}");
        };
        assert_eq!((len, max), (4294967295, DEFAULT_MAX_LITERAL_LEN));
    }

    #[test]
    fn foreign_completion_is_skipped() {
        let steps = [
            UID_FETCH_1,
            Read(b"B9 OK stale\r\n"),
            Read(b"A1 NO gone\r\n"),
        ];
        let err = fetch_err(&steps);

        assert!(matches!(err, ImapMessageFetchStreamError::No(status) if status.text == "gone"));
    }

    #[test]
    fn completion_holding_8bit_text_is_read() {
        let reply = "A1 NO Mailbox doesn't exist: Été\r\n";
        let err = fetch_err(&[UID_FETCH_1, Read(reply.as_bytes())]);

        let ImapMessageFetchStreamError::No(status) = err else {
            panic!("expected ImapMessageFetchStreamError::No, got {err:?}");
        };
        assert!(status.text.ends_with("??t??"));
    }

    /// The bytes past the completion stay unread in the host's buffer,
    /// where the next command reads them.
    #[test]
    fn bytes_past_completion_return_to_fragmentizer() {
        let steps = [UID_FETCH_1, Read(b"A1 OK done\r\n* BYE bye\r\n")];
        let run = fetch(1, uid_opts(), &steps);

        run.output.unwrap();
        assert_eq!(b"* BYE bye\r\n", run.unread.as_slice());
    }

    #[test]
    fn literal_over_declared_size_fails() {
        let opts = ImapMessageFetchStreamOptions {
            size: Some(4),
            ..uid_opts()
        };
        let steps = [UID_FETCH_1, Read(b"* 1 FETCH (BODY[] {5}\r\nhello)\r\n")];
        let err = fetch(1, opts, &steps).output.unwrap_err();

        let ImapMessageFetchStreamError::LiteralTooLong { len, max } = err else {
            panic!("expected LiteralTooLong, got {err:?}");
        };
        assert_eq!((len, max), (5, 4));
    }

    /// The body takes only its own octets off the buffer: the response
    /// behind it is read as lines, and the next exchange's bytes stay.
    #[test]
    fn body_chunk_stops_at_its_length() {
        let reply = b"* 1 FETCH (BODY[] {2}\r\nhi)\r\nA1 OK done\r\n* 2 EXISTS\r\n";
        let run = fetch(1, uid_opts(), &[UID_FETCH_1, Read(reply), Chunk(b"hi")]);

        run.output.unwrap();
        assert_eq!(b"* 2 EXISTS\r\n", run.unread.as_slice());
    }

    /// A second body after the first is not one this command asked for.
    #[test]
    fn second_literal_fails() {
        let reply = b"* 1 FETCH (BODY[] {2}\r\nhi BODY[1] {2}\r\n";
        let err = fetch_err(&[UID_FETCH_1, Read(reply), Chunk(b"hi")]);

        assert!(matches!(
            err,
            ImapMessageFetchStreamError::UnexpectedLiteral
        ));
    }

    /// A sink failing its chunk fails the coroutine with the host's
    /// error.
    #[test]
    fn failed_chunk_fails_with_net() {
        let reply = b"* 1 FETCH (BODY[] {2}\r\nhi)\r\nA1 OK done\r\n";
        let steps = [UID_FETCH_1, Read(reply), Fail(NetError::Interrupted)];
        let err = fetch_err(&steps);

        assert!(matches!(
            err,
            ImapMessageFetchStreamError::Net(NetError::Interrupted)
        ));
    }

    #[test]
    fn eof_before_completion_returns_missing_tagged() {
        let err = fetch_err(&[UID_FETCH_1, Read(b"* 1 EXPUNGE\r\n"), Read(b"")]);

        assert!(matches!(err, ImapMessageFetchStreamError::MissingTagged));
    }

    /// A tag the host cannot draw fails the streamed FETCH before a byte
    /// is written.
    #[test]
    fn a_tag_never_drawn_fails_a_streamed_fetch_unwritten() {
        use io_random::RandomError;

        let err = fetch_err(&[Unavailable]);

        assert!(
            matches!(
                err,
                ImapMessageFetchStreamError::Random(RandomError::Unavailable)
            ),
            "{err:?}"
        );
    }

    /// A sink failing fails the command with its error as a source, the
    /// stream left mid-response: the session is lost.
    #[test]
    fn a_failing_sink_fails_the_command_with_its_error() {
        use std::{error::Error, io};

        use io_imap::client::error::ImapClientError;

        let reply = b"* 1 FETCH (BODY[] {5}\r\nhello)\r\nA1 OK done\r\n";
        let full = NetError::failed(io::Error::other("disk full"));
        let err = fetch_err(&[UID_FETCH_1, Read(reply), Fail(full)]);

        let mut source = err.source();
        let mut disk_full = false;

        while let Some(err) = source {
            disk_full |= err.to_string() == "disk full";
            source = err.source();
        }

        assert!(disk_full, "{err:?}");
        assert!(ImapClientError::from(err).is_connection_lost());
    }
}

mod fetch_stream_batch {
    use alloc::{collections::BTreeMap, vec};

    use io_free::io::Io;
    use io_imap::{rfc3501::fetch_stream_batch::*, types::sequence::SequenceSet};
    use io_net::NetError;

    use crate::scripted::{
        HANDLE,
        stream::{Bodies, ImapStream, Run, Step, Step::*, run},
    };

    /// The longest response line the streamed FETCHes accept, 1 MiB.
    const MAX_LINE_LEN: usize = 1024 * 1024;

    const UID_FETCH_ALL: Step<'static> = Write(b"A1 UID FETCH 1:* (UID BODY.PEEK[])\r\n");

    fn batch(
        set: &str,
        opts: ImapMessageFetchStreamBatchOptions,
        steps: &[Step<'_>],
    ) -> Run<Result<(), ImapMessageFetchStreamBatchError>> {
        let set: SequenceSet = set.try_into().unwrap();
        let io = Io::<ImapStream>::new();
        run(
            imap_message_fetch_stream_batch(io, HANDLE, set, opts),
            steps,
        )
    }

    /// Runs a fetch of `1:*` against `steps`, giving the bodies by UID.
    fn bodies(
        opts: ImapMessageFetchStreamBatchOptions,
        steps: &[Step<'_>],
    ) -> Result<Bodies, ImapMessageFetchStreamBatchError> {
        let run = batch("1:*", opts, steps);
        run.output.map(|()| run.bodies)
    }

    fn uid_opts() -> ImapMessageFetchStreamBatchOptions {
        ImapMessageFetchStreamBatchOptions {
            uid: true,
            ..Default::default()
        }
    }

    /// imap-codec collapses `1,2,3` to the range `1:3`.
    #[test]
    fn command_requests_uid_and_body_peek() {
        let steps = [
            Write(b"A1 UID FETCH 1:3 (UID BODY.PEEK[])\r\n"),
            Read(b"A1 OK done\r\n"),
        ];

        batch("1,2,3", uid_opts(), &steps).output.unwrap();
    }

    #[test]
    fn streams_two_bodies_routed_by_uid() {
        let reply = b"* 1 FETCH (UID 10 BODY[] {5}\r\nhello)\r\n\
            * 2 FETCH (UID 11 BODY[] {5}\r\nworld)\r\n\
            A1 OK FETCH completed\r\n";
        let steps = [
            Write(b"A1 UID FETCH 10:11 (UID BODY.PEEK[])\r\n"),
            Read(reply),
            Start(10),
            Chunk(b"hello"),
            End,
            Start(11),
            Chunk(b"world"),
            End,
        ];
        let run = batch("10,11", uid_opts(), &steps);

        run.output.unwrap();
        let expected = [(Some(10), b"hello".to_vec()), (Some(11), b"world".to_vec())];
        assert_eq!(run.bodies, expected);
    }

    /// The server returns them in a different order than requested:
    /// routing follows the UID on each line, not arrival order.
    #[test]
    fn routes_by_uid_not_by_position() {
        let reply = b"* 2 FETCH (UID 11 BODY[] {3}\r\nBBB)\r\n\
            * 1 FETCH (UID 10 BODY[] {3}\r\nAAA)\r\n\
            A1 OK done\r\n";
        let steps = [
            UID_FETCH_ALL,
            Read(reply),
            Start(11),
            Chunk(b"BBB"),
            End,
            Start(10),
            Chunk(b"AAA"),
            End,
        ];
        let bodies = bodies(uid_opts(), &steps).unwrap();

        let expected = [(Some(11), b"BBB".to_vec()), (Some(10), b"AAA".to_vec())];
        assert_eq!(bodies, expected);
    }

    /// A requested UID with no data simply never appears; an interleaved
    /// untagged EXPUNGE between items is skipped.
    #[test]
    fn skips_interleaved_untagged_and_missing_uids() {
        let reply = b"* 1 FETCH (UID 10 BODY[] {2}\r\nhi)\r\n\
            * 3 EXPUNGE\r\n\
            * 4 FETCH (UID 12 BODY[] {2}\r\nyo)\r\n\
            A1 OK done\r\n";
        let steps = [
            UID_FETCH_ALL,
            Read(reply),
            Start(10),
            Chunk(b"hi"),
            End,
            Start(12),
            Chunk(b"yo"),
            End,
        ];
        let bodies = bodies(uid_opts(), &steps).unwrap();

        let expected = [(Some(10), b"hi".to_vec()), (Some(12), b"yo".to_vec())];
        assert_eq!(bodies, expected);
    }

    #[test]
    fn empty_result_completes_clean() {
        let bodies = bodies(uid_opts(), &[UID_FETCH_ALL, Read(b"A1 OK nothing\r\n")]).unwrap();

        assert!(bodies.is_empty());
    }

    #[test]
    fn tagged_no_is_an_error() {
        let err = bodies(
            uid_opts(),
            &[UID_FETCH_ALL, Read(b"A1 NO mailbox gone\r\n")],
        );

        let Err(ImapMessageFetchStreamBatchError::No(status)) = err else {
            panic!("expected No error, got {err:?}");
        };
        assert_eq!(status.text, "mailbox gone");
    }

    /// A body FETCH line whose UID cannot be parsed errs (so the caller
    /// falls back to per-message fetches) rather than misroute the body.
    #[test]
    fn body_line_without_uid_errs_for_fallback() {
        let reply = b"* 1 FETCH (BODY[] {3}\r\nxxx)\r\nA1 OK done\r\n";
        let err = bodies(uid_opts(), &[UID_FETCH_ALL, Read(reply)]).unwrap_err();

        assert!(matches!(err, ImapMessageFetchStreamBatchError::UidMissing));
    }

    #[test]
    fn line_split_across_reads_is_found() {
        let steps = [
            UID_FETCH_ALL,
            Read(b"* 1 FETCH (UID 10 BO"),
            Read(b"DY[] {2}"),
            Read(b"\r\nhi)\r\nA1 OK done\r\n"),
            Start(10),
            Chunk(b"hi"),
            End,
        ];
        let bodies = bodies(uid_opts(), &steps).unwrap();

        assert_eq!(bodies, [(Some(10), b"hi".to_vec())]);
    }

    #[test]
    fn endless_line_fails_past_the_cap() {
        let chunk = [b'x'; 64 * 1024];
        let mut steps = vec![UID_FETCH_ALL];
        steps.extend((0..=MAX_LINE_LEN / chunk.len()).map(|_| Read(&chunk)));
        let err = bodies(uid_opts(), &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapMessageFetchStreamBatchError::LineTooLong(MAX_LINE_LEN)
        ));
    }

    #[test]
    fn long_line_in_one_read_fails() {
        let mut line = vec![b'x'; MAX_LINE_LEN + 1];
        line.extend_from_slice(b"\r\n");
        let err = bodies(uid_opts(), &[UID_FETCH_ALL, Read(&line)]).unwrap_err();

        assert!(matches!(
            err,
            ImapMessageFetchStreamBatchError::LineTooLong(MAX_LINE_LEN)
        ));
    }

    #[test]
    fn literal_over_max_fails() {
        let opts = ImapMessageFetchStreamBatchOptions {
            max_literal_len: 4,
            ..uid_opts()
        };
        let reply = b"* 1 FETCH (UID 10 BODY[] {5}\r\nhello)\r\nA1 OK done\r\n";
        let err = bodies(opts, &[UID_FETCH_ALL, Read(reply)]).unwrap_err();

        let ImapMessageFetchStreamBatchError::LiteralTooLong { uid, len, max } = err else {
            panic!("expected LiteralTooLong, got {err:?}");
        };
        assert_eq!((uid, len, max), (10, 5, 4));
    }

    #[test]
    fn literal_over_declared_size_fails() {
        let opts = ImapMessageFetchStreamBatchOptions {
            sizes: BTreeMap::from([(10, 5), (11, 3)]),
            ..uid_opts()
        };
        let reply = b"* 1 FETCH (UID 10 BODY[] {5}\r\nhello)\r\n\
            * 2 FETCH (UID 11 BODY[] {5}\r\nworld)\r\n\
            A1 OK done\r\n";
        let steps = [UID_FETCH_ALL, Read(reply), Start(10), Chunk(b"hello"), End];
        let err = bodies(opts, &steps).unwrap_err();

        let ImapMessageFetchStreamBatchError::LiteralTooLong { uid, len, max } = err else {
            panic!("expected LiteralTooLong, got {err:?}");
        };
        assert_eq!((uid, len, max), (11, 5, 3));
    }

    #[test]
    fn foreign_completion_is_skipped() {
        let steps = [
            UID_FETCH_ALL,
            Read(b"B9 OK stale\r\n"),
            Read(b"* 1 FETCH (UID 10 BODY[] {5}\r\nhello)\r\nA1 OK done\r\n"),
            Start(10),
            Chunk(b"hello"),
            End,
        ];
        let bodies = bodies(uid_opts(), &steps).unwrap();

        assert_eq!(bodies, [(Some(10), b"hello".to_vec())]);
    }

    #[test]
    fn completion_holding_8bit_text_is_read() {
        let reply = "A1 NO Mailbox doesn't exist: Été\r\n";
        let err = bodies(uid_opts(), &[UID_FETCH_ALL, Read(reply.as_bytes())]).unwrap_err();

        let ImapMessageFetchStreamBatchError::No(status) = err else {
            panic!("expected ImapMessageFetchStreamBatchError::No, got {err:?}");
        };
        assert!(status.text.ends_with("??t??"));
    }

    /// The bytes past the completion stay unread in the host's buffer,
    /// where the next command reads them.
    #[test]
    fn bytes_past_completion_return_to_fragmentizer() {
        let run = batch(
            "1:*",
            uid_opts(),
            &[UID_FETCH_ALL, Read(b"A1 OK done\r\n* BYE bye\r\n")],
        );

        run.output.unwrap();
        assert_eq!(b"* BYE bye\r\n", run.unread.as_slice());
    }

    #[test]
    fn repeated_uid_fails() {
        let opts = ImapMessageFetchStreamBatchOptions {
            sizes: BTreeMap::from([(10, 5)]),
            ..uid_opts()
        };
        let reply = b"* 1 FETCH (UID 10 BODY[] {5}\r\nhello)\r\n\
            * 1 FETCH (UID 10 BODY[] {5}\r\nworld)\r\n\
            A1 OK done\r\n";
        let steps = [UID_FETCH_ALL, Read(reply), Start(10), Chunk(b"hello"), End];
        let err = bodies(opts, &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapMessageFetchStreamBatchError::UidRepeated(10)
        ));
    }

    /// A body split across the header read and the stream: the chunk
    /// holds what was read, the stream the rest, and the next message
    /// starts on a fresh read.
    #[test]
    fn body_streamed_past_the_read_then_next_message() {
        let steps = [
            UID_FETCH_ALL,
            Read(b"* 1 FETCH (UID 10 BODY[] {5}\r\nhe"),
            Start(10),
            Chunk(b"he"),
            Stream(b"llo"),
            End,
            Read(b")\r\n* 2 FETCH (UID 11 BODY[] {2}\r\n"),
            Start(11),
            Stream(b"yo"),
            End,
            Read(b")\r\nA1 OK done\r\n"),
        ];
        let bodies = bodies(uid_opts(), &steps).unwrap();

        let expected = [(Some(10), b"hello".to_vec()), (Some(11), b"yo".to_vec())];
        assert_eq!(bodies, expected);
    }

    #[test]
    fn short_stream_returns_short_body() {
        let steps = [
            UID_FETCH_ALL,
            Read(b"* 1 FETCH (UID 10 BODY[] {5}\r\n"),
            Start(10),
            Short(5),
        ];
        let err = bodies(uid_opts(), &steps).unwrap_err();

        assert!(matches!(err, ImapMessageFetchStreamBatchError::ShortBody));
    }

    /// A sink the host cannot open fails the coroutine with its error.
    #[test]
    fn failed_start_fails_with_net() {
        let steps = [
            UID_FETCH_ALL,
            Read(b"* 1 FETCH (UID 10 BODY[] {5}\r\n"),
            Fail(NetError::Interrupted),
        ];
        let err = bodies(uid_opts(), &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapMessageFetchStreamBatchError::Net(NetError::Interrupted)
        ));
    }
}

mod search {
    use core::num::NonZeroU32;

    use alloc::vec::Vec;

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::search::*,
        send::{ImapCommandError, ImapCommandFailure, ImapCommandOutput},
        types::{
            core::{AString, Vec1},
            search::SearchKey,
        },
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn search(
        criteria: Vec1<SearchKey<'static>>,
        uid: bool,
        steps: &[Step<'_>],
    ) -> Result<ImapCommandOutput<Vec<NonZeroU32>>, ImapCommandError> {
        let opts = ImapMessageSearchOptions { uid };
        let search = imap_message_search(Io::<Imap>::new(), HANDLE, criteria, opts);
        script(search, steps)
    }

    fn all(uid: bool, steps: &[Step<'_>]) -> Result<Vec<NonZeroU32>, ImapCommandError> {
        let out = search(Vec1::from(SearchKey::All), uid, steps)?;
        Ok(out.data)
    }

    #[test]
    fn success_returns_ids() {
        let steps = [
            Write(b"A1 SEARCH ALL\r\n"),
            Read(b"* SEARCH 1 2 5\r\nA1 OK SEARCH completed\r\n"),
        ];
        let ids = all(false, &steps).unwrap();

        assert_eq!(3, ids.len());
        assert_eq!(1, ids[0].get());
        assert_eq!(5, ids[2].get());
    }

    #[test]
    fn uid_variant_sends_uid_search() {
        let steps = [
            Write(b"A1 UID SEARCH ALL\r\n"),
            Read(b"A1 OK SEARCH completed\r\n"),
        ];
        assert!(all(true, &steps).unwrap().is_empty());
    }

    #[test]
    fn non_ascii_criteria_send_charset_utf8() {
        let from = AString::try_from("билеты").expect("valid astring");
        let steps = [
            Write(b"A1 SEARCH CHARSET UTF-8 FROM {12}\r\n"),
            Read(b"+ go\r\n"),
            Write("билеты".as_bytes()),
            Write(b"\r\n"),
            Read(b"A1 OK SEARCH completed\r\n"),
        ];
        let out = search(Vec1::from(SearchKey::From(from)), false, &steps).unwrap();
        assert!(out.data.is_empty());
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 SEARCH ALL\r\n"),
            Read(b"A1 NO no mailbox selected\r\n"),
        ];
        let err = all(false, &steps).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "no mailbox selected");
    }

    #[test]
    fn bye_returns_bye_error() {
        let steps = [Write(b"A1 SEARCH ALL\r\n"), Read(b"* BYE going down\r\n")];
        let err = all(false, &steps).unwrap_err();

        let ImapCommandFailure::Bye(text) = &err.failure else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }
}

mod store {
    use core::num::NonZeroU32;

    use alloc::{collections::BTreeMap, vec};

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc3501::store::*,
        send::{ImapCommandError, ImapCommandFailure},
        types::{
            core::Vec1,
            fetch::MessageDataItem,
            flag::{Flag, StoreType},
        },
    };

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn opts(uid: bool) -> ImapMessageStoreOptions {
        ImapMessageStoreOptions { uid }
    }

    fn echo(
        sequence_set: &str,
        uid: bool,
        steps: &[Step<'_>],
    ) -> Result<BTreeMap<NonZeroU32, Vec1<MessageDataItem<'static>>>, ImapCommandError> {
        let sequence_set = sequence_set.try_into().expect("valid sequence set");
        let flags = vec![Flag::Seen];
        let io = Io::<Imap>::new();
        let store = imap_message_store(io, HANDLE, sequence_set, StoreType::Add, flags, opts(uid));
        Ok(script(store, steps)?.data)
    }

    #[test]
    fn echo_success_returns_map() {
        let steps = [
            Write(b"A1 STORE 1 +FLAGS (\\Seen)\r\n"),
            Read(b"* 1 FETCH (FLAGS (\\Seen))\r\nA1 OK STORE completed\r\n"),
        ];
        assert_eq!(1, echo("1", false, &steps).unwrap().len());
    }

    #[test]
    fn echo_uid_variant_sends_uid_store() {
        let steps = [
            Write(b"A1 UID STORE 42 +FLAGS (\\Seen)\r\n"),
            Read(b"A1 OK STORE completed\r\n"),
        ];
        assert!(echo("42", true, &steps).unwrap().is_empty());
    }

    #[test]
    fn silent_success_returns_ok() {
        let steps = [
            Write(b"A1 STORE 1 +FLAGS.SILENT (\\Seen)\r\n"),
            Read(b"A1 OK STORE completed\r\n"),
        ];
        let sequence_set = "1".try_into().expect("valid sequence set");
        let flags = vec![Flag::Seen];
        let io = Io::<Imap>::new();
        let kind = StoreType::Add;
        let store = imap_message_store_silent(io, HANDLE, sequence_set, kind, flags, opts(false));

        script(store, &steps).unwrap();
    }

    #[test]
    fn echo_tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 STORE 1 +FLAGS (\\Seen)\r\n"),
            Read(b"A1 NO mailbox is read-only\r\n"),
        ];
        let err = echo("1", false, &steps).unwrap_err();

        let ImapCommandFailure::No(text) = &err.failure else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "mailbox is read-only");
    }
}
