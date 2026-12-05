//! Tests for RFC 3501: Internet Message Access Protocol (IMAP4rev1).
//!
//! All tests run IMAP coroutines against a scripted host, its reads
//! answered with pre-crafted responses, then with the end of the stream.
//! No network connection is made.

#![cfg(feature = "client")]

mod scripted;

use io_free::io::Io;
use io_imap::{
    coroutine::Imap,
    rfc3501::{capability::*, create::*, greeting::*, list::*, noop::*, select::*},
    types::mailbox::Mailbox,
};

use crate::scripted::{HANDLE, run};

const IO: Io<Imap> = Io::new();

#[test]
fn greeting_ok() {
    let response: &[u8] = b"* OK [CAPABILITY IMAP4rev1] Dovecot ready.\r\n";
    let opts = ImapGreetingGetOptions::default();
    let run = run(imap_greeting_get(IO, HANDLE, opts), [response]);

    run.output.expect("greeting accepted");
    assert!(run.written.is_empty());
}

/// No CRLF: not a complete greeting; the coroutine reaches the end of the
/// stream on its second read and fails.
#[test]
fn greeting_incomplete_rejected() {
    let response: &[u8] = b"* OK Dovecot ready.";
    let opts = ImapGreetingGetOptions::default();
    let run = run(imap_greeting_get(IO, HANDLE, opts), [response]);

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
    let run = run(imap_capability_get(IO, HANDLE), [response]);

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
    let run = run(imap_greeting_get(IO, HANDLE, opts), [response]);

    let ImapGreetingOk { capability, .. } = run.output.expect("greeting accepted");
    assert!(!capability.is_empty());
    assert!(run.written.is_empty(), "the greeting carried capabilities");
}

#[test]
fn noop_ok() {
    let response: &[u8] = b"A1 OK NOOP completed.\r\n";
    let run = run(imap_noop(IO, HANDLE), [response]);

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
    let run = run(imap_mailbox_create(IO, HANDLE, mailbox), [response]);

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
    let run = run(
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
    let run = run(imap_mailbox_select(IO, HANDLE, mailbox, opts), [response]);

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
