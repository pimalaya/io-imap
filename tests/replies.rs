//! How a client reads responses, whatever the server's bytes are cut
//! into, and what it leaves unread for the next command.

#![cfg(feature = "std")]

mod scripted;

use std::{collections::BTreeMap, num::NonZeroU32};

use io_imap::{
    client::ImapClient,
    types::{
        core::Vec1,
        fetch::{MacroOrMessageDataItemNames, MessageDataItem, MessageDataItemName},
        response::Capability,
        sequence::SequenceSet,
    },
};

use crate::scripted::Scripted;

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
/// `chunks`.
fn greeting_then_fetch(chunks: Vec<&[u8]>) -> Seen {
    let mut client = Scripted::new(chunks);
    let greeting = client.greeting().expect("greeting");

    let set = SequenceSet::try_from("12").unwrap();
    let body = MessageDataItemName::BodyExt {
        section: None,
        partial: None,
        peek: false,
    };
    let items =
        MacroOrMessageDataItemNames::MessageDataItemNames(vec![MessageDataItemName::Flags, body]);
    let fetched = client.fetch(set, items, Default::default()).expect("FETCH");

    let unread = client.unread();
    (
        greeting.capability,
        fetched.data,
        client.host.written(),
        unread,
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
    let mut client = Scripted::new([first, b"A2 OK done\r\n".as_slice()]);

    let noop = client.noop().expect("first NOOP");
    assert_eq!(None, noop.data.exists);
    assert_eq!(b"* 3 EXISTS\r\n".as_slice(), client.unread());

    let noop = client.noop().expect("second NOOP");
    assert_eq!(Some(3), noop.data.exists);
    assert!(client.unread().is_empty());

    assert_eq!(2, client.host.read_count);
    assert_eq!(b"A1 NOOP\r\nA2 NOOP\r\n".as_slice(), client.host.written());
}

/// RAW ends on the completion of its last command: the responses read
/// past it in the same read stay unread, for the next command.
#[test]
fn raw_leaves_the_bytes_past_its_completion_unread() {
    let raw: &[u8] = b"raw1 OK done\r\n* 2 EXISTS\r\n";
    let mut client = Scripted::new([raw, b"A1 OK done\r\n".as_slice()]);

    let responses = client.raw(b"raw1 NOOP\r\n").expect("RAW");
    assert_eq!(vec![b"raw1 OK done\r\n".to_vec()], responses);

    let noop = client.noop().expect("NOOP");
    assert_eq!(Some(2), noop.data.exists);
    assert_eq!(2, client.host.read_count);
}

/// A greeting followed by the end of the stream fails the next command,
/// its read answered with nothing.
#[test]
fn the_end_of_the_stream_fails_the_next_command() {
    let mut client = Scripted::new([b"* OK [CAPABILITY IMAP4rev1] ready\r\n".as_slice()]);
    client.greeting().expect("greeting");

    let err = client.noop().expect_err("NOOP after the end of the stream");
    assert!(err.is_connection_lost(), "{err:?}");
}
