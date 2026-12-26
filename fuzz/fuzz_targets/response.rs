#![no_main]

//! Coverage-guided fuzz target for the response side of the commonest
//! coroutines. One oracle: whatever a server sends, however it is
//! segmented, a coroutine completes, never panics, and never spins once
//! the input is used up.
//!
//! The greeting and STARTTLS coroutines are in, since they read before
//! TLS on a plaintext connection, where anyone on the path speaks.

#[path = "host.rs"]
mod host;
#[path = "reads.rs"]
mod reads;

use core::num::NonZeroU32;

use io_imap::{
    rfc3501::{
        copy::{ImapCopyUid, ImapMessageCopyOptions, imap_message_copy},
        examine::{ImapMailboxExamineOptions, imap_mailbox_examine},
        fetch::{ImapMessageFetchOptions, imap_message_fetch},
        fetch_stream::{ImapMessageFetchStreamOptions, imap_message_fetch_stream},
        greeting::{ImapGreetingGetOptions, imap_greeting_get},
        list::imap_mailbox_list,
        search::{ImapMessageSearchOptions, imap_message_search},
        select::imap_mailbox_select,
        starttls::imap_start_tls,
    },
    rfc5256::sort::{ImapMessageSortOptions, imap_message_sort},
    rfc6851::r#move::{ImapMessageMoveOptions, imap_message_move},
    types::{
        core::Vec1,
        extensions::sort::{SortCriterion, SortKey},
        fetch::{MacroOrMessageDataItemNames, MessageDataItemName},
        search::SearchKey,
        sequence::SequenceSet,
    },
};
use libfuzzer_sys::fuzz_target;

use crate::host::{Body, HANDLE, IO, MAX_RESUMES, run};

/// The largest streamed body the target accepts, small enough to be reached.
const MAX_LITERAL_LEN: u32 = 4096;

fuzz_target!(|data: &[u8]| {
    let Some((selector, data)) = data.split_first() else {
        return;
    };

    let ignore = |_| {};

    match selector % 12 {
        0 => {
            let opts = ImapGreetingGetOptions {
                ensure_capabilities: true,
            };
            run(imap_greeting_get(IO, HANDLE, opts), data, ignore).ok();
        }
        1 => {
            run(imap_start_tls(IO, HANDLE), data, ignore).ok();
        }
        2 => {
            let mailbox = "INBOX".try_into().unwrap();
            let select = imap_mailbox_select(IO, HANDLE, mailbox, Default::default());
            run(select, data, ignore).ok();
        }
        3 => {
            let mailbox = "INBOX".try_into().unwrap();
            let opts = ImapMailboxExamineOptions::default();
            run(
                imap_mailbox_examine(IO, HANDLE, mailbox, opts),
                data,
                ignore,
            )
            .ok();
        }
        4 => {
            let reference = "".try_into().unwrap();
            let pattern = "*".try_into().unwrap();
            run(
                imap_mailbox_list(IO, HANDLE, reference, pattern),
                data,
                ignore,
            )
            .ok();
        }
        5 => {
            let opts = ImapMessageSearchOptions { uid: true };
            let criteria = Vec1::from(SearchKey::All);
            run(
                imap_message_search(IO, HANDLE, criteria, opts),
                data,
                ignore,
            )
            .ok();
        }
        6 => {
            let sort = Vec1::from(SortCriterion {
                reverse: true,
                key: SortKey::Date,
            });
            let opts = ImapMessageSortOptions {
                uid: true,
                ..Default::default()
            };
            let search = Vec1::from(SearchKey::All);
            run(
                imap_message_sort(IO, HANDLE, sort, search, opts),
                data,
                ignore,
            )
            .ok();
        }
        7 => {
            let items = MacroOrMessageDataItemNames::MessageDataItemNames(vec![
                MessageDataItemName::Uid,
                MessageDataItemName::Flags,
                MessageDataItemName::Envelope,
                MessageDataItemName::BodyStructure,
                MessageDataItemName::Rfc822Size,
            ]);
            let opts = ImapMessageFetchOptions {
                uid: true,
                ..Default::default()
            };
            let set: SequenceSet = "1:*".try_into().unwrap();
            run(
                imap_message_fetch(IO, HANDLE, set, items, opts),
                data,
                ignore,
            )
            .ok();
        }
        8 => {
            let items = MacroOrMessageDataItemNames::MessageDataItemNames(vec![
                MessageDataItemName::Uid,
                MessageDataItemName::BodyExt {
                    section: None,
                    partial: None,
                    peek: true,
                },
            ]);
            let opts = ImapMessageFetchOptions::default();
            let set: SequenceSet = "1:*".try_into().unwrap();
            run(
                imap_message_fetch(IO, HANDLE, set, items, opts),
                data,
                ignore,
            )
            .ok();
        }
        9 => {
            let set: SequenceSet = "1:*".try_into().unwrap();
            let mailbox = "Archive".try_into().unwrap();
            let opts = ImapMessageCopyOptions { uid: true };
            let copy = imap_message_copy(IO, HANDLE, set, mailbox, opts);

            if let Ok(Some(copyuid)) = run(copy, data, ignore) {
                check_copyuid(&copyuid);
            }
        }
        10 => {
            let set: SequenceSet = "1:*".try_into().unwrap();
            let mailbox = "Archive".try_into().unwrap();
            let opts = ImapMessageMoveOptions { uid: true };
            let r#move = imap_message_move(IO, HANDLE, set, mailbox, opts);

            if let Ok(Some(copyuid)) = run(r#move, data, ignore) {
                check_copyuid(&copyuid);
            }
        }
        _ => stream(data),
    }
});

/// A COPYUID pairs as many UIDs as it counts, however wide its ranges.
fn check_copyuid(copyuid: &ImapCopyUid) {
    let pairs = copyuid.pairs().take(MAX_RESUMES).count() as u64;
    assert_eq!(pairs, copyuid.count().min(MAX_RESUMES as u64));
}

/// Drives the single-message FETCH body stream, which never hands over
/// more body octets than its `max_literal_len`.
fn stream(data: &[u8]) {
    let opts = ImapMessageFetchStreamOptions {
        uid: true,
        max_literal_len: MAX_LITERAL_LEN,
        ..Default::default()
    };
    let fetch = imap_message_fetch_stream(IO, HANDLE, NonZeroU32::MIN, opts);

    let check = |body| match body {
        Body::Chunk(len) => assert!(len <= MAX_LITERAL_LEN as usize),
        Body::Stream(len) => assert!(len <= MAX_LITERAL_LEN),
        Body::Start(_) | Body::End => panic!("batch request from a single body stream"),
    };

    run(fetch, data, check).ok();
}
