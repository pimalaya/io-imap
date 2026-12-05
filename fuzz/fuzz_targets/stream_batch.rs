#![no_main]

//! Coverage-guided fuzz target for the batched FETCH body stream,
//! driven the way a consumer streams bodies to disk. Its oracle: the
//! coroutine completes and never panics, never hands over body octets
//! outside a message, never starts the same UID twice, and never
//! announces a body over its options' limit.

#[path = "host.rs"]
mod host;
#[path = "reads.rs"]
mod reads;

use std::collections::BTreeSet;

use io_imap::{
    rfc3501::fetch_stream_batch::{
        ImapMessageFetchStreamBatchOptions, imap_message_fetch_stream_batch,
    },
    types::sequence::SequenceSet,
};
use libfuzzer_sys::fuzz_target;

use crate::host::{Body, HANDLE, IO, run};

/// The largest body the target accepts, small enough to be reached.
const MAX_LITERAL_LEN: u32 = 4096;

fuzz_target!(|data: &[u8]| {
    let set: SequenceSet = "1:*".try_into().unwrap();
    let opts = ImapMessageFetchStreamBatchOptions {
        uid: true,
        max_literal_len: MAX_LITERAL_LEN,
        ..Default::default()
    };
    let fetch = imap_message_fetch_stream_batch(IO, HANDLE, set, opts);
    let mut started = BTreeSet::new();
    let mut open = false;

    let check = |body| match body {
        Body::Start(uid) => {
            assert!(!open, "message started within a message");
            assert!(started.insert(uid), "UID {uid} started twice");
            open = true;
        }
        Body::Chunk(len) => {
            assert!(open, "body chunk outside a message");
            assert!(len <= MAX_LITERAL_LEN as usize);
        }
        Body::Stream(len) => {
            assert!(open, "body stream outside a message");
            assert!(len <= MAX_LITERAL_LEN);
        }
        Body::End => {
            assert!(open, "message ended outside a message");
            open = false;
        }
    };

    run(fetch, data, check).ok();
});
