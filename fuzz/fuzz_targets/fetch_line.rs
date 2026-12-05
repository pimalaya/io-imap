#![no_main]

//! Coverage-guided fuzz target for the recovery of a FETCH response
//! that does not decode whole. Each input is the rest of a `* 1 FETCH (`
//! line, then the completion. Its oracle: the FETCH completes, never
//! panics, and every failed item it names is bytes the server sent.

#[path = "host.rs"]
mod host;
#[path = "reads.rs"]
mod reads;

use io_imap::{
    rfc3501::fetch::{ImapMessageFetchOptions, imap_message_fetch},
    types::{
        fetch::{Macro, MacroOrMessageDataItemNames},
        sequence::SequenceSet,
    },
};
use libfuzzer_sys::fuzz_target;

use crate::host::{HANDLE, IO, run};

fuzz_target!(|data: &[u8]| {
    let Some((size, line)) = data.split_first() else {
        return;
    };

    let mut input = vec![*size];
    input.extend_from_slice(b"* 1 FETCH (");
    input.extend_from_slice(line);
    input.extend_from_slice(b"\r\nA1 OK done\r\n");

    let set: SequenceSet = "1:*".try_into().unwrap();
    let items = MacroOrMessageDataItemNames::Macro(Macro::Full);
    let opts = ImapMessageFetchOptions::default();
    let fetch = imap_message_fetch(IO, HANDLE, set, items, opts);

    let Ok(out) = run(fetch, &input, |_| {}) else {
        return;
    };

    for partial in &out.partial {
        assert!(!partial.failed.is_empty());

        for item in &partial.failed {
            let raw = item.raw.declassify();
            assert!(String::from_utf8_lossy(raw).starts_with(&item.name));
            assert!(input.windows(raw.len()).any(|bytes| bytes == &**raw));
        }
    }
});
