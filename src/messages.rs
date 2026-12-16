//! # Messages
//!
//! The command orders that act on the messages of a mailbox, spanning
//! several RFC modules: [`add`] (APPEND, then APPENDUID or a search by
//! `Message-ID`), [`store`] the keyword a flag stores as, and
//! [`imap_messages_window`] the sequence set of one page of a mailbox.

pub mod add;
pub mod store;

use alloc::{format, string::String};

/// The sequence numbers of one page of a mailbox holding `exists`
/// messages, page 1 being the most recent one, `start:end`; every message
/// (`1:*`) without a page size, `None` for an empty window.
pub fn imap_messages_window(
    exists: u32,
    page: Option<u32>,
    page_size: Option<u32>,
) -> Option<String> {
    if exists == 0 {
        return None;
    }

    let page = page.unwrap_or(1).max(1);
    let Some(size) = page_size else {
        return Some(String::from("1:*"));
    };

    if size == 0 {
        return None;
    }

    let skip = (page - 1).saturating_mul(size);
    if skip >= exists {
        return None;
    }

    let end = exists - skip;
    let start = end.saturating_sub(size - 1).max(1);
    Some(format!("{start}:{end}"))
}
