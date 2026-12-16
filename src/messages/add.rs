//! # Add
//!
//! Appends a message and tells its UID (RFC 3501 section 6.3.11, RFC
//! 4315 section 3).

use core::num::NonZeroU32;

use alloc::{format, string::String};

use imap_codec::imap_types::{
    core::{AString, Vec1},
    mailbox::Mailbox,
    search::SearchKey,
};
use io_free::io::Io;
use log::debug;

use crate::{
    client::{ImapSession, error::ImapClientError},
    coroutine::ImapIo,
    rfc3501::{
        append::{ImapMessageAppendOptions, imap_message_append},
        search::{ImapMessageSearchOptions, imap_message_search},
        select::{ImapMailboxSelectOptions, imap_mailbox_select},
    },
};

/// Appends `message` to `mailbox`, giving its UID when the server tells
/// it.
///
/// The UID is the one APPENDUID names; RFC 4315 making it a SHOULD, it is
/// else the highest of a `UID SEARCH HEADER Message-ID` for `message_id`
/// (the bare id of the message, `None` searching nothing) once `mailbox`
/// is selected. A failing lookup leaves the UID unknown, the message
/// being stored; only a failing APPEND fails.
pub async fn imap_message_add<V: ImapIo>(
    io: Io<V>,
    session: &mut ImapSession,
    mailbox: Mailbox<'_>,
    message: &[u8],
    message_id: Option<&str>,
    opts: ImapMessageAppendOptions,
) -> Result<Option<NonZeroU32>, ImapClientError> {
    let append = imap_message_append(io, session.handle, mailbox.clone(), message, opts);
    let (_, appenduid) = session.run(append).await?;

    if let Some(uid) = appenduid.and_then(|(_, uid)| NonZeroU32::new(uid)) {
        return Ok(Some(uid));
    }

    let Some(message_id) = message_id else {
        debug!("no APPENDUID and no Message-ID to search, appended UID unknown");
        return Ok(None);
    };

    let Some(key) = message_id_key(message_id) else {
        debug!("no APPENDUID and an unsearchable Message-ID, appended UID unknown");
        return Ok(None);
    };

    let select_opts = ImapMailboxSelectOptions::default();
    let select = imap_mailbox_select(io, session.handle, mailbox, select_opts);
    if let Err(err) = session.run(select).await {
        debug!("cannot select the mailbox appended to, appended UID unknown: {err}");
        return Ok(None);
    }

    let opts = ImapMessageSearchOptions { uid: true };
    let search = imap_message_search(io, session.handle, Vec1::from(key), opts);
    let uid = match session.run(search).await {
        Ok(found) => found.into_data("SEARCH").into_iter().max(),
        Err(err) => {
            debug!("cannot search the message appended, its UID unknown: {err}");
            return Ok(None);
        }
    };

    if uid.is_none() {
        debug!("no APPENDUID and no match for {message_id}, appended UID unknown");
    }

    Ok(uid)
}

/// The `HEADER Message-ID` key of a bare id, sent in angle brackets;
/// `None` when the id is no IMAP string.
///
/// RFC 3501 matches a substring, so the bracketed id matches where the
/// bare one does, and some servers match the whole value alone.
fn message_id_key(id: &str) -> Option<SearchKey<'static>> {
    let name = AString::try_from(String::from("Message-ID")).ok()?;
    let value = AString::try_from(format!("<{id}>")).ok()?;
    Some(SearchKey::Header(name, value))
}
