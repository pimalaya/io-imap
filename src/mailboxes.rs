//! # Mailboxes
//!
//! What a client reads of the server's mailboxes beside a command
//! addressing one: every full name with whether it can hold others, and
//! whether a refusal says the mailbox does not exist (RFC 3501 sections
//! 5.1 and 6.3.8, RFC 5530 section 3).

use alloc::{string::String, vec::Vec};

use imap_codec::imap_types::{
    flag::FlagNameAttribute,
    mailbox::{ListMailbox, Mailbox},
    response::Code,
};
use io_free::io::Io;

use crate::{
    client::{ImapSession, error::ImapClientError},
    coroutine::ImapIo,
    rfc3501::list::imap_mailbox_list,
};

/// The full name of every mailbox of the server (`LIST "" "*"`), `INBOX`
/// spelled so, with whether it can hold others (no `\Noinferiors`, RFC
/// 3501 section 7.2.2).
pub async fn imap_mailboxes_names<V: ImapIo>(
    io: Io<V>,
    session: &mut ImapSession,
) -> Result<Vec<(String, bool)>, ImapClientError> {
    let reference = Mailbox::try_from("").expect("an empty reference is a valid mailbox");
    let pattern = ListMailbox::try_from("*").expect("`*` is a valid pattern");
    let list = imap_mailbox_list(io, session.handle, reference, pattern);
    let rows = session.run(list).await?.into_data("LIST");

    let rows = rows.into_iter().map(|(mailbox, _, attrs)| {
        let name = match mailbox {
            Mailbox::Inbox => String::from("INBOX"),
            Mailbox::Other(other) => String::from_utf8_lossy(other.inner().as_ref()).into(),
        };
        (name, !attrs.contains(&FlagNameAttribute::Noinferiors))
    });

    Ok(rows.collect())
}

/// Whether two full mailbox names name one mailbox, `INBOX` being
/// case-insensitive (RFC 3501 section 5.1).
pub fn imap_mailboxes_same(left: &str, right: &str) -> bool {
    left == right || (left.eq_ignore_ascii_case("INBOX") && right.eq_ignore_ascii_case("INBOX"))
}

/// Whether the code of a refusal says the mailbox does not exist:
/// `NONEXISTENT` (RFC 5530 section 3) or `TRYCREATE` (RFC 3501 section
/// 6.3.11, RFC 6851 section 3.3).
pub fn imap_mailboxes_code_missing(code: &Code<'_>) -> bool {
    match code {
        Code::TryCreate => true,
        Code::Other(code) => code.inner().eq_ignore_ascii_case(b"NONEXISTENT"),
        _ => false,
    }
}
