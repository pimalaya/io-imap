//! # Store
//!
//! The keyword a flag stores as (RFC 3501 section 2.3.2).

use alloc::string::String;

use imap_codec::imap_types::{core::Atom, flag::Flag};

/// The keyword flag of `raw`, its bytes that no atom carries (spaces,
/// controls, brackets, non-ASCII) replaced with `_` (an empty one being
/// `_`), so that it survives a `STORE`.
pub fn imap_messages_keyword(raw: &str) -> Flag<'static> {
    if let Ok(atom) = Atom::try_from(String::from(raw)) {
        return Flag::Keyword(atom);
    }

    let safe = |c: char| {
        c.is_ascii()
            && !c.is_control()
            && !matches!(
                c,
                ' ' | '(' | ')' | '{' | '%' | '*' | '"' | '\\' | ']' | '\x7f'
            )
    };

    let mut sanitised: String = raw.chars().map(|c| if safe(c) { c } else { '_' }).collect();
    if sanitised.is_empty() {
        sanitised.push('_');
    }

    Flag::Keyword(Atom::unvalidated(sanitised))
}
