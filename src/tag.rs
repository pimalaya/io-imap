//! # Tags
//!
//! The catalogue module answering [`ImapTagNext`], named in an `app!` line
//! of its own (`tag: io_imap::tag;`): `A1`, `A2` and so on, counted per
//! catalogue, so that no two commands of one connection share a tag.

use alloc::format;

use imap_codec::imap_types::core::Tag;
use io_free::{
    app::{self, Serve, ServeAsync},
    buffer::HostBuffers,
    pump::Answer,
    vocab::Yields,
};

use crate::coroutine::ImapTagNext;

/// Counts the tags given.
#[derive(Clone, Debug, Default)]
pub struct ImapTags {
    /// The number of tags given so far.
    pub count: u64,
}

impl ImapTags {
    /// The next tag.
    pub fn generate(&mut self) -> Tag<'static> {
        self.count = self.count.wrapping_add(1);
        Tag::unvalidated(format!("A{}", self.count))
    }
}

impl app::Module<'_> for ImapTags {
    type Vocab = ImapTagNext;
    type View = ();

    fn new((): ()) -> Self {
        Self::default()
    }
}

impl<V: Yields<ImapTagNext>> Serve<ImapTagNext, V> for ImapTags {
    fn serve<B: HostBuffers>(&mut self, (): (), answer: Answer<'_, V, B>) {
        answer.reply(V::reply(self.generate()));
    }
}

impl<V: Yields<ImapTagNext>> ServeAsync<ImapTagNext, V> for ImapTags {
    async fn serve<B: HostBuffers>(&mut self, (): (), answer: Answer<'_, V, B>) {
        answer.reply(V::reply(self.generate()));
    }
}

/// The module a catalogue reads.
pub type Module<'a> = ImapTags;

/// Its slot: the tag request itself.
pub type Slot = ImapTagNext;
