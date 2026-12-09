//! # Scripted watch module
//!
//! [`Watched`], the watch module of the test catalogues: it keeps the
//! events a watch handed over and whether it opened its mailbox.

use io_free::{
    app::{self, Serve, ServeAsync},
    buffer::HostBuffers,
    pump::Answer,
    vocab::Yields,
};
use io_imap::watch::{
    ImapMailboxWatch, ImapMailboxWatchEmit, ImapMailboxWatchEvent, ImapMailboxWatchOpen,
    ImapMailboxWatchYield,
};

/// What the watch handed over.
#[derive(Debug, Default)]
pub struct Watched {
    /// The events, in order.
    pub events: Vec<ImapMailboxWatchEvent>,
    /// Whether the watch told its mailbox open.
    pub opened: bool,
}

impl app::Module<'_> for Watched {
    type Vocab = ImapMailboxWatch;
    type View = ();

    fn new((): ()) -> Self {
        Self::default()
    }
}

impl<V> Serve<ImapMailboxWatch, V> for Watched
where
    V: Yields<ImapMailboxWatchEmit> + Yields<ImapMailboxWatchOpen>,
{
    fn serve<B: HostBuffers>(&mut self, ask: ImapMailboxWatchYield, answer: Answer<'_, V, B>) {
        match ask {
            ImapMailboxWatchYield::Emit(event) => {
                self.events.push(event);
                answer.reply(<V as Yields<ImapMailboxWatchEmit>>::reply(()));
            }
            ImapMailboxWatchYield::Open(()) => {
                self.opened = true;
                answer.reply(<V as Yields<ImapMailboxWatchOpen>>::reply(()));
            }
        }
    }
}

impl<V> ServeAsync<ImapMailboxWatch, V> for Watched
where
    V: Yields<ImapMailboxWatchEmit> + Yields<ImapMailboxWatchOpen>,
{
    async fn serve<B: HostBuffers>(
        &mut self,
        ask: ImapMailboxWatchYield,
        answer: Answer<'_, V, B>,
    ) {
        Serve::serve(self, ask, answer)
    }
}

/// The module a test catalogue reads.
pub type Module<'a> = Watched;

/// Its slot.
pub type Slot = ImapMailboxWatch;
