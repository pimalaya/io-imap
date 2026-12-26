//! # Scripted random module
//!
//! [`RandomScripted`], the random module of a test catalogue: it draws
//! tags `A1`, `A2` and so on and any other bytes 0, 1, 2 and so on
//! ([`draw`]), or fails when told to.

use io_free::{
    app::{self, Serve, ServeAsync},
    buffer::HostBuffers,
    pump::Answer,
    vocab::Yields,
};
use io_imap::coroutine::IMAP_TAG_LEN;
use io_random::{RandomBytes, RandomError, RandomSlot};

use crate::scripted::draw;

/// What the module was asked, and whether it fails.
#[derive(Debug, Default)]
pub struct RandomScripted {
    /// How many bytes each request asked, the tags apart.
    pub asked: Vec<usize>,
    /// How many tags were drawn.
    pub tags: usize,
    /// Whether to fail every request with [`RandomError::Unavailable`].
    pub unavailable: bool,
}

impl RandomScripted {
    fn bytes(&mut self, len: usize) -> Result<Vec<u8>, RandomError> {
        if len != IMAP_TAG_LEN {
            self.asked.push(len);
        }

        match self.unavailable {
            true => Err(RandomError::Unavailable),
            false => Ok(draw(&mut self.tags, len)),
        }
    }
}

impl app::Module<'_> for RandomScripted {
    type Vocab = RandomBytes;
    type View = ();

    fn new((): ()) -> Self {
        Self::default()
    }
}

impl<V: Yields<RandomBytes>> Serve<RandomBytes, V> for RandomScripted {
    fn serve<B: HostBuffers>(&mut self, len: usize, answer: Answer<'_, V, B>) {
        answer.reply(V::reply(self.bytes(len)));
    }
}

impl<V: Yields<RandomBytes>> ServeAsync<RandomBytes, V> for RandomScripted {
    async fn serve<B: HostBuffers>(&mut self, len: usize, answer: Answer<'_, V, B>) {
        answer.reply(V::reply(self.bytes(len)));
    }
}

/// The module a test catalogue reads.
pub type Module<'a> = RandomScripted;

/// Its slot.
pub type Slot = RandomSlot;
