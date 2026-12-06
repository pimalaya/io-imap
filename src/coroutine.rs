//! The IMAP side of the coroutine core: the tag request, the vocabulary
//! the IMAP coroutines run over, and the capabilities they ask of any
//! other.
//!
//! The core itself (requests, vocabularies, driver, pump, buffers,
//! layers) lives in [io-free](io_free). Every client coroutine of this
//! crate is an `async fn` bounded by [`ImapIo`] or [`ImapSessionIo`], so
//! it runs over any vocabulary holding the requests it asks: [`Imap`] for
//! a host speaking IMAP only, or an application's own vocabulary declared
//! with [`vocab!`](io_free::vocab!) and holding [`ImapTagNext`] beside the
//! network requests. [`Imap`] embeds io-free's whole network group, which
//! pimalaya-stream's `NetHost::answer` answers in one arm, beside the tag
//! request.
//!
//! Each vocabulary they run over compiles a copy of them, in the crate
//! picking it: a binary driving IMAP over [`Imap`] (as the blocking client
//! does) and over a vocabulary of its own keeps the session on [`Imap`],
//! inside a layer forwarding every request into its own vocabulary, for a
//! fraction of that cost. Such a layer forwards the network group with
//! its sum's `forward` method and [`ImapTagNext`] as is, with
//! [`Forward::forward`].
//!
//! The server session (the `server` module) keeps a hand-written state
//! machine of its own.

#[cfg(test)]
pub(crate) mod script;

use core::future::Future;

use imap_codec::imap_types::core::Tag;
use io_free::{
    buffer::HostBuffers,
    forward::{self, Forward},
    io::Io,
    net::{NetConnect, NetRead, NetTlsUpgrade, NetWrite},
    pump::Answer,
    vocab,
    vocab::{Request, Yields},
};

/// Asks the host for the tag of the next command.
///
/// Tags come from the caller, unique on the connection: a coroutine asks
/// one before each tagged command and builds the command from it. A typed
/// [`Tag`] can be neither missing nor invalid, so the exchange cannot fail
/// on it.
pub enum ImapTagNext {}

impl Request for ImapTagNext {
    type Params = ();
    type Output<'a> = Tag<'static>;
}

/// A tag goes up as is: a layer passes the request one level down.
impl Forward for ImapTagNext {
    fn forward<V, W, B>(io: Io<V>, ask: (), answer: Answer<'_, W, B>) -> impl Future<Output = ()>
    where
        V: Yields<Self>,
        W: Yields<Self>,
        B: HostBuffers,
    {
        forward::owned::<Self, _, _, _, _>(io, ask, answer)
    }
}

/// What every IMAP command asks: bytes and tags.
pub trait ImapIo: Yields<NetRead> + Yields<NetWrite> + Yields<ImapTagNext> {}

impl<V: Yields<NetRead> + Yields<NetWrite> + Yields<ImapTagNext>> ImapIo for V {}

/// What opening an IMAP session asks: a command's, plus the connection
/// and its TLS upgrade.
pub trait ImapSessionIo: ImapIo + Yields<NetConnect> + Yields<NetTlsUpgrade> {}

impl<V: ImapIo + Yields<NetConnect> + Yields<NetTlsUpgrade>> ImapSessionIo for V {}

vocab! {
    Imap, ImapYield, ImapOutput {
        Net(group io_free::net_group),
        Tag(ImapTagNext),
    }
}
