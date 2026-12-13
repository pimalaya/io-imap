//! # Message bodies
//!
//! The catalogue slot of the requests moving message bodies between a
//! stream and the application's storage, asked by the streamed FETCHes
//! and APPEND: [`ImapMessageBody`] groups them, and [`ImapMessageBodies`]
//! serves them over an [`ImapMessageBodySink`].
//!
//! The storage is a module of the catalogue, not a value lent to each
//! command: a command only reaches its runner's `run`, so a lent value
//! would be answered by a layer inside the run, whose read buffer dies with
//! it and takes the bytes read past the response along. A module answers
//! where every other request is answered, on the catalogue's own buffers.
//!
//! An application names the module with its sink in a Rust module of its
//! own, and sets the sink on `App::modules` before each command:
//!
//! ```rust,ignore
//! mod body {
//!     pub type Module<'a> = io_imap::body::ImapMessageBodies<crate::Files>;
//!     pub type Slot = io_imap::body::ImapMessageBody;
//! }
//! ```
//!
//! A body moved off the stream ([`ImapMessageBodyStream`]) or onto it
//! ([`ImapMessageBodyWrite`]) is answered by a coroutine of the module, run
//! on the same catalogue: it reads and writes the stream through the net
//! module and asks the sink chunk by chunk ([`ImapMessageBodyChunk`],
//! [`ImapMessageBodyRead`]).

use core::future::Future;

use alloc::{vec, vec::Vec};

use io_free::{
    app::{self, Serve, ServeAsync},
    buffer::{Handle, HostBuffers},
    forward::{self, Forward},
    io::Io,
    pump::Answer,
    slot::Route,
    vocab,
    vocab::{Fallible, Request, Yields},
};
use io_net::{NET_WRITE_CHUNK, NetAsk, NetError};
use log::trace;

use crate::rfc3501::{
    append_stream::{ImapMessageAppendStreamIo, ImapMessageBodyWrite},
    fetch_stream::{ImapMessageBodyChunk, ImapMessageBodyStream},
    fetch_stream_batch::{ImapMessageBodyEnd, ImapMessageBodyStart, ImapMessageFetchStreamBatchIo},
};

/// Asks the storage the next octets of the message an APPEND streams, at
/// most the given number: none means the message ended.
///
/// Asked by the coroutine answering [`ImapMessageBodyWrite`]; the storage
/// fails it with the error of its source.
pub enum ImapMessageBodyRead {}

impl Request for ImapMessageBodyRead {
    type Params = usize;
    type Output<'a> = Result<Vec<u8>, NetError>;
}

impl Route for ImapMessageBodyRead {
    type Slot = ImapMessageBody;
}

impl Fallible for ImapMessageBodyRead {
    type Error = NetError;

    fn fail<'a>(err: NetError) -> Self::Output<'a> {
        Err(err)
    }
}

/// The octets go up as they are: a layer passes the request one level
/// down.
impl Forward for ImapMessageBodyRead {
    fn forward<V, W, B>(io: Io<V>, ask: usize, answer: Answer<'_, W, B>) -> impl Future<Output = ()>
    where
        V: Yields<Self>,
        W: Yields<Self>,
        B: HostBuffers,
    {
        forward::owned::<Self, _, _, _, _>(io, ask, answer)
    }
}

vocab! {
    ImapMessageBody, ImapMessageBodyYield, ImapMessageBodyOutput {
        Start(ImapMessageBodyStart),
        Chunk(ImapMessageBodyChunk),
        Stream(ImapMessageBodyStream),
        End(ImapMessageBodyEnd),
        Write(ImapMessageBodyWrite),
        Read(ImapMessageBodyRead),
    }
}

/// What the streamed commands and their body module ask: the streamed
/// FETCHes', the streamed APPEND's and the reads of its message.
pub trait ImapMessageBodyIo:
    ImapMessageFetchStreamBatchIo + ImapMessageAppendStreamIo + Yields<ImapMessageBodyRead>
{
}

impl<V> ImapMessageBodyIo for V where
    V: ImapMessageFetchStreamBatchIo + ImapMessageAppendStreamIo + Yields<ImapMessageBodyRead>
{
}

/// The application's storage of message bodies.
///
/// A single streamed FETCH writes its body with no start nor end; a
/// batched one starts each body with the UID of its message. A failure
/// fails the command with it, the stream left mid-response: wrap the
/// storage's own error with [`NetError::failed`].
pub trait ImapMessageBodySink {
    /// A message body begins, for the message `uid`.
    fn start(&mut self, uid: u32) -> Result<(), NetError>;

    /// Octets of the current message body.
    fn write(&mut self, bytes: &[u8]) -> Result<(), NetError>;

    /// The current message body ended.
    fn end(&mut self) -> Result<(), NetError>;

    /// Reads the next octets of the message to append into `buf`, `0` once
    /// it ended.
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, NetError>;
}

/// The module serving the [`ImapMessageBody`] slot over the sink `S`.
#[derive(Debug, Default)]
pub struct ImapMessageBodies<S> {
    /// Where the bodies go, and where an APPEND reads its message.
    pub sink: S,
}

impl<S: Default> app::Module<'_> for ImapMessageBodies<S> {
    type Vocab = ImapMessageBody;
    type View = ();

    fn new((): ()) -> Self {
        Self::default()
    }
}

impl<S, V> Serve<ImapMessageBody, V> for ImapMessageBodies<S>
where
    S: ImapMessageBodySink,
    V: ImapMessageBodyIo,
{
    fn serve<B: HostBuffers>(&mut self, ask: ImapMessageBodyYield, answer: Answer<'_, V, B>) {
        match ask {
            ImapMessageBodyYield::Start(uid) => {
                let started = self.sink.start(uid);
                answer.reply(<V as Yields<ImapMessageBodyStart>>::reply(started));
            }
            ImapMessageBodyYield::Chunk(bytes) => {
                let written = self.sink.write(&bytes);
                answer.reply(<V as Yields<ImapMessageBodyChunk>>::reply(written));
            }
            ImapMessageBodyYield::End(()) => {
                let ended = self.sink.end();
                answer.reply(<V as Yields<ImapMessageBodyEnd>>::reply(ended));
            }
            ImapMessageBodyYield::Read(len) => {
                let mut chunk = vec![0; len];
                let read = self.sink.read(&mut chunk).map(|n| {
                    chunk.truncate(n);
                    chunk
                });
                answer.reply(<V as Yields<ImapMessageBodyRead>>::reply(read));
            }
            ImapMessageBodyYield::Stream(_) | ImapMessageBodyYield::Write(_) => {
                unreachable!("a body moving on a stream is answered by the front")
            }
        }
    }

    fn front(
        &self,
        io: Io<V>,
        ask: ImapMessageBodyYield,
    ) -> Result<impl Future<Output = V::Output<'static>> + use<S, V>, ImapMessageBodyYield> {
        imap_message_body_front(io, ask)
    }
}

impl<S, V> ServeAsync<ImapMessageBody, V> for ImapMessageBodies<S>
where
    S: ImapMessageBodySink,
    V: ImapMessageBodyIo,
{
    async fn serve<B: HostBuffers>(&mut self, ask: ImapMessageBodyYield, answer: Answer<'_, V, B>) {
        Serve::serve(self, ask, answer)
    }

    fn front(
        &self,
        io: Io<V>,
        ask: ImapMessageBodyYield,
    ) -> Result<impl Future<Output = V::Output<'static>> + use<S, V>, ImapMessageBodyYield> {
        imap_message_body_front(io, ask)
    }
}

/// The coroutine answering a body moving on a stream, `ask` back for any
/// other request.
fn imap_message_body_front<V: ImapMessageBodyIo>(
    io: Io<V>,
    ask: ImapMessageBodyYield,
) -> Result<impl Future<Output = V::Output<'static>>, ImapMessageBodyYield> {
    let (stream, (handle, len)) = match ask {
        ImapMessageBodyYield::Stream(params) => (true, params),
        ImapMessageBodyYield::Write(params) => (false, params),
        ask => return Err(ask),
    };

    Ok(async move {
        if stream {
            let moved = imap_message_body_from_stream(io, handle, len).await;
            <V as Yields<ImapMessageBodyStream>>::reply(moved)
        } else {
            let moved = imap_message_body_to_stream(io, handle, len).await;
            <V as Yields<ImapMessageBodyWrite>>::reply(moved)
        }
    })
}

/// Moves exactly `len` octets of `handle` to the sink, chunk by chunk, the
/// octets read past them left unread; the stream ending first is
/// [`NetError::Eof`].
async fn imap_message_body_from_stream<V: ImapMessageBodyIo>(
    io: Io<V>,
    handle: Handle,
    len: u32,
) -> Result<(), NetError> {
    let mut left = len as usize;
    trace!("stream {left} body octets to the sink");

    while left > 0 {
        let chunk = io
            .read_until(handle, |mut view| {
                let n = left.min(view.data().len());

                if n == 0 {
                    return None;
                }

                let chunk = view.data()[..n].to_vec();
                view.consume(n);
                Some(chunk)
            })
            .await?;

        left -= chunk.len();
        io.r#yield::<ImapMessageBodyChunk, _, _>(chunk, |written| written)
            .await?;
    }

    Ok(())
}

/// Moves exactly `len` octets of the sink's message to `handle`, at most
/// [`NET_WRITE_CHUNK`] at a time; the message ending first is
/// [`NetError::Eof`].
async fn imap_message_body_to_stream<V: ImapMessageBodyIo>(
    io: Io<V>,
    handle: Handle,
    len: u32,
) -> Result<(), NetError> {
    let mut left = len as usize;
    trace!("stream {left} message octets from the sink");

    while left > 0 {
        let want = left.min(NET_WRITE_CHUNK);
        let mut chunk = io
            .r#yield::<ImapMessageBodyRead, _, _>(want, |read| read)
            .await?;

        if chunk.is_empty() {
            return Err(NetError::Eof);
        }

        chunk.truncate(want);
        left -= chunk.len();
        io.write_owned(handle, chunk).await?;
    }

    Ok(())
}
