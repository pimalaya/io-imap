//! The host the client targets share: it runs a coroutine through a pump,
//! answering its reads with the fuzz input cut into reads, every tag drawn
//! `A1` and every write with success, and reporting the body requests of
//! the streamed FETCHes to the target's oracle.

use std::{future::Future, pin::pin};

use io_free::{
    buffer::{Handle, ReadBuffer},
    io::Io,
    pump::{Pump, PumpState},
    vocab,
};
use io_imap::rfc3501::{
    fetch_stream::{ImapMessageBodyChunk, ImapMessageBodyStream},
    fetch_stream_batch::{ImapMessageBodyEnd, ImapMessageBodyStart},
};
use io_net::{NetAnswer, NetError, NetRead, NetReadParams, NetWrite};
use io_random::RandomBytes;

use crate::reads::Reads;

vocab! {
    Fuzz, FuzzYield, FuzzOutput {
        Read(NetRead),
        Write(NetWrite),
        Random(RandomBytes),
        Chunk(ImapMessageBodyChunk),
        Stream(ImapMessageBodyStream),
        Start(ImapMessageBodyStart),
        End(ImapMessageBodyEnd),
    }
}

/// The vocabulary token the targets run their coroutines with.
pub const IO: Io<Fuzz> = Io::new();

/// The handle of the one stream the host serves.
pub const HANDLE: Handle = Handle(0);

/// The most resumes a coroutine is given to complete.
///
/// Each read takes at least one octet of the input, or reports its end,
/// so a coroutine still running past this bound loops without reading.
pub const MAX_RESUMES: usize = 100_000;

/// A body request of a streamed FETCH, for the target's oracle.
///
/// Each target reads the fields its own oracle needs, none of them all.
#[allow(dead_code)]
pub enum Body {
    /// A body begins, for this UID.
    Start(u32),
    /// Octets of the body the coroutine already read, this many.
    Chunk(usize),
    /// The host is asked to move this many octets off the stream.
    Stream(u32),
    /// The current body is complete.
    End,
}

/// The server side of the stream: the input, cut into reads, and the
/// rest of the read last cut that the reader had no room for.
struct Wire<'a> {
    reads: Reads<'a>,
    pending: &'a [u8],
}

impl<'a> Wire<'a> {
    /// Copies the next octets into `buf`, at most one read's worth; zero
    /// once the input is used up.
    fn read(&mut self, buf: &mut [u8]) -> usize {
        if self.pending.is_empty() {
            self.pending = self.reads.next();
        }

        let n = self.pending.len().min(buf.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending = &self.pending[n..];
        n
    }

    /// Takes exactly `len` octets off the wire, as a host moving a body
    /// to its sink does, failing with EOF when the input ends first.
    fn stream(&mut self, len: u32) -> Result<(), NetError> {
        let mut left = len as usize;

        while left > 0 {
            if self.pending.is_empty() {
                self.pending = self.reads.next();

                if self.pending.is_empty() {
                    return Err(NetError::Eof);
                }
            }

            let n = self.pending.len().min(left);
            self.pending = &self.pending[n..];
            left -= n;
        }

        Ok(())
    }
}

/// Runs `coroutine` to completion against `data`, handing each body
/// request to `body` before answering it.
///
/// Panics when the coroutine is still running after [`MAX_RESUMES`]:
/// once the input is used up, every read reports its end, so a coroutine
/// must complete.
pub fn run<F: Future>(coroutine: F, data: &[u8], mut body: impl FnMut(Body)) -> F::Output {
    let coroutine = pin!(coroutine);
    let mut pump = Pump::<Fuzz, _, _>::new(coroutine, ReadBuffer::new(4096, 1024 * 1024));
    let mut wire = Wire {
        reads: Reads::new(data),
        pending: &[],
    };

    for _ in 0..MAX_RESUMES {
        let (request, mut answer) = match pump.resume() {
            PumpState::Yielded { request, answer } => (request, answer),
            PumpState::Complete(output) => return output,
        };

        match request {
            FuzzYield::Read(NetReadParams { handle, .. }) => match answer.spare(handle) {
                Ok(spare) => {
                    let n = wire.read(spare);
                    answer.filled(handle, n);
                }
                Err(err) => answer.fail::<NetRead>(err.into()),
            },
            FuzzYield::Write(_) => answer.reply(FuzzOutput::Write(Ok(()))),
            FuzzYield::Random(len) => {
                let mut octets = vec![0; len];
                octets[len - 1] = 1;
                answer.reply(FuzzOutput::Random(Ok(octets)));
            }
            FuzzYield::Chunk(bytes) => {
                body(Body::Chunk(bytes.len()));
                answer.reply(FuzzOutput::Chunk(Ok(())));
            }
            FuzzYield::Stream((_, len)) => {
                body(Body::Stream(len));
                answer.reply(FuzzOutput::Stream(wire.stream(len)));
            }
            FuzzYield::Start(uid) => {
                body(Body::Start(uid));
                answer.reply(FuzzOutput::Start(Ok(())));
            }
            FuzzYield::End(()) => {
                body(Body::End);
                answer.reply(FuzzOutput::End(Ok(())));
            }
        }
    }

    panic!("coroutine still running after {MAX_RESUMES} resumes");
}
