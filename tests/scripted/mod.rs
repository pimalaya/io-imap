//! Scripted hosts for the integration tests: each read is answered with
//! the next canned chunk, then with the end of the stream once the script
//! runs out, every write is recorded, and tags are answered `A1`, `A2` and
//! so on, so that coroutines run as they do over a socket, with none.
//!
//! [`run`] drives one coroutine over [`Imap`]; [`Scripted`] (`std`
//! feature) implements the client trait, its read buffer living as long
//! as the client, as the std client's does.
//!
//! Each integration test compiles this module on its own and only uses
//! some of it.

#![allow(dead_code)]

use std::{collections::VecDeque, future::Future, io, pin::pin};

use io_free::{
    buffer::{HostBuffers, ReadBuffer},
    net::{Handle, NetClose, NetConnect, NetError, NetOutput, NetTlsUpgrade, NetYield},
    pump::{Pump, PumpState},
};
#[cfg(feature = "std")]
use io_imap::client::{ImapClient, ImapClientError};
use io_imap::{
    coroutine::{Imap, ImapOutput, ImapYield},
    send::IMAP_MAX_MESSAGE_LEN,
    types::core::Tag,
};

/// The handle every scripted stream runs on.
pub const HANDLE: Handle = Handle(0);

/// The canned side of a scripted stream: what is left to read, what was
/// written, and how many tags were given.
#[derive(Debug, Default)]
pub struct Host {
    /// The chunks left to answer reads with, in order.
    pub reads: VecDeque<Vec<u8>>,
    /// The bytes of each write, in order.
    pub writes: Vec<Vec<u8>>,
    /// How many tags were given.
    pub tags: usize,
    /// How many reads were answered, the end of the stream included.
    pub read_count: usize,
}

impl Host {
    /// A host answering each read with the next of `reads`.
    pub fn new<'a>(reads: impl IntoIterator<Item = &'a [u8]>) -> Self {
        Self {
            reads: reads.into_iter().map(<[u8]>::to_vec).collect(),
            ..Default::default()
        }
    }

    /// Every byte written, in order.
    pub fn written(&self) -> Vec<u8> {
        self.writes.concat()
    }

    /// Runs `coroutine` to completion over [`Imap`], reading into `buffer`.
    ///
    /// A chunk larger than the free space of the buffer is answered in
    /// several reads. A connect or a TLS upgrade fails: a script has no
    /// transport to open.
    pub fn pump<F: Future>(&mut self, buffer: &mut ReadBuffer, coroutine: F) -> F::Output {
        let coroutine = pin!(coroutine);
        let mut pump = Pump::<Imap, F, _>::new(coroutine, buffer);

        loop {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            match request {
                ImapYield::Tag(()) => {
                    self.tags += 1;
                    let tag = Tag::try_from(format!("A{}", self.tags)).unwrap();
                    answer.reply(ImapOutput::Tag(tag));
                }
                ImapYield::Net(NetYield::Write((_, bytes))) => {
                    self.writes.push(bytes);
                    answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
                }
                ImapYield::Net(NetYield::Read((handle, _))) => {
                    self.read_count += 1;
                    let spare = answer.spare(handle).expect("read buffer full");
                    let n = match self.reads.pop_front() {
                        Some(mut chunk) if chunk.len() > spare.len() => {
                            let rest = chunk.split_off(spare.len());
                            self.reads.push_front(rest);
                            spare.copy_from_slice(&chunk);
                            chunk.len()
                        }
                        Some(chunk) => {
                            spare[..chunk.len()].copy_from_slice(&chunk);
                            chunk.len()
                        }
                        None => 0,
                    };
                    answer.filled(handle, n);
                }
                ImapYield::Net(NetYield::Connect(_)) => answer.fail::<NetConnect>(no_transport()),
                ImapYield::Net(NetYield::TlsUpgrade(_)) => {
                    answer.fail::<NetTlsUpgrade>(no_transport())
                }
                ImapYield::Net(NetYield::Close(_)) => answer.fail::<NetClose>(no_transport()),
            }
        }
    }
}

/// What a scripted run gave.
#[derive(Debug)]
pub struct Run<T> {
    /// The output of the coroutine.
    pub output: T,
    /// Every byte the coroutine wrote, in order.
    pub written: Vec<u8>,
    /// The bytes read and left unread.
    pub unread: Vec<u8>,
    /// The host once the coroutine completed.
    pub host: Host,
}

/// Runs `coroutine` against `reads` in a buffer of its own.
pub fn run<'a, F: Future>(
    coroutine: F,
    reads: impl IntoIterator<Item = &'a [u8]>,
) -> Run<F::Output> {
    let mut buffer = new_buffer();
    let mut host = Host::new(reads);
    let output = host.pump(&mut buffer, coroutine);
    let unread = buffer.view(HANDLE).data().to_vec();
    let written = host.written();

    Run {
        output,
        written,
        unread,
        host,
    }
}

/// A read buffer sized as the std client's.
pub fn new_buffer() -> ReadBuffer {
    ReadBuffer::new(16 * 1024, 2 * IMAP_MAX_MESSAGE_LEN)
}

/// A client reading its responses from a script, its read buffer kept
/// from one command to the next.
#[cfg(feature = "std")]
#[derive(Debug)]
pub struct Scripted {
    /// The canned stream.
    pub host: Host,
    buffer: ReadBuffer,
}

#[cfg(feature = "std")]
impl Scripted {
    /// A client answering each read with the next of `reads`.
    pub fn new<'a>(reads: impl IntoIterator<Item = &'a [u8]>) -> Self {
        Self {
            host: Host::new(reads),
            buffer: new_buffer(),
        }
    }

    /// The bytes read and left unread.
    pub fn unread(&mut self) -> Vec<u8> {
        self.buffer.view(HANDLE).data().to_vec()
    }
}

#[cfg(feature = "std")]
impl ImapClient for Scripted {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, ImapClientError>
    where
        F: Future<Output = Result<T, E>>,
        ImapClientError: From<E>,
    {
        Ok(self.host.pump(&mut self.buffer, coroutine)?)
    }
}

fn no_transport() -> NetError {
    NetError::failed(io::Error::other("A script has no transport to open"))
}
