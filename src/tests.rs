//! # Hand driver
//!
//! [`Hand`], the host the unit tests of the crate drive a coroutine with,
//! answering each request in process: no socket, no host module.

use core::{future::Future, pin::pin};

use alloc::{collections::VecDeque, vec::Vec};

use io_free::{
    buffer::{Handle, ReadBuffer},
    pump::{Pump, PumpState},
};
use io_net::{NetAnswer, NetOutput, NetYield};
use io_random::RandomError;

use crate::coroutine::{IMAP_TAG_LEN, Imap, ImapOutput, ImapYield};

/// A host driven by hand: each read answered with the next canned
/// chunk then with the end of the stream, each connect with
/// `Handle(0)`, the writes and the closes kept, the tags drawn `A1`,
/// `A2` and so on, any other random bytes 0, 1, 2 and so on, or every
/// draw failing once `unavailable` is set.
#[derive(Debug, Default)]
pub(crate) struct Hand {
    /// The chunks left to answer reads with.
    pub(crate) reads: VecDeque<Vec<u8>>,
    /// Every byte written.
    pub(crate) written: Vec<u8>,
    /// The streams closed.
    pub(crate) closed: Vec<Handle>,
    /// The length of every random draw asked.
    pub(crate) asked: Vec<usize>,
    /// Whether every random draw fails.
    pub(crate) unavailable: bool,
    tags: u64,
}

impl Hand {
    /// A host answering each read with the next of `reads`.
    pub(crate) fn new(reads: &[&[u8]]) -> Self {
        Self {
            reads: reads.iter().map(|read| read.to_vec()).collect(),
            ..Default::default()
        }
    }

    /// Runs `coroutine` to completion over [`Imap`].
    pub(crate) fn pump<F: Future>(&mut self, coroutine: F) -> F::Output {
        let coroutine = pin!(coroutine);
        let mut buffer = ReadBuffer::new(1024, 64 * 1024);
        let mut pump = Pump::<Imap, _, _>::new(coroutine, &mut buffer);

        loop {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            match request {
                ImapYield::Random(len) => {
                    self.asked.push(len);

                    let bytes = if self.unavailable {
                        Err(RandomError::Unavailable)
                    } else if len == IMAP_TAG_LEN {
                        self.tags += 1;
                        Ok(self.tags.to_be_bytes().to_vec())
                    } else {
                        Ok((0..len).map(|n| n as u8).collect())
                    };

                    answer.reply(ImapOutput::Random(bytes));
                }
                ImapYield::Net(NetYield::Connect(_)) => {
                    answer.reply(ImapOutput::Net(NetOutput::Connect(Ok(Handle(0)))));
                }
                ImapYield::Net(NetYield::Write(params)) => {
                    self.written.extend_from_slice(&params.bytes);
                    answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
                }
                ImapYield::Net(NetYield::Read(params)) => {
                    let handle = params.handle;
                    let chunk = self.reads.pop_front().unwrap_or_default();
                    let spare = answer.spare(handle).expect("read buffer full");
                    spare[..chunk.len()].copy_from_slice(&chunk);
                    answer.filled(handle, chunk.len());
                }
                ImapYield::Net(NetYield::Close(handle)) => {
                    self.closed.push(handle);
                    answer.reply(ImapOutput::Net(NetOutput::Close(Ok(()))));
                }
                ImapYield::Net(_) => panic!("unexpected network request"),
            }
        }
    }
}
