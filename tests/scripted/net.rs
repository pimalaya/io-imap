//! # Scripted net module
//!
//! [`NetReplies`], the net module of the test catalogues: each read gets
//! the next canned chunk, then the end of the stream, and every write is
//! kept. A chunk larger than the free space of the buffer is handed over
//! in as many reads as it takes.

use std::{collections::VecDeque, future};

use io_free::{
    app::{self, Serve, ServeAsync},
    buffer::HostBuffers,
    net::{
        Handle, Net, NetClose, NetError, NetIo, NetRead, NetWrite, NetYield, connect::NetConnect,
        tls::NetTlsUpgrade,
    },
    pump::Answer,
    slot,
    vocab::Yields,
};

/// The canned side of the streams, and what the module saw.
#[derive(Debug, Default)]
pub struct NetReplies {
    /// The chunks left to answer reads with, in order.
    pub reads: VecDeque<Vec<u8>>,
    /// The bytes of each write, in order.
    pub writes: Vec<Vec<u8>>,
    /// How many reads were answered, the end of the stream included.
    pub read_count: usize,
    /// The connects, upgrades and closes, in order.
    pub seen: Vec<String>,
    /// Fails the next read.
    pub fail: Option<NetError>,
    /// Leaves an asynchronous read pending for ever once no chunk is left.
    pub hang: bool,
    next: u32,
}

impl NetReplies {
    /// Answers each read with the next of `reads`.
    pub fn script<'a>(&mut self, reads: impl IntoIterator<Item = &'a [u8]>) {
        self.reads.extend(reads.into_iter().map(<[u8]>::to_vec));
    }

    /// Every byte written, in order.
    pub fn written(&self) -> Vec<u8> {
        self.writes.concat()
    }
}

impl app::Module<'_> for NetReplies {
    type Vocab = Net;
    type View = ();

    fn new((): ()) -> Self {
        Self::default()
    }
}

impl<V: NetIo> Serve<Net, V> for NetReplies {
    fn serve<B: HostBuffers>(&mut self, ask: NetYield, mut answer: Answer<'_, V, B>) {
        match ask {
            NetYield::Connect(to) => {
                let handle = Handle(self.next);
                self.next += 1;
                self.seen
                    .push(format!("connect {:?} {}", to.endpoint, to.profile.0));
                answer.reply(<V as Yields<NetConnect>>::reply(Ok(handle)));
            }
            NetYield::TlsUpgrade(params) => {
                self.seen.push(format!("upgrade {}", params.host));
                answer.reply(<V as Yields<NetTlsUpgrade>>::reply(Ok(())));
            }
            NetYield::Close(handle) => {
                self.seen.push(format!("close {}", handle.0));
                answer.buffers().remove(handle);
                answer.reply(<V as Yields<NetClose>>::reply(Ok(())));
            }
            NetYield::Write(params) => {
                self.writes.push(params.bytes);
                answer.reply(<V as Yields<NetWrite>>::reply(Ok(())));
            }
            NetYield::Read(params) => {
                if let Some(err) = self.fail.take() {
                    return answer.fail::<NetRead>(err);
                }

                self.read_count += 1;
                let handle = params.handle;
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
            _ => panic!("unexpected stream request"),
        }
    }
}

impl<V: NetIo> ServeAsync<Net, V> for NetReplies {
    async fn serve<B: HostBuffers>(&mut self, ask: NetYield, answer: Answer<'_, V, B>) {
        if self.hang && self.reads.is_empty() && matches!(ask, NetYield::Read(_)) {
            future::pending::<()>().await;
        }

        Serve::serve(self, ask, answer)
    }
}

/// The module a test catalogue reads.
pub type Module<'a> = NetReplies;

/// Its slot.
pub type Slot = slot::Net;
