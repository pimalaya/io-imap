//! # Scripted hosts
//!
//! Hosts running coroutines with no socket, tags answered `A1`, `A2` and so
//! on, random bytes 0, 1, 2 and so on. [`Scripted`] checks each network
//! request against the next step of a script; [`Host`] answers each read
//! with the next canned chunk, then with the end of the stream, and
//! records every write. [`stream`] adds the body requests.
//!
//! The test catalogues, [`blocking`] and [`futures`], run the commands of
//! the extension traits over the scripted modules ([`net`], [`random`],
//! [`body`], [`watch`], [`time`]) and io-imap's [`tag`](io_imap::tag)
//! module.
//!
//! A canned read larger than the free space of the buffer is handed over in
//! as many reads as it takes. Each test binary uses only some of it.

#![allow(dead_code)]

pub mod body;
pub mod net;
pub mod random;
pub mod stream;
pub mod time;
pub mod watch;

use core::{future::Future, pin::pin};

use std::{collections::VecDeque, io};

use io_free::{
    buffer::{HostBuffers, ReadBuffer, ReadBuffers},
    net::{
        Handle, NetClose, NetError, NetOutput, NetRead, NetWrite, NetYield,
        connect::{NetConnect, NetConnectTo, NetEndpoint, NetProfile},
        tls::NetTlsUpgrade,
    },
    pump::{Pump, PumpState},
};
use io_imap::{
    client::ImapSession,
    coroutine::{Imap, ImapOutput, ImapYield},
    send::IMAP_MAX_MESSAGE_LEN,
    types::core::Tag,
};

/// The handle every scripted connection gets.
pub const HANDLE: Handle = Handle(0);

/// A blocking catalogue of the scripted modules.
pub mod blocking {
    io_free::app! {
        net: crate::scripted::net;
        random: crate::scripted::random;
        tag: io_imap::tag;
        body: crate::scripted::body;
        watch: crate::scripted::watch;
        time: crate::scripted::time;
    }
}

/// An asynchronous catalogue of the scripted modules.
pub mod futures {
    io_free::app_async! {
        net: crate::scripted::net;
        random: crate::scripted::random;
        tag: io_imap::tag;
        body: crate::scripted::body;
        watch: crate::scripted::watch;
        time: crate::scripted::time;
    }
}

/// One request the coroutine must ask, and how the host answers it.
#[derive(Clone, Debug)]
pub enum Step<'a> {
    /// The coroutine writes exactly these bytes in one request.
    Write(&'a [u8]),
    /// The coroutine reads; the host hands these bytes, none meaning EOF.
    Read(&'a [u8]),
    /// Every read from now on gets these bytes. Ends the script.
    ReadForever(&'a [u8]),
    /// The coroutine connects here with the default profile, given [`HANDLE`].
    Connect(NetEndpoint),
    /// The coroutine connects here with this profile, given [`HANDLE`].
    ConnectWith(NetEndpoint, NetProfile),
    /// The coroutine upgrades to TLS, naming this host and these ALPN ids.
    TlsUpgrade(&'a str, &'a [&'a str]),
    /// The next read, write, connect or upgrade fails with this error.
    Fail(NetError),
}

/// What a scripted run gave.
#[derive(Debug)]
pub struct Run<T> {
    /// The output of the coroutine.
    pub output: T,
    /// The tags the host gave.
    pub tags: usize,
    /// The bytes read and left unread.
    pub unread: Vec<u8>,
}

/// A scripted stream running coroutines one after the other.
///
/// Its read buffer lives as long as it does, as a client's does, and its
/// tags count on from one coroutine to the next.
pub struct Scripted<'a> {
    buffer: ReadBuffer,
    steps: VecDeque<Step<'a>>,
    carry: Option<&'a [u8]>,
    forever: Option<&'a [u8]>,
    tags: usize,
}

impl<'a> Scripted<'a> {
    /// A stream answering `steps` in order.
    pub fn new(steps: &[Step<'a>]) -> Self {
        Self {
            buffer: ReadBuffer::new(256 * 1024, 64 * 1024 * 1024),
            steps: steps.iter().cloned().collect(),
            carry: None,
            forever: None,
            tags: 0,
        }
    }

    /// Runs `coroutine` to completion against the next steps.
    pub fn pump<F: Future>(&mut self, coroutine: F) -> F::Output {
        let Self {
            buffer,
            steps,
            carry,
            forever,
            tags,
        } = self;

        let coroutine = pin!(coroutine);
        let mut pump = Pump::<Imap, _, _>::new(coroutine, buffer);

        loop {
            let (ask, mut answer) = match pump.resume() {
                PumpState::Yielded {
                    request: ImapYield::Tag(()),
                    answer,
                } => {
                    *tags += 1;
                    let tag = Tag::try_from(format!("A{tags}")).unwrap();
                    answer.reply(ImapOutput::Tag(tag));
                    continue;
                }
                PumpState::Yielded {
                    request: ImapYield::Random(len),
                    answer,
                } => {
                    answer.reply(ImapOutput::Random(Ok(counting(len))));
                    continue;
                }
                PumpState::Yielded {
                    request: ImapYield::Net(ask),
                    answer,
                } => (ask, answer),
                PumpState::Complete(output) => break output,
            };

            let step = carry
                .take()
                .map(Step::Read)
                .or_else(|| forever.map(Step::ReadForever))
                .or_else(|| steps.pop_front());

            match (ask, step) {
                (NetYield::Write(_), Some(Step::Fail(err))) => answer.fail::<NetWrite>(err),
                (NetYield::Read(_), Some(Step::Fail(err))) => answer.fail::<NetRead>(err),
                (NetYield::Connect(_), Some(Step::Fail(err))) => answer.fail::<NetConnect>(err),
                (NetYield::TlsUpgrade(_), Some(Step::Fail(err))) => {
                    answer.fail::<NetTlsUpgrade>(err)
                }
                (NetYield::Write(params), Some(Step::Write(expected))) => {
                    assert_eq!(escape(&params.bytes), escape(expected), "unexpected write");
                    answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
                }
                (NetYield::Read(params), Some(Step::Read(bytes))) => {
                    let handle = params.handle;
                    let spare = answer.spare(handle).expect("read buffer full");
                    let n = bytes.len().min(spare.len());
                    spare[..n].copy_from_slice(&bytes[..n]);

                    if n < bytes.len() {
                        *carry = Some(&bytes[n..]);
                    }

                    answer.filled(handle, n);
                }
                (NetYield::Read(params), Some(Step::ReadForever(bytes))) => {
                    let handle = params.handle;
                    *forever = Some(bytes);

                    let spare = answer.spare(handle).expect("read buffer full");
                    let n = bytes.len().min(spare.len());
                    spare[..n].copy_from_slice(&bytes[..n]);
                    answer.filled(handle, n);
                }
                (
                    NetYield::Connect(NetConnectTo { endpoint, profile }),
                    Some(Step::ConnectWith(expected, expected_profile)),
                ) => {
                    assert_eq!(endpoint, expected, "unexpected endpoint");
                    assert_eq!(profile, expected_profile, "unexpected profile");
                    answer.reply(ImapOutput::Net(NetOutput::Connect(Ok(HANDLE))));
                }
                (
                    NetYield::Connect(NetConnectTo { endpoint, profile }),
                    Some(Step::Connect(expected)),
                ) => {
                    assert_eq!(profile, NetProfile::default(), "unexpected profile");
                    assert_eq!(endpoint, expected, "unexpected endpoint");
                    answer.reply(ImapOutput::Net(NetOutput::Connect(Ok(HANDLE))));
                }
                (NetYield::TlsUpgrade(params), Some(Step::TlsUpgrade(name, offered))) => {
                    let (host, alpn) = (params.host, params.alpn);
                    assert_eq!(host, name, "unexpected certificate host");
                    assert_eq!(alpn, offered, "unexpected ALPN protocols");
                    answer.reply(ImapOutput::Net(NetOutput::TlsUpgrade(Ok(()))));
                }
                (ask, step) => panic!("expected {step:?}, got {}", describe(ask)),
            }
        }
    }

    /// Checks every step was asked, then returns the bytes left unread.
    ///
    /// A script ending on [`Step::ReadForever`] is asked whole by definition.
    pub fn finish(mut self) -> Vec<u8> {
        if self.forever.is_none() {
            let carried = self.carry.map_or(0, <[u8]>::len);
            assert_eq!(0, carried, "canned bytes never read");
            let left: Vec<_> = self.steps.into_iter().collect();
            assert!(left.is_empty(), "steps never asked: {left:?}");
        }

        self.buffer.view(HANDLE).data().to_vec()
    }
}

/// The canned side of a replayed stream: what is left to read, what was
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
    /// A connect or a TLS upgrade fails: a replay has no transport to open.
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
                ImapYield::Random(len) => answer.reply(ImapOutput::Random(Ok(counting(len)))),
                ImapYield::Net(NetYield::Write(params)) => {
                    self.writes.push(params.bytes);
                    answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
                }
                ImapYield::Net(NetYield::Read(params)) => {
                    let handle = params.handle;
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
                ImapYield::Net(_) => panic!("unexpected stream request"),
            }
        }
    }
}

/// What a replay gave.
#[derive(Debug)]
pub struct Replay<T> {
    /// The output of the coroutine.
    pub output: T,
    /// Every byte the coroutine wrote, in order.
    pub written: Vec<u8>,
    /// The bytes read and left unread.
    pub unread: Vec<u8>,
    /// The host once the coroutine completed.
    pub host: Host,
}

/// A blocking catalogue answering each read with the next of `reads`, its
/// buffers sized as [`new_buffer`], and a session on [`HANDLE`].
pub fn replies<'a>(
    reads: impl IntoIterator<Item = &'a [u8]>,
) -> (blocking::App<'static>, ImapSession) {
    let mut app = blocking::App::new(&());
    app.buffers = new_buffers();
    app.modules.net.script(reads);
    (app, ImapSession::new(HANDLE))
}

/// The bytes the catalogue read on [`HANDLE`] and left unread.
pub fn unread(buffers: &mut ReadBuffers) -> Vec<u8> {
    buffers.view(HANDLE).data().to_vec()
}

/// Runs `coroutine` against `steps`, then checks every step was asked.
pub fn script<F: Future>(coroutine: F, steps: &[Step<'_>]) -> F::Output {
    run(coroutine, steps).output
}

/// [`script`], telling the tags given and the bytes left unread too.
pub fn run<F: Future>(coroutine: F, steps: &[Step<'_>]) -> Run<F::Output> {
    let mut scripted = Scripted::new(steps);
    let output = scripted.pump(coroutine);
    let tags = scripted.tags;
    let unread = scripted.finish();

    Run {
        output,
        tags,
        unread,
    }
}

/// Runs `coroutine` against `reads` in a buffer of its own.
pub fn replay<'a, F: Future>(
    coroutine: F,
    reads: impl IntoIterator<Item = &'a [u8]>,
) -> Replay<F::Output> {
    let mut buffer = new_buffer();
    let mut host = Host::new(reads);
    let output = host.pump(&mut buffer, coroutine);
    let unread = buffer.view(HANDLE).data().to_vec();
    let written = host.written();

    Replay {
        output,
        written,
        unread,
        host,
    }
}

/// A read buffer growing past the largest response a command reads.
pub fn new_buffer() -> ReadBuffer {
    ReadBuffer::new(16 * 1024, 2 * IMAP_MAX_MESSAGE_LEN)
}

/// The read buffers of [`new_buffer`], one per stream.
pub fn new_buffers() -> ReadBuffers {
    ReadBuffers::new(16 * 1024, 2 * IMAP_MAX_MESSAGE_LEN)
}

fn describe(ask: NetYield) -> String {
    match ask {
        NetYield::Write(params) => format!("Write({:?})", escape(&params.bytes)),
        NetYield::Read(_) => String::from("Read"),
        NetYield::Connect(connect) => format!("Connect({connect:?})"),
        NetYield::TlsUpgrade(params) => format!("TlsUpgrade({:?}, {:?})", params.host, params.alpn),
        NetYield::Close(handle) => format!("Close({handle:?})"),
        _ => String::from("another stream request"),
    }
}

fn escape(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// The random bytes a hand-pumped host gives: 0, 1, 2 and so on, as the
/// random module of the catalogues does.
fn counting(len: usize) -> Vec<u8> {
    (0..len).map(|n| n as u8).collect()
}

fn no_transport() -> NetError {
    NetError::failed(io::Error::other("A script has no transport to open"))
}
