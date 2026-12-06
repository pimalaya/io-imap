//! A scripted host for tests: each request the coroutine asks must be
//! the next step of the script, writes checked byte for byte, reads
//! answered with canned bytes. Tags need no step: the host answers them
//! `A1`, `A2` and so on.
//!
//! A canned read larger than the free space of the buffer is handed over
//! in as many reads as it takes, the rest answering the next reads.

use core::{future::Future, pin::pin};

use alloc::{collections::VecDeque, format, string::String, vec::Vec};

use imap_codec::imap_types::core::Tag;
use io_free::{
    buffer::{HostBuffers, ReadBuffer},
    net::{
        Handle, NetConnect, NetConnectTo, NetEndpoint, NetError, NetOutput, NetProfile, NetRead,
        NetTlsUpgrade, NetWrite, NetYield,
    },
    pump::{Pump, PumpState},
};

use crate::coroutine::{Imap, ImapOutput, ImapYield};

/// The handle every scripted connection gets.
pub(crate) const HANDLE: Handle = Handle(0);

/// One request the coroutine must ask, and how the host answers it.
#[derive(Clone, Debug)]
pub(crate) enum Step<'a> {
    /// The coroutine writes exactly these bytes in one request.
    Write(&'a [u8]),
    /// The coroutine reads; the host hands these bytes, none meaning
    /// EOF.
    Read(&'a [u8]),
    /// The coroutine reads, every time from now on; the host hands these
    /// bytes each time. Ends the script.
    ReadForever(&'a [u8]),
    /// The coroutine connects to this endpoint with the default profile;
    /// the host replies with [`HANDLE`].
    Connect(NetEndpoint),
    /// The coroutine connects to this endpoint with this profile; the
    /// host replies with [`HANDLE`].
    ConnectWith(NetEndpoint, NetProfile),
    /// The coroutine upgrades its stream to TLS, naming this certificate
    /// host and offering these ALPN protocols.
    TlsUpgrade(&'a str, &'a [&'a str]),
    /// The coroutine asks a read, a write, a connect or an upgrade; the
    /// host fails it with this error.
    Fail(NetError),
}

/// What a scripted run gave.
#[derive(Debug)]
pub(crate) struct Run<T> {
    /// The output of the coroutine.
    pub output: T,
    /// The tags the host gave.
    pub tags: usize,
    /// The bytes read and left unread.
    pub unread: Vec<u8>,
}

/// Runs `coroutine` against `steps`, then checks every step was asked.
pub(crate) fn script<F: Future>(coroutine: F, steps: &[Step<'_>]) -> F::Output {
    run(coroutine, steps).output
}

/// Runs `coroutine` against `steps`, then checks every step was asked,
/// telling the tags given and the bytes left unread.
pub(crate) fn run<F: Future>(coroutine: F, steps: &[Step<'_>]) -> Run<F::Output> {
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

/// A scripted stream running coroutines one after the other, its read
/// buffer living as long as it does, as a client's does, and its tags
/// counting on from one coroutine to the next.
pub(crate) struct Scripted<'a> {
    buffer: ReadBuffer,
    steps: VecDeque<Step<'a>>,
    carry: Option<&'a [u8]>,
    forever: Option<&'a [u8]>,
    tags: usize,
}

impl<'a> Scripted<'a> {
    /// A stream answering `steps` in order.
    pub(crate) fn new(steps: &[Step<'a>]) -> Self {
        Self {
            buffer: ReadBuffer::new(256 * 1024, 64 * 1024 * 1024),
            steps: steps.iter().cloned().collect(),
            carry: None,
            forever: None,
            tags: 0,
        }
    }

    /// Runs `coroutine` to completion against the next steps.
    pub(crate) fn pump<F: Future>(&mut self, coroutine: F) -> F::Output {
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
                (NetYield::Write((_, written)), Some(Step::Write(expected))) => {
                    assert_eq!(escape(&written), escape(expected), "unexpected write");
                    answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
                }
                (NetYield::Read((handle, _)), Some(Step::Read(bytes))) => {
                    let spare = answer.spare(handle).expect("read buffer full");
                    let n = bytes.len().min(spare.len());
                    spare[..n].copy_from_slice(&bytes[..n]);

                    if n < bytes.len() {
                        *carry = Some(&bytes[n..]);
                    }

                    answer.filled(handle, n);
                }
                (NetYield::Read((handle, _)), Some(Step::ReadForever(bytes))) => {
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
                (NetYield::TlsUpgrade((_, host, alpn)), Some(Step::TlsUpgrade(name, offered))) => {
                    assert_eq!(host, name, "unexpected certificate host");
                    assert_eq!(alpn, offered, "unexpected ALPN protocols");
                    answer.reply(ImapOutput::Net(NetOutput::TlsUpgrade(Ok(()))));
                }
                (ask, step) => panic!("expected {step:?}, got {}", describe(ask)),
            }
        }
    }

    /// Checks every step was asked, then tells the bytes left unread.
    ///
    /// A script ending on [`Step::ReadForever`] is asked whole by
    /// definition.
    pub(crate) fn finish(mut self) -> Vec<u8> {
        if self.forever.is_none() {
            let carried = self.carry.map_or(0, <[u8]>::len);
            assert_eq!(0, carried, "canned bytes never read");
            let left: Vec<_> = self.steps.into_iter().collect();
            assert!(left.is_empty(), "steps never asked: {left:?}");
        }

        self.buffer.view(HANDLE).data().to_vec()
    }
}

fn describe(ask: NetYield) -> String {
    match ask {
        NetYield::Write((_, bytes)) => format!("Write({:?})", escape(&bytes)),
        NetYield::Read(_) => String::from("Read"),
        NetYield::Connect(connect) => format!("Connect({connect:?})"),
        NetYield::TlsUpgrade((_, host, alpn)) => format!("TlsUpgrade({host:?}, {alpn:?})"),
        NetYield::Close(handle) => format!("Close({handle:?})"),
    }
}

fn escape(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
