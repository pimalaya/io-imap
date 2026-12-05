//! A scripted host for tests: each request the coroutine asks must be
//! the next step of the script, writes checked byte for byte, reads
//! answered with canned bytes. Tags need no step: the host answers them
//! `A1`, `A2` and so on.

use core::{future::Future, pin::pin};

use alloc::{format, string::String, vec::Vec};

use imap_codec::imap_types::core::Tag;
use io_free::{
    buffer::{HostBuffers, ReadBuffer},
    net::{
        Handle, NetConnect, NetConnectTo, NetEndpoint, NetError, NetProfile, NetRead,
        NetTlsUpgrade, NetWrite,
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
    let coroutine = pin!(coroutine);
    let mut buffer = ReadBuffer::new(256 * 1024, 64 * 1024 * 1024);
    let mut pump = Pump::<Imap, _, _>::new(coroutine, &mut buffer);
    let mut steps = steps.iter();
    let mut forever: Option<Step<'_>> = None;
    let mut tags = 0;

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request: ImapYield::Tag(()),
                answer,
            } => {
                tags += 1;
                let tag = Tag::try_from(format!("A{tags}")).unwrap();
                answer.reply(ImapOutput::Tag(tag));
            }
            PumpState::Yielded {
                request: ask,
                mut answer,
            } => {
                let step = forever.clone().or_else(|| steps.next().cloned());
                let endless = matches!(step, Some(Step::ReadForever(_)));

                match (ask, step) {
                    (ImapYield::Write(_), Some(Step::Fail(err))) => answer.fail::<NetWrite>(err),
                    (ImapYield::Read(_), Some(Step::Fail(err))) => answer.fail::<NetRead>(err),
                    (ImapYield::Connect(_), Some(Step::Fail(err))) => {
                        answer.fail::<NetConnect>(err)
                    }
                    (ImapYield::TlsUpgrade(_), Some(Step::Fail(err))) => {
                        answer.fail::<NetTlsUpgrade>(err)
                    }
                    (ImapYield::Write((_, written)), Some(Step::Write(expected))) => {
                        assert_eq!(escape(&written), escape(expected), "unexpected write");
                        answer.reply(ImapOutput::Write(Ok(())));
                    }
                    (
                        ImapYield::Read((handle, _)),
                        Some(Step::Read(bytes) | Step::ReadForever(bytes)),
                    ) => {
                        if endless {
                            forever = Some(Step::ReadForever(bytes));
                        }

                        let spare = answer.spare(handle).expect("read buffer full");
                        assert!(
                            bytes.len() <= spare.len(),
                            "canned read larger than the buffer"
                        );
                        spare[..bytes.len()].copy_from_slice(bytes);
                        answer.filled(handle, bytes.len());
                    }
                    (
                        ImapYield::Connect(NetConnectTo { endpoint, profile }),
                        Some(Step::ConnectWith(expected, expected_profile)),
                    ) => {
                        assert_eq!(endpoint, expected, "unexpected endpoint");
                        assert_eq!(profile, expected_profile, "unexpected profile");
                        answer.reply(ImapOutput::Connect(Ok(HANDLE)));
                    }
                    (
                        ImapYield::Connect(NetConnectTo { endpoint, profile }),
                        Some(Step::Connect(expected)),
                    ) => {
                        assert_eq!(profile, NetProfile::default(), "unexpected profile");
                        assert_eq!(endpoint, expected, "unexpected endpoint");
                        answer.reply(ImapOutput::Connect(Ok(HANDLE)));
                    }
                    (
                        ImapYield::TlsUpgrade((_, host, alpn)),
                        Some(Step::TlsUpgrade(name, offered)),
                    ) => {
                        assert_eq!(host, name, "unexpected certificate host");
                        assert_eq!(alpn, offered, "unexpected ALPN protocols");
                        answer.reply(ImapOutput::TlsUpgrade(Ok(())));
                    }
                    (ask, step) => panic!("expected {step:?}, got {}", describe(ask)),
                }
            }
            PumpState::Complete(output) => break output,
        }
    };

    drop(pump);

    if forever.is_none() {
        let left: Vec<_> = steps.collect();
        assert!(left.is_empty(), "steps never asked: {left:?}");
    }

    let unread = buffer.view(HANDLE).data().to_vec();

    Run {
        output,
        tags,
        unread,
    }
}

fn describe(ask: ImapYield) -> String {
    match ask {
        ImapYield::Write((_, bytes)) => format!("Write({:?})", escape(&bytes)),
        ImapYield::Read(_) => String::from("Read"),
        ImapYield::Connect(connect) => format!("Connect({connect:?})"),
        ImapYield::TlsUpgrade((_, host, alpn)) => format!("TlsUpgrade({host:?}, {alpn:?})"),
        ImapYield::Tag(()) => String::from("Tag"),
    }
}

fn escape(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
