//! # Scripted body host
//!
//! [`run`] checks each request of a streaming coroutine against the next
//! step: reads and writes as the scripted host does, tags drawn as it
//! draws them ([`draw`]), and the body requests beside them.

use core::{future::Future, pin::pin};

use io_free::{
    buffer::{HostBuffers, ReadBuffer},
    pump::{Pump, PumpState},
    vocab,
};
use io_imap::rfc3501::{
    append_stream::ImapMessageBodyWrite,
    fetch_stream::{ImapMessageBodyChunk, ImapMessageBodyStream},
    fetch_stream_batch::{ImapMessageBodyEnd, ImapMessageBodyStart},
};
use io_net::{NetAnswer, NetError, NetRead, NetWrite};
use io_random::{RandomBytes, RandomError};

use crate::scripted::{HANDLE, draw};

vocab! {
    ImapStream, ImapStreamYield, ImapStreamOutput {
        Read(NetRead),
        Write(NetWrite),
        Random(RandomBytes),
        Start(ImapMessageBodyStart),
        Chunk(ImapMessageBodyChunk),
        Stream(ImapMessageBodyStream),
        End(ImapMessageBodyEnd),
        Upload(ImapMessageBodyWrite),
    }
}

/// One request the coroutine must ask, and how the host answers it.
#[derive(Clone, Debug)]
pub enum Step<'a> {
    /// The coroutine writes exactly these bytes in one request.
    Write(&'a [u8]),
    /// The coroutine reads; the host hands these bytes, none meaning
    /// EOF.
    Read(&'a [u8]),
    /// The coroutine starts the body of this UID.
    Start(u32),
    /// The coroutine hands exactly these body octets.
    Chunk(&'a [u8]),
    /// The coroutine asks for the next octets off the stream; the host
    /// moves these, as many as asked.
    Stream(&'a [u8]),
    /// The coroutine asks for this many octets off the stream; the
    /// stream ends first.
    Short(u32),
    /// The coroutine ends the current body.
    End,
    /// The coroutine asks this many octets of the source written.
    Upload(u32),
    /// The coroutine asks this many octets of the source written; the
    /// source holds fewer.
    UploadShort(u32),
    /// The host fails the request asked with this error.
    Fail(NetError),
    /// The next random draw fails, as on a host with no source of random
    /// bytes.
    Unavailable,
}

/// The bodies the host's sinks got, by UID when one was started.
pub type Bodies = Vec<(Option<u32>, Vec<u8>)>;

/// What a scripted run gave.
#[derive(Debug)]
pub struct Run<T> {
    /// The output of the coroutine.
    pub output: T,
    /// The bodies the host's sinks got, by UID when one was started.
    pub bodies: Bodies,
    /// The bytes read and left unread.
    pub unread: Vec<u8>,
}

/// Runs `coroutine` against `steps`, then checks every step was asked.
pub fn run<F: Future>(coroutine: F, steps: &[Step<'_>]) -> Run<F::Output> {
    let coroutine = pin!(coroutine);
    let mut buffer = ReadBuffer::new(4 * 1024 * 1024, 64 * 1024 * 1024);
    let mut pump = Pump::<ImapStream, _, _>::new(coroutine, &mut buffer);
    let mut steps = steps.iter().cloned().peekable();
    let mut bodies: Bodies = Vec::new();
    let mut tags = 0;

    let output = loop {
        let (ask, mut answer) = match pump.resume() {
            PumpState::Yielded { request, answer } => (request, answer),
            PumpState::Complete(output) => break output,
        };

        if let ImapStreamYield::Random(len) = ask {
            let bytes = match steps.next_if(|step| matches!(step, Step::Unavailable)) {
                Some(_) => Err(RandomError::Unavailable),
                None => Ok(draw(&mut tags, len)),
            };
            answer.reply(ImapStreamOutput::Random(bytes));
            continue;
        }

        let step = steps.next();

        let reply = match (ask, step) {
            (ImapStreamYield::Read(_), Some(Step::Fail(err))) => {
                answer.fail::<NetRead>(err);
                continue;
            }
            (ImapStreamYield::Read(params), Some(Step::Read(bytes))) => {
                let handle = params.handle;
                let spare = answer.spare(handle).expect("read buffer full");
                assert!(bytes.len() <= spare.len(), "canned read too large");
                spare[..bytes.len()].copy_from_slice(bytes);
                answer.filled(handle, bytes.len());
                continue;
            }
            (ImapStreamYield::Write(_), Some(Step::Fail(err))) => ImapStreamOutput::Write(Err(err)),
            (ImapStreamYield::Write(params), Some(Step::Write(expected))) => {
                assert_eq!(escape(&params.bytes), escape(expected), "unexpected write");
                ImapStreamOutput::Write(Ok(()))
            }
            (ImapStreamYield::Start(_), Some(Step::Fail(err))) => ImapStreamOutput::Start(Err(err)),
            (ImapStreamYield::Start(uid), Some(Step::Start(expected))) => {
                assert_eq!(uid, expected, "unexpected UID");
                bodies.push((Some(uid), Vec::new()));
                ImapStreamOutput::Start(Ok(()))
            }
            (ImapStreamYield::Chunk(_), Some(Step::Fail(err))) => ImapStreamOutput::Chunk(Err(err)),
            (ImapStreamYield::Chunk(bytes), Some(Step::Chunk(expected))) => {
                assert_eq!(escape(&bytes), escape(expected), "unexpected chunk");
                sink(&mut bodies, &bytes);
                ImapStreamOutput::Chunk(Ok(()))
            }
            (ImapStreamYield::Stream(_), Some(Step::Fail(err))) => {
                ImapStreamOutput::Stream(Err(err))
            }
            (ImapStreamYield::Stream((_, len)), Some(Step::Stream(bytes))) => {
                assert_eq!(len as usize, bytes.len(), "unexpected stream length");
                sink(&mut bodies, bytes);
                ImapStreamOutput::Stream(Ok(()))
            }
            (ImapStreamYield::Stream((_, len)), Some(Step::Short(expected))) => {
                assert_eq!(len, expected, "unexpected stream length");
                ImapStreamOutput::Stream(Err(NetError::Eof))
            }
            (ImapStreamYield::End(()), Some(Step::Fail(err))) => ImapStreamOutput::End(Err(err)),
            (ImapStreamYield::End(()), Some(Step::End)) => ImapStreamOutput::End(Ok(())),
            (ImapStreamYield::Upload(_), Some(Step::Fail(err))) => {
                ImapStreamOutput::Upload(Err(err))
            }
            (ImapStreamYield::Upload((_, len)), Some(Step::Upload(expected))) => {
                assert_eq!(len, expected, "unexpected upload length");
                ImapStreamOutput::Upload(Ok(()))
            }
            (ImapStreamYield::Upload((_, len)), Some(Step::UploadShort(expected))) => {
                assert_eq!(len, expected, "unexpected upload length");
                ImapStreamOutput::Upload(Err(NetError::Eof))
            }
            (ask, step) => panic!("expected {step:?}, got {}", describe(&ask)),
        };

        answer.reply(reply);
    };

    drop(pump);

    let left: Vec<_> = steps.collect();
    assert!(left.is_empty(), "steps never asked: {left:?}");

    let unread = buffer.view(HANDLE).data().to_vec();

    Run {
        output,
        bodies,
        unread,
    }
}

/// Runs `coroutine` against `steps`, giving its output.
pub fn script<F: Future>(coroutine: F, steps: &[Step<'_>]) -> F::Output {
    run(coroutine, steps).output
}

/// Writes `bytes` to the sink of the body started last.
fn sink(bodies: &mut Bodies, bytes: &[u8]) {
    match bodies.last_mut() {
        Some((_, body)) => body.extend_from_slice(bytes),
        None => bodies.push((None, bytes.to_vec())),
    }
}

fn describe(ask: &ImapStreamYield) -> String {
    match ask {
        ImapStreamYield::Read(_) => String::from("Read"),
        ImapStreamYield::Write(params) => format!("Write({:?})", escape(&params.bytes)),
        ImapStreamYield::Random(_) => String::from("Random"),
        ImapStreamYield::Start(uid) => format!("Start({uid})"),
        ImapStreamYield::Chunk(bytes) => format!("Chunk({:?})", escape(bytes)),
        ImapStreamYield::Stream((_, len)) => format!("Stream({len})"),
        ImapStreamYield::End(()) => String::from("End"),
        ImapStreamYield::Upload((_, len)) => format!("Upload({len})"),
    }
}

fn escape(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
