//! IMAP IDLE (RFC 2177) in three steps a caller composes:
//! [`imap_idle_start`] issues it, [`imap_idle_wait`] reads until the server
//! speaks, the deadline passes or the host interrupts the read, and
//! [`imap_idle_done`] ends it. [`imap_idle`] composes them for a caller
//! wanting the events themselves, refreshed before the timeout.
//!
//! The coroutines own no clock nor flag: time is the host's ([`TimeNow`],
//! the timeout of a read), and so is the decision to stop, an interruption
//! of the pending read. Waiting, an interruption returns the IDLE still
//! running, for the caller to end with [`imap_idle_done`] or to close the
//! stream; during the IDLE or DONE exchange, it fails, the stream to close.
//!
//! Beside the reads, writes and tags of every command, they ask the host's
//! clock, and [`imap_idle`] hands each event over with [`ImapIdleEmit`].
//!
//! # Example
//!
//! On a ready stream (connected, TLS-negotiated, authenticated, a mailbox
//! selected), the host answers the clock with its own, and interrupts the
//! pending read once `STOP` is set (by a signal handler, say): the IDLE
//! then comes back running, and DONE ends it.
//!
//! ```rust,no_run
//! use std::{
//!     io::{ErrorKind, Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//!     sync::atomic::{AtomicBool, Ordering},
//!     time::Instant,
//! };
//!
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetError, NetRead, NetWrite},
//!     pump::{Pump, PumpState},
//!     time::TimeNow,
//!     vocab,
//! };
//! use io_imap::{
//!     coroutine::ImapTagNext,
//!     rfc2177::idle::{
//!         ImapIdleEmit, ImapIdleOptions, imap_idle, imap_idle_done,
//!     },
//!     types::core::TagGenerator,
//! };
//!
//! vocab! {
//!     App, AppYield, AppOutput {
//!         Read(NetRead),
//!         Write(NetWrite),
//!         Tag(ImapTagNext),
//!         Now(TimeNow),
//!         Emit(ImapIdleEmit),
//!     }
//! }
//!
//! static STOP: AtomicBool = AtomicBool::new(false);
//!
//! fn main() {
//!     let mut stream = TcpStream::connect("localhost:143").unwrap();
//!     let mut tags = TagGenerator::new();
//!     let start = Instant::now();
//!
//!     let io = Io::<App>::new();
//!     let handle = Handle(0);
//!     let opts = ImapIdleOptions::default();
//!     let coroutine = pin!(async move {
//!         let idling = imap_idle(io, handle, opts).await?;
//!         imap_idle_done(io, handle, idling).await
//!     });
//!     let buffer = ReadBuffer::new(4096, 1024 * 1024);
//!     let mut pump = Pump::<App, _, _>::new(coroutine, buffer);
//!
//!     let output = loop {
//!         let (request, mut answer) = match pump.resume() {
//!             PumpState::Yielded { request, answer } => (request, answer),
//!             PumpState::Complete(output) => break output,
//!         };
//!
//!         match request {
//!             AppYield::Tag(()) => {
//!                 answer.reply(AppOutput::Tag(tags.generate()));
//!             }
//!             AppYield::Write((_, bytes)) => {
//!                 stream.write_all(&bytes).unwrap();
//!                 answer.reply(AppOutput::Write(Ok(())));
//!             }
//!             AppYield::Read(_) if STOP.load(Ordering::SeqCst) => {
//!                 answer.fail::<NetRead>(NetError::Interrupted);
//!             }
//!             AppYield::Read((handle, timeout)) => {
//!                 stream.set_read_timeout(timeout).unwrap();
//!
//!                 match stream.read(answer.spare(handle).unwrap()) {
//!                     Ok(n) => answer.filled(handle, n),
//!                     Err(err) if err.kind() == ErrorKind::WouldBlock => {
//!                         answer.fail::<NetRead>(NetError::TimedOut);
//!                     }
//!                     Err(err) => {
//!                         answer.fail::<NetRead>(NetError::failed(err));
//!                     }
//!                 }
//!             }
//!             AppYield::Now(()) => {
//!                 answer.reply(AppOutput::Now(start.elapsed()));
//!             }
//!             AppYield::Emit(event) => {
//!                 println!("{event:?}");
//!                 answer.reply(AppOutput::Emit(()));
//!             }
//!         }
//!     };
//!
//!     println!("{:?}", output.unwrap());
//! }
//! ```
//!
//! Refs: <https://datatracker.ietf.org/doc/html/rfc2177>

use core::{error::Error, fmt, future::Future, time::Duration};

use alloc::{boxed::Box, string::ToString, vec::Vec};

use imap_codec::{
    IdleDoneCodec, ResponseCodec,
    decode::Decoder,
    imap_types::{
        IntoStatic,
        command::CommandBody,
        core::Tag,
        extensions::idle::IdleDone,
        response::{Data, Response, Status, StatusBody, StatusKind, Tagged},
        secret::Secret,
        utils::escape_byte_string,
    },
};
use io_free::{
    buffer::HostBuffers,
    forward::{self, Forward},
    io::Io,
    net::{Handle, NetError, ReadView},
    pump::Answer,
    time::TimeNow,
    vocab::{Request, Yields},
};
use log::{debug, trace};

use crate::{
    coroutine::ImapIo,
    send::{
        IMAP_MAX_MESSAGE_LEN, ImapCommandError, ImapCommandFailure, ImapMessageEnd, ImapSendBudget,
        ImapSendError, ImapStatusError, decode_lossy_tagged, error_bytes, imap_send,
        imap_send_message,
    },
};

/// How long [`imap_idle`] holds an IDLE before it re-issues it, by default:
/// 29 s survives NAT middle-boxes and stays well under the 29-minute
/// RFC 2177 §3 cap.
pub const IMAP_IDLE_DEFAULT_TIMEOUT: Duration = Duration::from_secs(29);

/// Hands an event read while idling to the host; the IDLE goes on.
pub enum ImapIdleEmit {}

impl Request for ImapIdleEmit {
    type Params = ImapIdleEvent;
    type Output<'a> = ();
}

/// An event goes up as is: a layer passes the request one level down.
impl Forward for ImapIdleEmit {
    fn forward<V, W, B>(
        io: Io<V>,
        ask: ImapIdleEvent,
        answer: Answer<'_, W, B>,
    ) -> impl Future<Output = ()>
    where
        V: Yields<Self>,
        W: Yields<Self>,
        B: HostBuffers,
    {
        forward::owned::<Self, _, _, _, _>(io, ask, answer)
    }
}

/// What the IDLE steps ask: a command's, plus the host's clock.
pub trait ImapIdleIo: ImapIo + Yields<TimeNow> {}

impl<V: ImapIo + Yields<TimeNow>> ImapIdleIo for V {}

/// Failure causes during the IMAP IDLE flow.
#[derive(Clone, Debug)]
pub enum ImapIdleError {
    /// The IDLE command or its DONE failed, a missing completion being
    /// that of DONE; or the server closed the session, or the host
    /// failed a read, while idling.
    Command(ImapCommandError),
    /// The server sent a tagged OK before the continuation request.
    UnexpectedTagged,
    /// The server never sent the continuation request after IDLE.
    ExpectedContinuationRequest,
    /// The stream reached EOF while idling.
    Eof,
    /// A server response read while idling could not be decoded; carries
    /// its first octets.
    DecodingFailure(Secret<Box<[u8]>>),
    /// A server response read while idling grew past
    /// [`IMAP_MAX_MESSAGE_LEN`] octets; carries its first octets.
    MessageTooLong(Secret<Box<[u8]>>),
}

impl fmt::Display for ImapIdleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::UnexpectedTagged => f.write_str("IMAP IDLE failed: server returned a tagged response before the continuation request"),
            Self::ExpectedContinuationRequest => f.write_str("IMAP IDLE failed: server did not send the expected continuation request"),
            Self::Eof => f.write_str("IMAP IDLE failed: reached unexpected EOF on stream"),
            Self::DecodingFailure(_) => f.write_str("IMAP IDLE failed: decode response error"),
            Self::MessageTooLong(_) => f.write_str("IMAP IDLE failed: parse response error: message is too long"),
        }
    }
}

impl Error for ImapIdleError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::UnexpectedTagged
            | Self::ExpectedContinuationRequest
            | Self::Eof
            | Self::DecodingFailure(_)
            | Self::MessageTooLong(_) => None,
        }
    }
}

impl From<ImapCommandError> for ImapIdleError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

impl ImapIdleError {
    /// The status of the NO or BAD that refused the IDLE or its DONE.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Command(err) => err.status(),
            Self::UnexpectedTagged
            | Self::ExpectedContinuationRequest
            | Self::Eof
            | Self::DecodingFailure(_)
            | Self::MessageTooLong(_) => None,
        }
    }

    /// Whether the server closed the session with BYE, or the stream
    /// ended while idling.
    pub(crate) fn ends_session(&self) -> bool {
        match self {
            Self::Command(err) => err.is_bye(),
            Self::Eof => true,
            Self::UnexpectedTagged
            | Self::ExpectedContinuationRequest
            | Self::DecodingFailure(_)
            | Self::MessageTooLong(_) => false,
        }
    }
}

/// Batch of unilateral untagged responses received during an IDLE.
#[derive(Clone, Debug, Default)]
pub struct ImapIdleEvent {
    /// Untagged status responses received while idling, keepalives among
    /// them.
    pub untagged: Vec<StatusBody<'static>>,
    /// Mailbox data updates received while idling, such as EXISTS,
    /// EXPUNGE or FETCH.
    pub data: Vec<Data<'static>>,
}

impl ImapIdleEvent {
    /// Whether the server said nothing.
    pub fn is_empty(&self) -> bool {
        self.untagged.is_empty() && self.data.is_empty()
    }

    /// Whether it holds a change of the mailbox: EXISTS, EXPUNGE, FETCH or
    /// VANISHED. A keepalive such as `* OK Still here` is none.
    pub fn changed(&self) -> bool {
        self.data.iter().any(|data| {
            matches!(
                data,
                Data::Exists(_) | Data::Expunge(_) | Data::Fetch { .. } | Data::Vanished { .. }
            )
        })
    }
}

/// An IDLE in progress, to end with [`imap_idle_done`].
#[derive(Debug)]
pub struct ImapIdling {
    /// The tag of the IDLE command, which the completion of DONE carries.
    pub tag: Tag<'static>,
}

/// Why [`imap_idle_wait`] returned.
#[derive(Debug)]
pub enum ImapIdleWake {
    /// The server spoke.
    Event(ImapIdleEvent),
    /// The deadline passed first.
    TimedOut,
    /// The host interrupted the read.
    Interrupted,
}

/// Options for [`imap_idle`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapIdleOptions {
    /// How long an IDLE is held before it is re-issued, `None` taking
    /// [`IMAP_IDLE_DEFAULT_TIMEOUT`].
    pub timeout: Option<Duration>,
}

/// Issues IDLE; the responses read before the server asked to go on are
/// the returned event.
///
/// The responses the server sent past its continuation request stay
/// unread, for [`imap_idle_wait`] to hand over first.
pub async fn imap_idle_start<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<(ImapIdling, ImapIdleEvent), ImapIdleError> {
    let body = CommandBody::Idle;

    trace!("send IMAP command {body:?}");

    let sent = imap_send(io, handle, body).await;
    let out = sent.map_err(|err| idle_failed(ImapCommandFailure::Send(err)))?;

    if let Some(bye) = out.bye {
        return Err(idle_failed(ImapCommandFailure::Bye(bye.text.to_string())));
    }

    if let Some(Tagged { body, .. }) = out.tagged {
        return Err(match body.kind {
            StatusKind::Ok => ImapIdleError::UnexpectedTagged,
            StatusKind::No => idle_failed(ImapCommandFailure::No(Box::new(body.into()))),
            StatusKind::Bad => idle_failed(ImapCommandFailure::Bad(Box::new(body.into()))),
        });
    }

    if out.continuation_request.is_none() {
        return Err(ImapIdleError::ExpectedContinuationRequest);
    }

    debug!("idling");

    let idling = ImapIdling { tag: out.tag };
    let event = ImapIdleEvent {
        untagged: out.untagged,
        data: out.data,
    };

    Ok((idling, event))
}

/// Reads until the server says something, `deadline` (on the host's clock)
/// passes or the host interrupts the read.
///
/// What earlier reads left unread comes first, without a read: a server
/// sends what follows the IDLE continuation request with it, then nothing.
/// Each read asks the time left as its timeout. A read ending inside a
/// response waits for its end; undecodable untagged responses and tagged
/// ones are skipped, a BYE fails.
pub async fn imap_idle_wait<V: ImapIdleIo>(
    io: Io<V>,
    handle: Handle,
    deadline: Option<Duration>,
) -> Result<ImapIdleWake, ImapIdleError> {
    let mut reader = EventReader::new(IMAP_MAX_MESSAGE_LEN);
    let event = io.peek(handle, |view| reader.take(view)).await?;

    if !event.is_empty() {
        return Ok(ImapIdleWake::Event(event));
    }

    loop {
        let timeout = match deadline {
            None => None,
            Some(deadline) => match deadline.checked_sub(io.now().await) {
                Some(left) if !left.is_zero() => Some(left),
                _ => return Ok(ImapIdleWake::TimedOut),
            },
        };

        let take = |view: ReadView<'_>| reader.take(view);

        let read = match timeout {
            Some(timeout) => io.read_timeout(handle, timeout, take).await,
            None => io.read(handle, take).await,
        };

        match read {
            Ok(Ok(event)) if event.is_empty() => continue,
            Ok(Ok(event)) => return Ok(ImapIdleWake::Event(event)),
            Ok(Err(err)) => return Err(err),
            Err(NetError::TimedOut) => return Ok(ImapIdleWake::TimedOut),
            Err(NetError::Interrupted) => return Ok(ImapIdleWake::Interrupted),
            Err(NetError::Eof) => return Err(ImapIdleError::Eof),
            Err(err) => {
                let failure = ImapCommandFailure::Send(ImapSendError::Net(err));
                return Err(idle_failed(failure));
            }
        }
    }
}

/// Ends an IDLE with DONE; the responses read before its completion are
/// the returned event.
pub async fn imap_idle_done<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    idling: ImapIdling,
) -> Result<ImapIdleEvent, ImapIdleError> {
    trace!("send IMAP message DONE");

    let codec = IdleDoneCodec::new();
    let budget = ImapSendBudget::default();
    let sent = imap_send_message(io, handle, &codec, &IdleDone, idling.tag, budget).await;
    let out = sent.map_err(|err| idle_failed(ImapCommandFailure::Send(err)))?;
    out.completed(IDLE)?;

    debug!("idle done");

    let event = ImapIdleEvent {
        untagged: out.untagged,
        data: out.data,
    };

    Ok(event)
}

/// Idles until the host interrupts the wait, handing every event over with
/// [`ImapIdleEmit`], and re-issues the IDLE each time `opts.timeout` passes.
///
/// Returns the IDLE still running, to end with [`imap_idle_done`] or by
/// closing the stream. The responses read while a refresh ends the IDLE are
/// an event too, handed over before it idles again.
pub async fn imap_idle<V>(
    io: Io<V>,
    handle: Handle,
    opts: ImapIdleOptions,
) -> Result<ImapIdling, ImapIdleError>
where
    V: ImapIdleIo + Yields<ImapIdleEmit>,
{
    let timeout = opts.timeout.unwrap_or(IMAP_IDLE_DEFAULT_TIMEOUT);

    loop {
        let (idling, event) = imap_idle_start(io, handle).await?;
        emit(io, event).await;

        let deadline = io.now().await.saturating_add(timeout);

        loop {
            match imap_idle_wait(io, handle, Some(deadline)).await? {
                ImapIdleWake::Event(event) => emit(io, event).await,
                ImapIdleWake::TimedOut => break,
                ImapIdleWake::Interrupted => {
                    debug!("idle interrupted");
                    return Ok(idling);
                }
            }
        }

        debug!("idle timed out, refreshing");

        let event = imap_idle_done(io, handle, idling).await?;
        emit(io, event).await;
    }
}

/// The command the failures of an IDLE name, its DONE and the reads
/// while idling included.
const IDLE: &str = "IDLE";

/// The failure of the IDLE command, of its DONE or of a read while
/// idling.
fn idle_failed(failure: ImapCommandFailure) -> ImapIdleError {
    ImapIdleError::Command(ImapCommandError {
        command: IDLE,
        failure,
    })
}

/// Hands `event` over, unless the server said nothing.
async fn emit<V: Yields<ImapIdleEmit>>(io: Io<V>, event: ImapIdleEvent) {
    if !event.is_empty() {
        io.r#yield::<ImapIdleEmit, _, _>(event, |()| ()).await;
    }
}

/// Takes the whole responses of the read buffer while idling, the search
/// for the end of the last one resumed across reads.
struct EventReader {
    codec: ResponseCodec,
    end: ImapMessageEnd,
    limit: usize,
}

impl EventReader {
    fn new(limit: usize) -> Self {
        Self {
            codec: ResponseCodec::new(),
            end: ImapMessageEnd::default(),
            limit,
        }
    }

    /// Takes every whole response of `view`, leaving a partial one unread.
    fn take(&mut self, mut view: ReadView<'_>) -> Result<ImapIdleEvent, ImapIdleError> {
        let mut event = ImapIdleEvent::default();

        loop {
            let data = view.data();

            let Some(len) = self.end.find(data) else {
                if data.len() >= self.limit {
                    return Err(ImapIdleError::MessageTooLong(error_bytes(data)));
                }

                break;
            };

            if len > self.limit {
                return Err(ImapIdleError::MessageTooLong(error_bytes(data)));
            }

            let bytes = &data[..len];
            view.consume(len);
            trace!("read while idling: {}", escape_byte_string(bytes));

            match self.codec.decode(bytes) {
                Ok(([], Response::Data(data))) => event.data.push(data.into_static()),
                Ok(([], Response::Status(Status::Untagged(status)))) => {
                    event.untagged.push(status.into_static());
                }
                Ok(([], Response::Status(Status::Bye(bye)))) => {
                    let failure = ImapCommandFailure::Bye(bye.text.to_string());
                    return Err(idle_failed(failure));
                }
                Ok(([], _)) => {}
                _ if bytes.starts_with(b"* ") => {
                    debug!("skipping undecodable untagged response");
                }
                _ if decode_lossy_tagged(&self.codec, bytes).is_some() => {}
                _ => return Err(ImapIdleError::DecodingFailure(error_bytes(bytes))),
            }
        }

        if event.is_empty() && view.eof() {
            return Err(ImapIdleError::Eof);
        }

        Ok(event)
    }
}

#[cfg(test)]
mod tests {
    use core::{future::Future, pin::pin};

    use alloc::{
        format,
        string::{String, ToString},
        vec,
        vec::Vec,
    };

    use io_free::{
        buffer::{ReadBuffer, ReadBufferFull},
        net::{NetRead, NetWrite},
        pump::{Pump, PumpState},
        vocab,
    };

    use crate::{
        client::ImapClientError, coroutine::ImapTagNext, coroutine::script::HANDLE,
        rfc2177::idle::*, watch::ImapMailboxWatchError,
    };

    vocab! {
        IdleTest, IdleTestYield, IdleTestOutput {
            Read(NetRead),
            Write(NetWrite),
            Tag(ImapTagNext),
            Now(TimeNow),
            Emit(ImapIdleEmit),
        }
    }

    const IO: Io<IdleTest> = Io::new();

    /// One request the coroutine must ask, and how the host answers it.
    /// Tags need no step: the host answers them `A1`, `A2` and so on.
    #[derive(Clone, Debug)]
    enum Step<'a> {
        /// The coroutine writes exactly these bytes in one request.
        Write(&'a [u8]),
        /// The coroutine reads; the host hands these bytes, none meaning
        /// EOF.
        Read(&'a [u8]),
        /// The coroutine reads; the host fails the read with this error.
        Fail(NetError),
        /// The coroutine reads the clock; the host answers these seconds.
        Now(u64),
        /// The coroutine hands an event over.
        Emit,
    }

    use Step::*;

    /// What a scripted run gave.
    struct Run<T> {
        output: T,
        events: Vec<ImapIdleEvent>,
        timeouts: Vec<Option<Duration>>,
        unread: Vec<u8>,
    }

    /// Runs `coroutine` against `steps`, then checks every step was asked.
    fn run<F: Future>(coroutine: F, steps: &[Step<'_>]) -> Run<F::Output> {
        let coroutine = pin!(coroutine);
        let mut buffer = ReadBuffer::new(256 * 1024, 64 * 1024 * 1024);
        let mut pump = Pump::<IdleTest, _, _>::new(coroutine, &mut buffer);
        let mut steps = steps.iter();
        let mut tags = 0;
        let mut events = Vec::new();
        let mut timeouts = Vec::new();

        let output = loop {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded {
                    request: IdleTestYield::Tag(()),
                    answer,
                } => {
                    tags += 1;
                    let tag = Tag::try_from(format!("A{tags}")).unwrap();
                    answer.reply(IdleTestOutput::Tag(tag));
                    continue;
                }
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            match (request, steps.next().cloned()) {
                (IdleTestYield::Write((_, bytes)), Some(Write(expected))) => {
                    assert_eq!(escape(&bytes), escape(expected), "unexpected write");
                    answer.reply(IdleTestOutput::Write(Ok(())));
                }
                (IdleTestYield::Read((handle, timeout)), Some(Read(bytes))) => {
                    timeouts.push(timeout);
                    let spare = answer.spare(handle).expect("read buffer full");
                    spare[..bytes.len()].copy_from_slice(bytes);
                    answer.filled(handle, bytes.len());
                }
                (IdleTestYield::Read((_, timeout)), Some(Fail(err))) => {
                    timeouts.push(timeout);
                    answer.fail::<NetRead>(err);
                }
                (IdleTestYield::Now(()), Some(Now(secs))) => {
                    let now = Duration::from_secs(secs);
                    answer.reply(IdleTestOutput::Now(now));
                }
                (IdleTestYield::Emit(event), Some(Emit)) => {
                    events.push(event);
                    answer.reply(IdleTestOutput::Emit(()));
                }
                (request, step) => panic!("expected {step:?}, got {}", describe(request)),
            }
        };

        drop(pump);

        let left: Vec<_> = steps.collect();
        assert!(left.is_empty(), "steps never asked: {left:?}");

        let unread = buffer.view(HANDLE).data().to_vec();

        Run {
            output,
            events,
            timeouts,
            unread,
        }
    }

    fn describe(request: IdleTestYield) -> String {
        match request {
            IdleTestYield::Read(_) => String::from("Read"),
            IdleTestYield::Write((_, bytes)) => format!("Write({:?})", escape(&bytes)),
            IdleTestYield::Tag(()) => String::from("Tag"),
            IdleTestYield::Now(()) => String::from("Now"),
            IdleTestYield::Emit(event) => format!("Emit({event:?})"),
        }
    }

    fn escape(bytes: &[u8]) -> String {
        String::from_utf8_lossy(bytes).into_owned()
    }

    fn idle() -> impl Future<Output = Result<ImapIdling, ImapIdleError>> {
        imap_idle(IO, HANDLE, ImapIdleOptions::default())
    }

    async fn idle_then_done() -> Result<ImapIdleEvent, ImapIdleError> {
        let idling = idle().await?;
        imap_idle_done(IO, HANDLE, idling).await
    }

    fn exists(event: &ImapIdleEvent) -> Vec<u32> {
        let exists = event.data.iter().filter_map(|data| match data {
            Data::Exists(n) => Some(*n),
            _ => None,
        });

        exists.collect()
    }

    /// The host interrupting the wait returns the IDLE running, and DONE
    /// ends it cleanly.
    #[test]
    fn shutdown_returns_ok() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Fail(NetError::Interrupted),
            Write(b"DONE\r\n"),
            Read(b"A1 OK IDLE terminated\r\n"),
        ];
        let run = run(idle_then_done(), &steps);

        assert!(run.output.unwrap().is_empty());
        assert!(run.events.is_empty());
    }

    #[test]
    fn unsolicited_during_read_yields_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b"* 5 EXISTS\r\n"),
            Emit,
            Now(0),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        assert_eq!("A1", run.output.unwrap().tag.as_ref());
        assert_eq!(1, run.events.len());
        assert_eq!(1, run.events[0].data.len());
        assert!(run.events[0].untagged.is_empty());
        assert!(run.events[0].changed());
    }

    /// What rides with the continuation request is handed over without a
    /// read.
    #[test]
    fn unsolicited_piggyback_on_continuation_yields_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n* 10 EXISTS\r\n"),
            Now(0),
            Emit,
            Now(0),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        run.output.unwrap();
        assert_eq!(vec![10], exists(&run.events[0]));
    }

    /// The bytes a read brought are handed over before the host interrupts
    /// the next read, and DONE follows.
    #[test]
    fn bytes_read_before_the_interruption_yield_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b"* 5 EXISTS\r\n"),
            Emit,
            Now(0),
            Fail(NetError::Interrupted),
            Write(b"DONE\r\n"),
            Read(b"A1 OK IDLE terminated\r\n"),
        ];
        let run = run(idle_then_done(), &steps);

        run.output.unwrap();
        assert_eq!(vec![5], exists(&run.events[0]));
    }

    /// A response the interruption split in two reaches the event of DONE
    /// whole.
    #[test]
    fn a_response_split_by_an_interruption_reaches_the_done_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b"* 5 EXI"),
            Now(0),
            Fail(NetError::Interrupted),
            Write(b"DONE\r\n"),
            Read(b"STS\r\nA1 OK IDLE terminated\r\n"),
        ];
        let run = run(idle_then_done(), &steps);

        assert_eq!(vec![5], exists(&run.output.unwrap()));
        assert!(run.events.is_empty());
    }

    #[test]
    fn data_read_before_done_completion_yields_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Fail(NetError::Interrupted),
            Write(b"DONE\r\n"),
            Read(b"* 24 EXISTS\r\nA1 OK IDLE terminated\r\n"),
        ];
        let run = run(idle_then_done(), &steps);

        assert_eq!(vec![24], exists(&run.output.unwrap()));
    }

    /// The deadline passed, the IDLE is refreshed without a read, and what
    /// DONE read is handed over before the next IDLE.
    #[test]
    fn data_read_before_refresh_completion_yields_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(29),
            Write(b"DONE\r\n"),
            Read(b"* 24 EXISTS\r\nA1 OK IDLE terminated\r\n"),
            Emit,
            Write(b"A2 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(29),
            Now(29),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        assert_eq!("A2", run.output.unwrap().tag.as_ref());
        assert_eq!(vec![24], exists(&run.events[0]));
    }

    /// Each read asks the time left before the deadline as its timeout.
    #[test]
    fn a_wait_reads_for_the_time_left() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(100),
            Now(110),
            Read(b"* OK Still here\r\n"),
            Emit,
            Now(125),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        run.output.unwrap();
        assert!(!run.events[0].changed());

        let left = [None, Some(19), Some(4)].map(|left| left.map(Duration::from_secs));
        assert_eq!(left.as_slice(), run.timeouts.as_slice());
    }

    /// A read the host timed out refreshes the IDLE.
    #[test]
    fn a_read_timed_out_by_the_host_refreshes_the_idle() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Fail(NetError::TimedOut),
            Write(b"DONE\r\n"),
            Read(b"A1 OK IDLE terminated\r\n"),
            Write(b"A2 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(29),
            Now(29),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        assert_eq!("A2", run.output.unwrap().tag.as_ref());
        assert!(run.events.is_empty());
    }

    /// An interruption while the DONE of a refresh completes fails the
    /// IDLE, mid-exchange.
    #[test]
    fn an_interruption_during_a_refresh_fails() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(29),
            Write(b"DONE\r\n"),
            Fail(NetError::Interrupted),
        ];
        let err = run(idle(), &steps).output.unwrap_err();

        assert!(matches!(
            err,
            ImapIdleError::Command(ImapCommandError {
                command: "IDLE",
                failure: ImapCommandFailure::Send(ImapSendError::Net(NetError::Interrupted))
            })
        ));
    }

    /// A wait with no deadline reads the clock nor times its reads.
    #[test]
    fn a_wait_without_deadline_asks_no_clock() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Read(b"* 1 RECENT\r\n"),
            Write(b"DONE\r\n"),
            Read(b"A1 OK IDLE terminated\r\n"),
        ];
        let wait = async {
            let (idling, _) = imap_idle_start(IO, HANDLE).await?;
            let wake = imap_idle_wait(IO, HANDLE, None).await?;
            imap_idle_done(IO, HANDLE, idling).await?;
            Ok::<_, ImapIdleError>(wake)
        };
        let run = run(wait, &steps);

        let wake = run.output.unwrap();
        assert!(matches!(wake, ImapIdleWake::Event(event) if !event.changed()));
        assert_eq!([None, None, None].as_slice(), run.timeouts.as_slice());
    }

    #[test]
    fn bye_while_idling_returns_bye_error() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b"* BYE Autologout\r\n"),
        ];
        let err = run(idle(), &steps).output.unwrap_err();

        let ImapIdleError::Command(ImapCommandError {
            command: "IDLE",
            failure: ImapCommandFailure::Bye(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "Autologout");
    }

    #[test]
    fn eof_while_idling_returns_eof_error() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b""),
        ];
        let err = run(idle(), &steps).output.unwrap_err();

        assert!(matches!(err, ImapIdleError::Eof), "got {err:?}");
    }

    #[test]
    fn undecodable_untagged_line_is_skipped() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b"* FLAGS (OIB-Seen-[Gmail]/All Mail)\r\n* 5 EXISTS\r\n"),
            Emit,
            Now(0),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        run.output.unwrap();
        assert_eq!(1, run.events[0].data.len());
        assert_eq!(vec![5], exists(&run.events[0]));
    }

    #[test]
    fn undecodable_line_error_carries_its_first_octets() {
        let mut line = b"A1 ".to_vec();
        line.resize(64 * 1024, b'x');
        line.extend_from_slice(b"\r\n");

        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(&line),
        ];
        let err = run(idle(), &steps).output.unwrap_err();

        let ImapIdleError::DecodingFailure(bytes) = err else {
            panic!("expected ImapIdleError::DecodingFailure, got {err:?}");
        };
        assert_eq!(&line[..1024], &**bytes.declassify());
    }

    #[test]
    fn a_response_past_its_bound_returns_too_long_error() {
        let mut consumed = 0;
        let view = ReadView::new(b"* 5 EXISTS\r\n", false, &mut consumed);
        let err = EventReader::new(8).take(view).unwrap_err();

        let ImapIdleError::MessageTooLong(bytes) = err else {
            panic!("expected ImapIdleError::MessageTooLong, got {err:?}");
        };
        assert_eq!(b"* 5 EXISTS\r\n", &**bytes.declassify());

        let view = ReadView::new(b"* 5 EXISTS", false, &mut consumed);
        let err = EventReader::new(8).take(view).unwrap_err();
        assert!(matches!(err, ImapIdleError::MessageTooLong(_)));
        assert_eq!(0, consumed);
    }

    #[test]
    fn read_completing_no_response_yields_no_event() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Read(b"* 5 EXI"),
            Now(0),
            Read(b"STS\r\n"),
            Emit,
            Now(0),
            Fail(NetError::Interrupted),
        ];
        let run = run(idle(), &steps);

        run.output.unwrap();
        assert_eq!(1, run.events.len());
        assert_eq!(vec![5], exists(&run.events[0]));
    }

    #[test]
    fn idle_tagged_bad_returns_bad_error() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"A1 BAD IDLE not supported\r\n"),
        ];
        let err = run(idle(), &steps).output.unwrap_err();

        let ImapIdleError::Command(ImapCommandError {
            command: "IDLE",
            failure: ImapCommandFailure::Bad(status),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(status.text, "IDLE not supported");
    }

    #[test]
    fn idle_tagged_ok_returns_unexpected_tagged_error() {
        let steps = [Write(b"A1 IDLE\r\n"), Read(b"A1 OK too soon\r\n")];
        let err = run(idle(), &steps).output.unwrap_err();

        assert!(
            matches!(err, ImapIdleError::UnexpectedTagged),
            "got {err:?}"
        );
    }

    #[test]
    fn done_tagged_no_returns_no_error() {
        let steps = [
            Write(b"A1 IDLE\r\n"),
            Read(b"+ idling\r\n"),
            Now(0),
            Now(0),
            Fail(NetError::Interrupted),
            Write(b"DONE\r\n"),
            Read(b"A1 NO IDLE aborted\r\n"),
        ];
        let err = run(idle_then_done(), &steps).output.unwrap_err();

        let ImapIdleError::Command(ImapCommandError {
            command: "IDLE",
            failure: ImapCommandFailure::No(status),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(status.text, "IDLE aborted");
    }

    #[test]
    fn done_answered_by_a_continuation_request_returns_missing_tagged_error() {
        let idling = ImapIdling {
            tag: Tag::try_from("A1").unwrap(),
        };
        let steps = [Write(b"DONE\r\n"), Read(b"+ go on\r\n")];
        let err = run(imap_idle_done(IO, HANDLE, idling), &steps)
            .output
            .unwrap_err();

        assert!(
            matches!(
                err,
                ImapIdleError::Command(ImapCommandError {
                    command: "IDLE",
                    failure: ImapCommandFailure::MissingTagged
                })
            ),
            "got {err:?}"
        );
    }

    /// The script failing an IDLE, the messages of its error, the kind of
    /// its status and whether the connection is lost.
    type Failure<'a> = (Vec<Step<'a>>, &'a [&'a str], Option<StatusKind>, bool);

    /// A failed IDLE names the command and says each level once, on the
    /// IDLE exchange, while idling and on the DONE exchange; the client
    /// reads its status and its lost connection through the watch.
    #[test]
    fn a_failed_idle_names_itself_and_says_each_level_once() {
        const NO: Option<StatusKind> = Some(StatusKind::No);
        const BAD: Option<StatusKind> = Some(StatusKind::Bad);

        let start = |reply| vec![Write(b"A1 IDLE\r\n"), Read(reply)];
        let idling = |woken| {
            vec![
                Write(b"A1 IDLE\r\n"),
                Read(b"+ idling\r\n"),
                Now(0),
                Now(0),
                woken,
            ]
        };
        let done = |reply| {
            let mut steps = idling(Fail(NetError::Interrupted));
            steps.extend([Write(b"DONE\r\n"), Read(reply)]);
            steps
        };
        let full = NetError::BufferFull(ReadBufferFull(8));

        let rows: [Failure<'_>; 13] = [
            (
                start(b"A1 NO [CANNOT] refused\r\n"),
                &["IMAP IDLE failed: NO refused"],
                NO,
                false,
            ),
            (
                start(b"A1 BAD refused\r\n"),
                &["IMAP IDLE failed: BAD refused"],
                BAD,
                false,
            ),
            (
                start(b"* BYE going down\r\n"),
                &["IMAP IDLE failed: BYE going down"],
                None,
                true,
            ),
            (
                start(b""),
                &["IMAP IDLE failed", "Reached unexpected EOF on IMAP stream"],
                None,
                true,
            ),
            (
                start(b"A1 ?\r\n"),
                &["IMAP IDLE failed", "Decode IMAP response error"],
                None,
                false,
            ),
            (
                idling(Read(b"* BYE going down\r\n")),
                &["IMAP IDLE failed: BYE going down"],
                None,
                true,
            ),
            (
                idling(Fail(full)),
                &[
                    "IMAP IDLE failed",
                    "IMAP command failed",
                    "Network read buffer full",
                    "Read buffer full at 8 bytes",
                ],
                None,
                true,
            ),
            (
                done(b"A1 NO [CANNOT] refused\r\n"),
                &["IMAP IDLE failed: NO refused"],
                NO,
                false,
            ),
            (
                done(b"A1 BAD refused\r\n"),
                &["IMAP IDLE failed: BAD refused"],
                BAD,
                false,
            ),
            (
                done(b"* BYE going down\r\n"),
                &["IMAP IDLE failed: BYE going down"],
                None,
                true,
            ),
            (
                done(b"+ go ahead\r\n"),
                &["IMAP IDLE failed: server did not return a tagged response"],
                None,
                false,
            ),
            (
                done(b""),
                &["IMAP IDLE failed", "Reached unexpected EOF on IMAP stream"],
                None,
                true,
            ),
            (
                done(b"A1 ?\r\n"),
                &["IMAP IDLE failed", "Decode IMAP response error"],
                None,
                false,
            ),
        ];

        for (steps, messages, status, lost) in rows {
            let err = run(idle_then_done(), &steps).output.unwrap_err();
            let mut chain: Vec<String> = Vec::new();
            let mut level: Option<&dyn Error> = Some(&err);

            while let Some(err) = level {
                chain.push(err.to_string());
                level = err.source();
            }

            assert_eq!(messages, chain, "{err:?}");

            let err = ImapClientError::MailboxWatch(ImapMailboxWatchError::Idle(err));
            let kind = err.status().map(|status| status.kind);

            assert_eq!(status, kind, "status of {err:?}");
            assert_eq!(lost, err.is_connection_lost(), "lost on {err:?}");
        }
    }

    /// The bytes past the completion of DONE are left for the next
    /// exchange on the stream.
    #[test]
    fn bytes_past_the_done_completion_stay_unread() {
        let idling = ImapIdling {
            tag: Tag::try_from("A1").unwrap(),
        };
        let steps = [
            Write(b"DONE\r\n"),
            Read(b"A1 OK IDLE terminated\r\n* 3 EXISTS\r\n"),
        ];
        let run = run(imap_idle_done(IO, HANDLE, idling), &steps);

        run.output.unwrap();
        assert_eq!(b"* 3 EXISTS\r\n", run.unread.as_slice());
    }
}
