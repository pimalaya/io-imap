//! # IDLE
//!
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//!     vocab,
//! };
//! use io_imap::{
//!     rfc2177::idle::{
//!         ImapIdleEmit, ImapIdleOptions, imap_idle, imap_idle_done,
//!     },
//! };
//! use io_net::{
//!     NetAnswer, NetError, NetRead, NetReadParams, NetWrite, NetWriteParams,
//! };
//! use io_time::TimeNow;
//!
//! vocab! {
//!     App, AppYield, AppOutput {
//!         Read(NetRead),
//!         Write(NetWrite),
//!         Random(io_random::RandomBytes),
//!         Now(TimeNow),
//!         Emit(ImapIdleEmit),
//!     }
//! }
//!
//! static STOP: AtomicBool = AtomicBool::new(false);
//!
//! fn main() {
//!     let mut stream = TcpStream::connect("localhost:143").unwrap();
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
//!             AppYield::Random(len) => {
//!                 let mut bytes = vec![0; len];
//!                 getrandom::fill(&mut bytes).unwrap();
//!                 answer.reply(AppOutput::Random(Ok(bytes)));
//!             }
//!             AppYield::Write(NetWriteParams { bytes, .. }) => {
//!                 stream.write_all(&bytes).unwrap();
//!                 answer.reply(AppOutput::Write(Ok(())));
//!             }
//!             AppYield::Read(_) if STOP.load(Ordering::SeqCst) => {
//!                 answer.fail::<NetRead>(NetError::Interrupted);
//!             }
//!             AppYield::Read(NetReadParams { handle, timeout }) => {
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
    buffer::{Handle, HostBuffers, ReadView},
    forward::{self, Forward},
    io::Io,
    pump::Answer,
    vocab::{Request, Yields},
};
use io_net::{NetAsk, NetError};
use io_time::{TimeAsk, TimeNow};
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

/// The command the failures of an IDLE name, its DONE and the reads
/// while idling included.
const IDLE: &str = "IDLE";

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

    /// Whether the session serves no other command: closed with BYE, its
    /// stream ended, or its IDLE left running by a response not read.
    pub(crate) fn ends_session(&self) -> bool {
        match self {
            Self::Command(err) => err.is_bye(),
            Self::Eof | Self::DecodingFailure(_) | Self::MessageTooLong(_) => true,
            Self::UnexpectedTagged | Self::ExpectedContinuationRequest => false,
        }
    }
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
    use io_free::buffer::ReadView;

    use crate::rfc2177::idle::*;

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
}
