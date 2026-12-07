//! # IMAP std client
//!
//! [`ImapClientStd`], the blocking implementation of [`ImapClient`],
//! answering every request with pimalaya-stream's [`NetHost`] on the stream
//! its session opened, its streamed bodies and its mailbox watch.
//!
//! The crate picks no TLS provider: the application enables one on
//! pimalaya-stream (`rustls-ring`, `rustls-aws` or `native-tls`). Without
//! one, a TLS connect or upgrade fails.

use core::{
    fmt,
    future::Future,
    num::NonZeroU32,
    pin::{Pin, pin},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use alloc::{vec, vec::Vec};

use std::{
    io::{self, Read, Write},
    sync::{
        Arc,
        mpsc::{self, Receiver, RecvTimeoutError, TryRecvError},
    },
    thread::{self, JoinHandle},
    time::Instant,
};

use imap_codec::imap_types::{
    core::TagGenerator, mailbox::Mailbox, response::Capability, sequence::SequenceSet,
};
use io_free::{
    buffer::ReadBuffer,
    io::Io,
    net::{Handle, NetError, NetRead, NetYield},
    pump::{Pump, PumpState},
    time::TimeInterrupted,
};
use pimalaya_stream::net::NetHost;
use url::Url;

use crate::{
    client::{
        HANDLE, ImapClient,
        connect::{ImapClientConnect, ImapClientConnectOptions},
        error::ImapClientError,
        std::host::{
            ImapStd, ImapStdOutput, ImapStdWatch, ImapStdWatchOutput, ImapStdWatchYield,
            ImapStdYield,
        },
    },
    coroutine::{Imap, ImapOutput, ImapYield},
    rfc3501::{
        append::{ImapMessageAppendOptions, ImapMessageAppendOutput},
        append_stream::imap_message_append_stream,
        fetch_stream::{ImapMessageFetchStreamOptions, imap_message_fetch_stream},
        fetch_stream_batch::{ImapMessageFetchStreamBatchOptions, imap_message_fetch_stream_batch},
    },
    send::IMAP_MAX_MESSAGE_LEN,
    watch::*,
};

/// The capacity the read buffer of [`ImapClientStd`] starts with.
const READ_BUFFER_SIZE: usize = 16 * 1024;

/// The most the read buffer of [`ImapClientStd`] grows to: past the
/// largest response a command reads, so that a response too long fails
/// in its coroutine, with [`MessageTooLong`], before the
/// buffer is full.
///
/// [`MessageTooLong`]: crate::send::ImapSendError::MessageTooLong
const READ_BUFFER_LIMIT: usize = 2 * IMAP_MAX_MESSAGE_LEN;

/// The buffer a message body crosses between the stream and the
/// caller's sink or source.
///
/// Larger than [`READ_BUFFER_SIZE`] because a body transfer is bulk data,
/// not line-oriented parsing: 128 KiB cuts the read and write calls (and
/// TLS record crossings) on a large body. Allocated once per streamed
/// command.
const BODY_COPY_BUFFER_SIZE: usize = 128 * 1024;

/// The shortest step of a polling watch's sleep between two looks at its
/// shutdown flag: a zero `shutdown_poll` would never sleep.
const WATCH_MIN_POLL: Duration = Duration::from_millis(1);

/// Why moving a message body failed: the stream, or the caller's
/// storage.
enum BodyError {
    Net(NetError),
    Io(io::Error),
}

mod host {
    //! The vocabularies of the std client's own methods: the streamed
    //! bodies', and the mailbox watch's, each embedding io-free's network
    //! group as [`Imap`](crate::coroutine::Imap) does.

    use io_free::{
        time::{TimeNow, TimeSleep},
        vocab,
    };

    use crate::{
        coroutine::ImapTagNext,
        rfc3501::{
            append_stream::ImapMessageBodyWrite,
            fetch_stream::{ImapMessageBodyChunk, ImapMessageBodyStream},
            fetch_stream_batch::{ImapMessageBodyEnd, ImapMessageBodyStart},
        },
        watch::{ImapMailboxWatchEmit, ImapMailboxWatchOpen},
    };

    vocab! {
        ImapStd, ImapStdYield, ImapStdOutput {
            Net(group io_free::net_group),
            Tag(ImapTagNext),
            BodyChunk(ImapMessageBodyChunk),
            BodyStream(ImapMessageBodyStream),
            BodyStart(ImapMessageBodyStart),
            BodyEnd(ImapMessageBodyEnd),
            BodyWrite(ImapMessageBodyWrite),
        }
    }

    vocab! {
        ImapStdWatch, ImapStdWatchYield, ImapStdWatchOutput {
            Net(group io_free::net_group),
            Tag(ImapTagNext),
            Now(TimeNow),
            Sleep(TimeSleep),
            Emit(ImapMailboxWatchEmit),
            Open(ImapMailboxWatchOpen),
        }
    }
}

/// Std-blocking IMAP client: pimalaya-stream's [`NetHost`], the handle of
/// the stream its commands run on, the buffer the coroutines read its
/// responses in, and the generator of its command tags.
///
/// The buffer outlives every command, so bytes a response left unread
/// reach the next command, and a TLS upgrade asked while any is unread is
/// refused before the host sees it: plaintext never passes for bytes read
/// over TLS.
///
/// Once a command failed with an error whose
/// [`is_connection_lost`](ImapClientError::is_connection_lost) is true,
/// every command, streamed ones and the watch included, is refused
/// unwritten with [`ImapClientError::ConnectionLost`]: what is left of a
/// response on the stream would answer it. A new client from
/// [`connect`](Self::connect) reconnects.
pub struct ImapClientStd {
    host: NetHost,
    handle: Handle,
    buffer: ReadBuffer,
    tags: TagGenerator,
    lost: bool,
    /// Whether the server greeting was `PREAUTH`: the session opened
    /// already authenticated (a socket proxy such as sirup), so
    /// [`connect`](Self::connect) skipped the SASL step.
    pub pre_authenticated: bool,
}

impl ImapClientStd {
    /// Builds a client running its commands on `handle` of `host`.
    fn with_host(host: NetHost, handle: Handle) -> Self {
        Self {
            host,
            handle,
            buffer: ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT),
            tags: TagGenerator::new(),
            lost: false,
            pre_authenticated: false,
        }
    }

    /// End-to-end connect: TCP or TLS, STARTTLS, greeting, SASL.
    ///
    /// `imap://` is plain TCP (143), `imaps://` implicit TLS (993), `unix://`
    /// a local socket. Returns the client, on the handle its session opened,
    /// and the capabilities of the session.
    pub fn connect(
        url: &Url,
        opts: ImapClientConnectOptions,
    ) -> Result<(Self, Vec<Capability<'static>>), ImapClientError> {
        let ImapClientConnect {
            tls,
            proxy,
            read_timeout,
            open,
        } = opts.prepare(url)?;

        let mut host = NetHost::new(tls, proxy);
        host.set_read_timeout(read_timeout);
        host.set_connect_timeout(read_timeout);
        host.set_write_timeout(read_timeout);

        let mut client = Self::with_host(host, HANDLE);
        let (handle, data) = client.run(open)?;
        client.handle = handle;
        client.pre_authenticated = data.pre_authenticated;

        Ok((client, data.capability))
    }

    /// Runs a coroutine over [`Imap`] to completion, each network request
    /// answered by the host, a read asking no timeout waiting the host's
    /// read timeout at most, and each tag request by the tag generator.
    ///
    /// The coroutine comes behind a trait object, so this loop compiles
    /// once per output type, not once per command.
    fn pump<O>(&mut self, coroutine: Pin<&mut dyn Future<Output = O>>) -> O {
        let Self {
            host, buffer, tags, ..
        } = self;
        let mut pump = Pump::<Imap, _, _>::new(coroutine, buffer);

        loop {
            match pump.resume() {
                PumpState::Yielded { request, answer } => match request {
                    ImapYield::Net(ask) => host.answer(ask, answer),
                    ImapYield::Tag(()) => answer.reply(ImapOutput::Tag(tags.generate())),
                },
                PumpState::Complete(output) => break output,
            }
        }
    }

    /// Runs a coroutine moving message bodies to completion, the bodies
    /// crossing `body` between the stream and the caller's storage.
    ///
    /// The first failure of the caller's storage is kept and returned in
    /// place of the coroutine's, which only saw its request fail. A lost
    /// connection refuses it unwritten and a failure losing it is kept,
    /// as [`run`](ImapClient::run) does.
    fn pump_bodies<T, E>(
        &mut self,
        coroutine: Pin<&mut dyn Future<Output = Result<T, E>>>,
        body: &mut dyn BodyHost,
    ) -> Result<T, ImapClientError>
    where
        ImapClientError: From<E>,
    {
        if self.lost {
            return Err(ImapClientError::ConnectionLost);
        }

        let Self {
            host, buffer, tags, ..
        } = self;
        let mut pump = Pump::<ImapStd, _, _>::new(coroutine, buffer);
        let mut copy = vec![0u8; BODY_COPY_BUFFER_SIZE];
        let mut failed: Option<io::Error> = None;

        let output = loop {
            let (request, answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            let mut kept = |done: Result<(), BodyError>| match done {
                Ok(()) => Ok(()),
                Err(BodyError::Net(err)) => Err(err),
                Err(BodyError::Io(err)) => {
                    let net = NetError::failed(io::Error::new(err.kind(), "body storage failed"));
                    failed.get_or_insert(err);
                    Err(net)
                }
            };

            match request {
                ImapStdYield::Tag(()) => answer.reply(ImapStdOutput::Tag(tags.generate())),
                ImapStdYield::Net(ask) => host.answer(ask, answer),
                ImapStdYield::BodyChunk(bytes) => {
                    let done = kept(body.write(&bytes).map_err(BodyError::Io));
                    answer.reply(ImapStdOutput::BodyChunk(done));
                }
                ImapStdYield::BodyStart(uid) => {
                    let done = kept(body.start(uid).map_err(BodyError::Io));
                    answer.reply(ImapStdOutput::BodyStart(done));
                }
                ImapStdYield::BodyEnd(()) => {
                    let done = kept(body.end().map_err(BodyError::Io));
                    answer.reply(ImapStdOutput::BodyEnd(done));
                }
                ImapStdYield::BodyStream((handle, len)) => {
                    let stream = body_from_stream(host, handle, len, &mut copy, body);
                    let done = kept(stream);
                    answer.reply(ImapStdOutput::BodyStream(done));
                }
                ImapStdYield::BodyWrite((handle, len)) => {
                    let done = kept(body_to_stream(host, handle, len, &mut copy, body));
                    answer.reply(ImapStdOutput::BodyWrite(done));
                }
            }
        };

        let output = match failed {
            Some(err) => Err(err.into()),
            None => output.map_err(ImapClientError::from),
        };

        self.lost = output
            .as_ref()
            .is_err_and(ImapClientError::is_connection_lost);
        output
    }

    /// Consumes the client into a background watcher.
    ///
    /// Drop the returned stream (or call its `close`) to wind down: the
    /// worker interrupts its pending read or sleep, which ends the watch,
    /// then drops the connection. `capability` selects the QRESYNC path
    /// or the whole-mailbox fallback, and `opts.shutdown_poll` how long
    /// winding down may take. [`ImapMailboxWatchStream::wait_opened`]
    /// tells when the mailbox is open.
    pub fn mailbox_watch(
        self,
        mailbox: Mailbox<'static>,
        capability: &[Capability<'static>],
        opts: ImapMailboxWatchStreamOptions,
    ) -> Result<ImapMailboxWatchStream, ImapClientError> {
        if self.lost {
            return Err(ImapClientError::ConnectionLost);
        }

        let Self {
            mut host,
            handle,
            mut buffer,
            mut tags,
            ..
        } = self;

        let capability = capability.to_vec();
        let shutdown = Arc::new(AtomicBool::new(false));
        let worker_shutdown = shutdown.clone();
        let (tx, rx) = mpsc::sync_channel::<Result<ImapMailboxWatchEvent, ImapClientError>>(256);
        let (opened_tx, opened_rx) = mpsc::sync_channel(1);

        let worker = thread::spawn(move || {
            let shutdown = worker_shutdown;
            let poll = opts.shutdown_poll;
            let start = Instant::now();
            let mut opened_tx = Some(opened_tx);
            let mut state = opts.resume_from;

            let watch_opts = ImapMailboxWatchOptions {
                idle_timeout: opts.idle_timeout,
                poll: opts.poll,
            };
            let io = Io::<ImapStdWatch>::new();
            let output = {
                let watch =
                    imap_mailbox_watch(io, handle, &capability, mailbox, &mut state, watch_opts);
                let watch = pin!(watch);
                let mut pump = Pump::<ImapStdWatch, _, _>::new(watch, &mut buffer);

                loop {
                    let (request, mut answer) = match pump.resume() {
                        PumpState::Yielded { request, answer } => (request, answer),
                        PumpState::Complete(output) => break Some(output),
                    };

                    match request {
                        ImapStdWatchYield::Tag(()) => {
                            answer.reply(ImapStdWatchOutput::Tag(tags.generate()));
                        }
                        ImapStdWatchYield::Net(NetYield::Read((handle, timeout))) => {
                            let read = match answer.spare(handle) {
                                Ok(spare) => {
                                    watch_read(&mut host, handle, spare, timeout, poll, &shutdown)
                                }
                                Err(err) => Err(err.into()),
                            };

                            match read {
                                Ok(n) => answer.filled(handle, n),
                                Err(err) => answer.fail::<NetRead>(err),
                            }
                        }
                        ImapStdWatchYield::Net(ask) => host.answer(ask, answer),
                        ImapStdWatchYield::Now(()) => {
                            answer.reply(ImapStdWatchOutput::Now(start.elapsed()));
                        }
                        ImapStdWatchYield::Sleep(duration) => {
                            let slept = watch_sleep(duration, poll, &shutdown);
                            answer.reply(ImapStdWatchOutput::Sleep(slept));
                        }
                        ImapStdWatchYield::Emit(event) => {
                            if tx.send(Ok(event)).is_err() {
                                break None;
                            }

                            answer.reply(ImapStdWatchOutput::Emit(()));
                        }
                        ImapStdWatchYield::Open(()) => {
                            if let Some(opened_tx) = opened_tx.take() {
                                opened_tx.send(()).ok();
                            }

                            answer.reply(ImapStdWatchOutput::Open(()));
                        }
                    }
                }
            };

            if let Some(Err(err)) = output {
                tx.send(Err(err.into())).ok();
            }

            state
        });

        Ok(ImapMailboxWatchStream {
            rx: Some(rx),
            handle: Some(worker),
            shutdown,
            opened_rx,
            opened: AtomicBool::new(false),
        })
    }

    /// `FETCH <id> (BODY.PEEK[])` streaming the message body straight
    /// into `sink`; the body never lands in memory whole.
    ///
    /// Peek leaves `\Seen` untouched. Returns once the tagged response
    /// is parsed; a missing id completes with an empty sink.
    pub fn fetch_body_stream(
        &mut self,
        id: NonZeroU32,
        uid: bool,
        sink: impl Write,
    ) -> Result<(), ImapClientError> {
        let opts = ImapMessageFetchStreamOptions {
            uid,
            ..Default::default()
        };
        let io = Io::<ImapStd>::new();
        let fetch = pin!(imap_message_fetch_stream(io, self.handle, id, opts));
        let mut body = BodySink(sink);
        self.pump_bodies(fetch, &mut body)
    }

    /// `UID FETCH <set> (UID BODY.PEEK[])` streaming every message body
    /// in one command: N bodies for one round trip.
    ///
    /// Each message is routed to its own sink: `open(uid)` returns a
    /// fresh sink when a message begins, its body is streamed into it,
    /// and `done(uid, sink)` commits it when the message ends. No body is
    /// held in memory whole. A requested UID absent on the server simply
    /// never calls `open` nor `done`.
    pub fn fetch_bodies_stream<S: Write>(
        &mut self,
        sequence_set: SequenceSet,
        uid: bool,
        open: impl FnMut(u32) -> io::Result<S>,
        done: impl FnMut(u32, S) -> io::Result<()>,
    ) -> Result<(), ImapClientError> {
        let opts = ImapMessageFetchStreamBatchOptions {
            uid,
            ..Default::default()
        };
        let io = Io::<ImapStd>::new();
        let fetch = imap_message_fetch_stream_batch(io, self.handle, sequence_set, opts);
        let fetch = pin!(fetch);
        let mut body = BodySinks {
            open,
            done,
            current: None,
        };
        self.pump_bodies(fetch, &mut body)
    }

    /// `APPEND` streaming `len` octets from `source` straight to the
    /// stream; the body never lands in memory whole.
    ///
    /// `len` must match the source exactly: IMAP declares the octet
    /// count up front, so a shorter source poisons the connection.
    /// Synchronising by default so the server can reject before the body
    /// is sent; set `opts.non_sync` to skip the wait. A `len` past what a
    /// literal can announce fails with [`ImapClientError::MessageTooLong`]
    /// before anything is written.
    pub fn append_stream(
        &mut self,
        mailbox: Mailbox<'_>,
        source: impl Read,
        len: usize,
        opts: ImapMessageAppendOptions,
    ) -> Result<ImapMessageAppendOutput, ImapClientError> {
        let Ok(literal_len) = u32::try_from(len) else {
            return Err(ImapClientError::MessageTooLong(len));
        };

        let io = Io::<ImapStd>::new();
        let append = imap_message_append_stream(io, self.handle, mailbox, literal_len, opts);
        let append = pin!(append);
        let mut body = BodySource(source);
        self.pump_bodies(append, &mut body)
    }
}

impl ImapClient for ImapClientStd {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, ImapClientError>
    where
        F: Future<Output = Result<T, E>>,
        ImapClientError: From<E>,
    {
        if self.lost {
            return Err(ImapClientError::ConnectionLost);
        }

        let coroutine = pin!(coroutine);
        let output = self.pump(coroutine).map_err(ImapClientError::from);
        self.lost = output
            .as_ref()
            .is_err_and(ImapClientError::is_connection_lost);
        output
    }

    fn handle(&self) -> Handle {
        self.handle
    }
}

impl fmt::Debug for ImapClientStd {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapClientStd")
            .field("handle", &self.handle)
            .field("pre_authenticated", &self.pre_authenticated)
            .finish_non_exhaustive()
    }
}

/// Options of [`ImapClientStd::mailbox_watch`].
#[derive(Clone, Debug)]
pub struct ImapMailboxWatchStreamOptions {
    /// The state a previous watch of the same mailbox ended with, from
    /// [`ImapMailboxWatchStream::into_state`], to resume from instead
    /// of taking a new baseline.
    pub resume_from: Option<ImapMailboxWatchState>,
    /// How long the worker may sit in a read or a sleep before it looks
    /// at the shutdown flag again.
    ///
    /// It is also the worst case for [`ImapMailboxWatchStream::close`]
    /// against a silent server. A caller that wants a prompt Ctrl+C picks
    /// a second or less and pays a wakeup per interval; the default of
    /// five seconds suits a long-running watch nobody is waiting on.
    pub shutdown_poll: Duration,
    /// How long an IDLE is held before it is re-issued, `None` taking
    /// io-imap's own default. Ignored when `poll` selects the polling
    /// watch, which holds no IDLE.
    pub idle_timeout: Option<Duration>,
    /// Re-read the mailbox on this interval instead of holding IDLE.
    ///
    /// `None`, the default, holds IDLE and lets the server speak first,
    /// which is what a server offering it deserves. A value picks the
    /// polling watch and sets how long it waits between two re-reads,
    /// for a server whose IDLE cannot be trusted.
    pub poll: Option<Duration>,
}

impl Default for ImapMailboxWatchStreamOptions {
    fn default() -> Self {
        Self {
            resume_from: None,
            shutdown_poll: Duration::from_secs(5),
            idle_timeout: None,
            poll: None,
        }
    }
}

/// Background-worker watch stream; drop or [`Self::close`] to wind down.
pub struct ImapMailboxWatchStream {
    rx: Option<Receiver<Result<ImapMailboxWatchEvent, ImapClientError>>>,
    handle: Option<JoinHandle<Option<ImapMailboxWatchState>>>,
    shutdown: Arc<AtomicBool>,
    opened_rx: Receiver<()>,
    opened: AtomicBool,
}

impl ImapMailboxWatchStream {
    /// Whether the worker opened the mailbox, its EXAMINE having succeeded.
    pub fn opened(&self) -> bool {
        self.wait_opened(Duration::ZERO).is_ok()
    }

    /// Waits up to `timeout` for the worker to open the mailbox.
    ///
    /// `Disconnected` tells a worker that ended unopened, its error
    /// waiting on the stream.
    pub fn wait_opened(&self, timeout: Duration) -> Result<(), RecvTimeoutError> {
        if self.opened.load(Ordering::SeqCst) {
            return Ok(());
        }

        self.opened_rx.recv_timeout(timeout)?;
        self.opened.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Non-blocking probe for the next event.
    pub fn try_recv(&self) -> Result<Result<ImapMailboxWatchEvent, ImapClientError>, TryRecvError> {
        match &self.rx {
            Some(rx) => rx.try_recv(),
            None => Err(TryRecvError::Disconnected),
        }
    }

    /// Waits up to `timeout` for the next event.
    pub fn recv_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Result<ImapMailboxWatchEvent, ImapClientError>, RecvTimeoutError> {
        match &self.rx {
            Some(rx) => rx.recv_timeout(timeout),
            None => Err(RecvTimeoutError::Disconnected),
        }
    }

    /// Signals shutdown and joins the worker.
    pub fn close(self) -> Result<(), ImapClientError> {
        self.into_state()?;
        Ok(())
    }

    /// Signals shutdown, joins the worker and returns what the watch
    /// knew of its mailbox, `None` when it ended before its baseline.
    ///
    /// Called once the stream has yielded its error, it gives the state
    /// to resume from on a new connection, through
    /// [`ImapMailboxWatchStreamOptions::resume_from`].
    pub fn into_state(mut self) -> Result<Option<ImapMailboxWatchState>, ImapClientError> {
        match self.stop() {
            Some(Ok(state)) => Ok(state),
            Some(Err(_)) => Err(io::Error::other("IMAP watch worker panicked").into()),
            None => Ok(None),
        }
    }

    /// Winds the worker down and joins it, once.
    ///
    /// The receiver is dropped before the join, so a worker blocked on a
    /// full channel fails its send and returns.
    fn stop(&mut self) -> Option<thread::Result<Option<ImapMailboxWatchState>>> {
        self.shutdown.store(true, Ordering::SeqCst);
        self.rx.take();
        self.handle.take().map(JoinHandle::join)
    }
}

impl Iterator for ImapMailboxWatchStream {
    type Item = Result<ImapMailboxWatchEvent, ImapClientError>;

    fn next(&mut self) -> Option<Self::Item> {
        self.rx.as_ref()?.recv().ok()
    }
}

impl Drop for ImapMailboxWatchStream {
    fn drop(&mut self) {
        self.stop();
    }
}

/// The caller's storage a streamed command moves message bodies to or
/// from.
///
/// Each method answers one request of the streaming coroutines; what a
/// storage has no use for fails as unsupported.
trait BodyHost {
    /// A message body begins, for the message `uid`.
    fn start(&mut self, uid: u32) -> io::Result<()> {
        let _ = uid;
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Octets of the current message body.
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        let _ = bytes;
        Err(io::ErrorKind::Unsupported.into())
    }

    /// The current message body ended.
    fn end(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Reads the next octets of the message to append into `buf`.
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let _ = buf;
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// One body, into one sink.
struct BodySink<W>(W);

impl<W: Write> BodyHost for BodySink<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.0.write_all(bytes)
    }
}

/// Several bodies, each into the sink `open` gives and `done` commits.
struct BodySinks<S, O, D> {
    open: O,
    done: D,
    current: Option<(u32, S)>,
}

impl<S, O, D> BodyHost for BodySinks<S, O, D>
where
    S: Write,
    O: FnMut(u32) -> io::Result<S>,
    D: FnMut(u32, S) -> io::Result<()>,
{
    fn start(&mut self, uid: u32) -> io::Result<()> {
        self.current = Some((uid, (self.open)(uid)?));
        Ok(())
    }

    fn write(&mut self, bytes: &[u8]) -> io::Result<()> {
        match &mut self.current {
            Some((_, sink)) => sink.write_all(bytes),
            None => Err(io::Error::other("message body outside a message")),
        }
    }

    fn end(&mut self) -> io::Result<()> {
        match self.current.take() {
            Some((uid, sink)) => (self.done)(uid, sink),
            None => Err(io::Error::other("message end outside a message")),
        }
    }
}

/// One message to append, read from a source.
struct BodySource<R>(R);

impl<R: Read> BodyHost for BodySource<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

/// Reads `handle` for the mailbox watch, `timeout` at most, waking up
/// every `poll` to look at the `shutdown` flag.
///
/// A raised flag interrupts the read, which ends the watch; only the
/// timeout the coroutine asked for times it out, so that an IDLE is not
/// refreshed at every wakeup.
fn watch_read(
    host: &mut NetHost,
    handle: Handle,
    spare: &mut [u8],
    timeout: Option<Duration>,
    poll: Duration,
    shutdown: &AtomicBool,
) -> Result<usize, NetError> {
    let deadline = timeout.and_then(|timeout| Instant::now().checked_add(timeout));

    loop {
        if shutdown.load(Ordering::SeqCst) {
            return Err(NetError::Interrupted);
        }

        let step = match deadline {
            Some(deadline) => match deadline.checked_duration_since(Instant::now()) {
                Some(left) if !left.is_zero() => left.min(poll),
                _ => return Err(NetError::TimedOut),
            },
            None => poll,
        };

        match host.read(handle, spare, Some(step)) {
            Err(NetError::TimedOut) => continue,
            read => return read,
        }
    }
}

/// Sleeps `duration` for a polling mailbox watch, in `poll` steps; a
/// raised `shutdown` flag interrupts it.
fn watch_sleep(
    duration: Duration,
    poll: Duration,
    shutdown: &AtomicBool,
) -> Result<(), TimeInterrupted> {
    let mut left = duration;

    while !left.is_zero() {
        if shutdown.load(Ordering::SeqCst) {
            return Err(TimeInterrupted);
        }

        let step = left.min(poll.max(WATCH_MIN_POLL));
        thread::sleep(step);
        left -= step;
    }

    Ok(())
}

/// Moves exactly `len` octets of `handle` into the current body, through
/// `copy`, each read waiting the host's read timeout at most; the stream
/// ending first is [`NetError::Eof`].
fn body_from_stream(
    host: &mut NetHost,
    handle: Handle,
    len: u32,
    copy: &mut [u8],
    body: &mut dyn BodyHost,
) -> Result<(), BodyError> {
    let mut left = len as usize;

    while left > 0 {
        let want = left.min(copy.len());
        let n = host
            .read(handle, &mut copy[..want], None)
            .map_err(BodyError::Net)?;

        if n == 0 {
            return Err(BodyError::Net(NetError::Eof));
        }

        body.write(&copy[..n]).map_err(BodyError::Io)?;
        left -= n;
    }

    Ok(())
}

/// Moves exactly `len` octets of the message to append to `handle`,
/// through `copy`; the source ending first is [`NetError::Eof`].
fn body_to_stream(
    host: &mut NetHost,
    handle: Handle,
    len: u32,
    copy: &mut [u8],
    body: &mut dyn BodyHost,
) -> Result<(), BodyError> {
    let mut left = len as usize;

    while left > 0 {
        let want = left.min(copy.len());

        let n = match body.read(&mut copy[..want]) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(BodyError::Io(err)),
        };

        if n == 0 {
            return Err(BodyError::Net(NetError::Eof));
        }

        host.write(handle, &copy[..n]).map_err(BodyError::Net)?;
        left -= n;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use core::{num::NonZeroU32, sync::atomic::AtomicBool, time::Duration};

    use std::{
        io,
        sync::{Arc, mpsc},
        thread,
    };

    use imap_codec::imap_types::mailbox::Mailbox;
    use pimalaya_stream::{net::NetHost, proxy::Proxy, tls::Tls};

    use crate::{
        client::{HANDLE, error::ImapClientError, std::*},
        watch::ImapMailboxWatchEvent,
    };

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn append_stream_over_u32_fails_before_writing() {
        let host = NetHost::new(Tls::default(), Proxy::None);
        let mut client = ImapClientStd::with_host(host, HANDLE);
        let len = u32::MAX as usize + 101;

        let err = client
            .append_stream(Mailbox::Inbox, io::empty(), len, Default::default())
            .unwrap_err();

        assert!(matches!(err, ImapClientError::MessageTooLong(n) if n == len));
    }

    #[test]
    fn closing_a_watch_stream_nobody_drains_returns() {
        let (tx, rx) = mpsc::sync_channel(1);
        let handle = thread::spawn(move || {
            for _ in 0..3 {
                let uid = NonZeroU32::MIN;
                let event = ImapMailboxWatchEvent::EnvelopeRemoved { uid };

                if tx.send(Ok(event)).is_err() {
                    break;
                }
            }

            None
        });
        let stream = ImapMailboxWatchStream {
            rx: Some(rx),
            handle: Some(handle),
            shutdown: Arc::new(AtomicBool::new(false)),
            opened_rx: mpsc::sync_channel(1).1,
            opened: AtomicBool::new(false),
        };

        let (closed_tx, closed_rx) = mpsc::channel();
        thread::spawn(move || {
            stream.close().ok();
            closed_tx.send(()).ok();
        });

        let closed = closed_rx.recv_timeout(Duration::from_secs(2));
        assert!(closed.is_ok(), "close is still waiting for the worker");
    }
}
