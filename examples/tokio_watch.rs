//! # Tokio mailbox watch
//!
//! Tokio host for the mailbox watch, ended by a [`tokio::select!`] race
//! instead of a polled flag.
//!
//! [`imap_mailbox_watch`] asks requests beyond the
//! [`Imap`](io_imap::coroutine::Imap) vocabulary (the clock, its events,
//! its opening): how events reach the application and how the watch winds
//! down are the consumer's decisions, not the crate's. This file makes
//! one set of them, pumping by hand over a vocabulary of its own so that
//! one host loop answers the whole program: the session opening, the
//! watch, and the DONE ending its IDLE, chained in one `async` block.
//!
//! The watch owns no stop flag: the host ends it by interrupting the
//! pending read. A blocking read cannot be cancelled, so a blocking host
//! wakes up now and then to look at a flag. Here `AsyncReadExt::read` is
//! cancel-safe, so the read and the shutdown signal simply race in a
//! select!. No thread, no polling, and the signal is observed the moment
//! it is sent. The
//! read losing the race is answered [`NetError::Interrupted`]: a watch
//! waiting in IDLE returns it still running, and the program sends DONE
//! to leave the connection reusable. A signal arriving in the middle of a
//! command fails the watch instead, the connection to drop.
//!
//! The IDLE refresh that keeps middle-boxes from dropping a quiet
//! connection is the coroutine's: it asks the host's clock
//! ([`TimeNow`]) and reads with a timeout, which tokio's timer answers.
//!
//! The signal is a [`tokio::sync::watch`] channel because tokio-util is
//! not a dev-dependency of io-imap; a `CancellationToken` drops in
//! unchanged, and so does any other awaitable an application already
//! has.
//!
//! Run with: `HOST=imap.example.org LOGIN=alice PASSWORD=secret cargo run --example tokio_watch`
//!
//! Ctrl-C winds the watcher down.

use std::{env, error::Error, io, pin::pin, sync::Arc, time::Duration};

use io_free::{
    buffer::*,
    io::*,
    net::{connect::*, tls::*, *},
    pump::*,
    random::*,
    time::*,
    vocab,
};
use io_imap::{
    coroutine::ImapTagNext, rfc2177::idle::imap_idle_done, session::*, tag::ImapTags,
    types::mailbox::Mailbox, watch::*,
};
use io_sasl::rfc4616::plain::SaslPlainCreds;
use rustls::{ClientConfig, pki_types::ServerName};
use rustls_platform_verifier::ConfigVerifierExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    select, signal,
    sync::watch,
    time::{self, Instant},
};
use tokio_rustls::TlsConnector;

vocab! {
    App, AppYield, AppOutput {
        Read(NetRead),
        Write(NetWrite),
        Connect(NetConnect),
        TlsUpgrade(NetTlsUpgrade),
        Tag(ImapTagNext),
        Random(RandomBytes),
        Now(TimeNow),
        Sleep(TimeSleep),
        Emit(ImapMailboxWatchEmit),
        Open(ImapMailboxWatchOpen),
    }
}

/// Read buffer, sized for line-oriented protocol traffic; it grows when
/// a response does not fit.
const READ_BUFFER_SIZE: usize = 16 * 1024;
const READ_BUFFER_LIMIT: usize = 4 * 1024 * 1024;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let host = env::var("HOST")?;
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|port| port.parse().ok())
        .unwrap_or(993);
    let mailbox = env::var("MAILBOX").unwrap_or_else(|_| String::from("INBOX"));
    let mailbox = Mailbox::try_from(mailbox)?;

    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();

    let config = ClientConfig::with_platform_verifier()?;

    let sasl = SaslPlainCreds {
        authzid: None,
        authcid: env::var("LOGIN")?,
        passwd: env::var("PASSWORD")?.into(),
    };

    let (shutdown_tx, mut shutdown) = watch::channel(false);

    tokio::spawn(async move {
        signal::ctrl_c().await.ok();
        shutdown_tx.send(true).ok();
    });

    let transport = ImapSessionTransport::Tls { host, port };
    let io = Io::<App>::new();
    let program = pin!(async {
        let opts = ImapSessionOpenOptions::default();
        let (handle, data) = imap_session_open(io, &transport, Some(sasl), opts).await?;

        let mut state = None;
        let opts = ImapMailboxWatchOptions::default();
        let watch = imap_mailbox_watch(io, handle, &data.capability, mailbox, &mut state, opts);

        if let Some(idling) = watch.await? {
            imap_idle_done(io, handle, idling).await?;
        }

        Ok::<_, Box<dyn Error>>(state)
    });

    let mut buffer = ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT);
    let mut pump = Pump::<App, _, _>::new(program, &mut buffer);
    let mut tags = ImapTags::default();
    let mut stream = None;
    let mut stopping = false;
    let start = Instant::now();

    let missing = || String::from("IMAP session yielded I/O before connecting");

    let output = loop {
        let (request, mut answer) = match pump.resume() {
            PumpState::Yielded { request, answer } => (request, answer),
            PumpState::Complete(output) => break output,
        };

        match request {
            AppYield::Connect(NetConnectTo {
                endpoint: NetEndpoint::Tls { host, port, alpn },
                ..
            }) => {
                let mut config = config.clone();
                config.alpn_protocols = alpn.into_iter().map(String::into_bytes).collect();
                let connector = TlsConnector::from(Arc::new(config));
                let name = ServerName::try_from(host.clone())?;
                let sock = TcpStream::connect((host.as_str(), port)).await?;
                stream = Some(connector.connect(name, sock).await?);
                answer.reply(AppOutput::Connect(Ok(Handle(0))));
            }
            AppYield::Connect(_) => answer.fail::<NetConnect>(implicit_tls_only()),
            AppYield::TlsUpgrade(_) => answer.fail::<NetTlsUpgrade>(implicit_tls_only()),
            AppYield::Tag(()) => answer.reply(AppOutput::Tag(tags.generate())),
            AppYield::Random(len) => answer.reply(AppOutput::Random(random_bytes(len))),
            AppYield::Read(NetReadParams { handle, timeout }) => {
                let stream = stream.as_mut().ok_or_else(missing)?;
                let read = stream.read(answer.spare(handle)?);

                let read = select! {
                    read = read_within(read, timeout) => read,
                    _ = shutdown.changed(), if !stopping => {
                        stopping = true;
                        Err(NetError::Interrupted)
                    }
                };

                match read {
                    Ok(n) => answer.filled(handle, n),
                    Err(err) => answer.fail::<NetRead>(err),
                }
            }
            AppYield::Write(NetWriteParams { bytes, .. }) => {
                let stream = stream.as_mut().ok_or_else(missing)?;

                stream.write_all(&bytes).await?;
                stream.flush().await?;

                answer.reply(AppOutput::Write(Ok(())));
            }
            AppYield::Now(()) => answer.reply(AppOutput::Now(start.elapsed())),
            AppYield::Sleep(duration) => {
                let slept = select! {
                    () = time::sleep(duration) => Ok(()),
                    _ = shutdown.changed(), if !stopping => {
                        stopping = true;
                        Err(TimeInterrupted)
                    }
                };

                answer.reply(AppOutput::Sleep(slept));
            }
            AppYield::Emit(event) => {
                println!("{event:?}");
                answer.reply(AppOutput::Emit(()));
            }
            AppYield::Open(()) => {
                println!("watching, Ctrl-C to stop");
                answer.reply(AppOutput::Open(()));
            }
        }
    };

    let known = output?.map_or(0, |state| state.flags.len());
    println!("watcher wound down, {known} messages known");

    Ok(())
}

/// Awaits a socket read, `timeout` at most: past it, the read is
/// answered [`NetError::TimedOut`], which is how the coroutine refreshes
/// its IDLE.
async fn read_within(
    read: impl Future<Output = io::Result<usize>>,
    timeout: Option<Duration>,
) -> Result<usize, NetError> {
    let read = match timeout {
        Some(timeout) => match time::timeout(timeout, read).await {
            Ok(read) => read,
            Err(_) => return Err(NetError::TimedOut),
        },
        None => read.await,
    };

    read.map_err(NetError::failed)
}

/// The failure of a transport this example does not open: it answers
/// the implicit TLS of an `imaps://` session only.
fn implicit_tls_only() -> NetError {
    NetError::failed(io::Error::other("only implicit TLS is answered here"))
}

/// Draws `len` bytes from the secure source of the TLS provider, for a
/// SCRAM client nonce left empty.
fn random_bytes(len: usize) -> Result<Vec<u8>, RandomError> {
    let mut bytes = vec![0; len];
    let random = rustls::crypto::ring::default_provider().secure_random;
    random
        .fill(&mut bytes)
        .map_err(|_| RandomError::Unavailable)?;
    Ok(bytes)
}
