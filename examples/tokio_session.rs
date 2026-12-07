//! # Tokio session
//!
//! Full tokio session: answer every request of [`imap_session_open`]
//! with tokio sockets and tokio-rustls, then implement
//! [`ImapClientAsync`] over the same socket so the forty-odd commands
//! come with it.
//!
//! This is the "any other runtime" case. No pimalaya-stream host is
//! involved: the runtime, the sockets, the TLS stack, the read buffer and
//! the tags belong to the consumer. What stays in io-imap is the protocol
//! thinking, and the coroutine hands it over as a checklist: which socket
//! the URL scheme implies, that the greeting precedes STARTTLS, that
//! CAPABILITY is re-issued after the upgrade, that a PREAUTH greeting
//! skips authentication, and whether the RFC 4959 initial response may
//! ride along. The loops below answer requests, they decide nothing.
//!
//! Run with: `URL=imaps://imap.example.org LOGIN=alice PASSWORD=secret cargo run --example tokio_session`
//!
//! `imap://` opens plain TCP, `imaps://` implicit TLS and `unix://` a
//! local socket. Setting `STARTTLS=1` on an `imap://` URL takes the
//! upgrade path. Omitting the credentials stops after the greeting,
//! which is what a pre-authenticated socket proxy wants.

use std::{env, error::Error, io, pin::pin, sync::Arc};

use io_free::{buffer::*, net::*, pump::*};
use io_imap::{
    client::{HANDLE, IO, ImapClientAsync, error::ImapClientError},
    coroutine::*,
    session::*,
    types::{
        core::TagGenerator,
        mailbox::{ListMailbox, Mailbox},
        response::Capability,
    },
};
use io_sasl::{mechanism::Sasl, rfc4616::plain::SaslPlainCreds};
use rustls::{ClientConfig, pki_types::ServerName};
use rustls_platform_verifier::ConfigVerifierExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UnixStream},
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use url::Url;

/// Read buffer, sized for line-oriented protocol traffic; it grows when
/// a response does not fit.
const READ_BUFFER_SIZE: usize = 16 * 1024;
const READ_BUFFER_LIMIT: usize = 4 * 1024 * 1024;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let url = Url::parse(&env::var("URL")?)?;
    let starttls = env::var("STARTTLS").is_ok();

    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();

    let config = ClientConfig::with_platform_verifier()?;

    let sasl = env::var("LOGIN")
        .ok()
        .zip(env::var("PASSWORD").ok())
        .map(|(authcid, passwd)| SaslPlainCreds {
            authzid: None,
            authcid,
            passwd: passwd.into(),
        });

    let opts = ImapSessionOpenOptions {
        starttls,
        ..Default::default()
    };

    let (mut client, capability) = ImapClientTokio::connect(&url, &config, sasl, opts).await?;

    for capability in &capability {
        println!("{capability:?}");
    }

    let reference = Mailbox::try_from(String::new())?;
    let pattern = ListMailbox::try_from("*")?;

    let listing = tokio::spawn(async move { client.list(reference, pattern).await }).await??;

    for (mailbox, _delimiter, _attributes) in listing.data {
        println!("{mailbox:?}");
    }

    Ok(())
}

/// A tokio IMAP client: a socket, its read buffer and the tags of its
/// commands, nothing else. Every command comes from [`ImapClientAsync`].
struct ImapClientTokio {
    stream: TokioStream,
    buffer: ReadBuffer,
    tags: TagGenerator,
}

impl ImapClientTokio {
    /// Opens an authenticated session at `url` by answering the
    /// coroutine's requests with tokio sockets.
    ///
    /// The connect and upgrade requests are the whole difference with a
    /// command pump. Ordering is the coroutine's business, so a caller
    /// that gets it wrong is never asked for the next step. A connect
    /// always comes before any read, write or upgrade.
    async fn connect(
        url: &Url,
        config: &ClientConfig,
        sasl: Option<impl Into<Sasl>>,
        opts: ImapSessionOpenOptions,
    ) -> Result<(Self, Vec<Capability<'static>>), Box<dyn Error>> {
        let transport = ImapSessionTransport::from_url(url)?;
        let open = pin!(imap_session_open(IO, &transport, sasl, opts));
        let mut buffer = ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT);
        let mut pump = Pump::<Imap, _, _>::new(open, &mut buffer);
        let mut tags = TagGenerator::new();
        let mut stream: Option<TokioStream> = None;

        let missing = || String::from("IMAP session yielded I/O before connecting");

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request,
                    mut answer,
                } => match request {
                    ImapYield::Net(NetYield::Connect(NetConnectTo {
                        endpoint: NetEndpoint::Tcp { host, port },
                        ..
                    })) => {
                        let sock = TcpStream::connect((host.as_str(), port)).await?;
                        stream = Some(TokioStream::Tcp(sock));
                        answer.reply(ImapOutput::Net(NetOutput::Connect(Ok(HANDLE))));
                    }
                    ImapYield::Net(NetYield::Connect(NetConnectTo {
                        endpoint: NetEndpoint::Tls { host, port, alpn },
                        ..
                    })) => {
                        let connector = connector(config, alpn);
                        let name = ServerName::try_from(host.clone())?;
                        let sock = TcpStream::connect((host.as_str(), port)).await?;
                        let tls = connector.connect(name, sock).await?;
                        stream = Some(TokioStream::Tls(Box::new(tls)));
                        answer.reply(ImapOutput::Net(NetOutput::Connect(Ok(HANDLE))));
                    }
                    ImapYield::Net(NetYield::Connect(NetConnectTo {
                        endpoint: NetEndpoint::Unix(path),
                        ..
                    })) => {
                        let sock = UnixStream::connect(path).await?;
                        stream = Some(TokioStream::Unix(sock));
                        answer.reply(ImapOutput::Net(NetOutput::Connect(Ok(HANDLE))));
                    }
                    ImapYield::Net(NetYield::TlsUpgrade((_, host, alpn))) => {
                        let connector = connector(config, alpn);
                        let plain = stream.take().ok_or_else(missing)?;
                        stream = Some(plain.upgrade_tls(&connector, host).await?);
                        answer.reply(ImapOutput::Net(NetOutput::TlsUpgrade(Ok(()))));
                    }
                    ImapYield::Tag(()) => answer.reply(ImapOutput::Tag(tags.generate())),
                    ImapYield::Net(NetYield::Read((handle, _))) => {
                        let stream = stream.as_mut().ok_or_else(missing)?;
                        let n = stream.read(answer.spare(handle)?).await?;
                        answer.filled(handle, n);
                    }
                    ImapYield::Net(NetYield::Write((_, bytes))) => {
                        let stream = stream.as_mut().ok_or_else(missing)?;

                        stream.write_all(&bytes).await?;

                        answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
                    }
                    ImapYield::Net(NetYield::Close(_)) => {
                        stream = None;
                        answer.reply(ImapOutput::Net(NetOutput::Close(Ok(()))));
                    }
                },
                PumpState::Complete(output) => break output,
            }
        };

        let (_, data) = output?;
        let stream = stream.ok_or_else(missing)?;
        let client = Self {
            stream,
            buffer,
            tags,
        };

        Ok((client, data.capability))
    }
}

impl ImapClientAsync for ImapClientTokio {
    /// Kept as `impl Future + Send` rather than an `async fn`: a trait
    /// `async fn` cannot state that its future is Send, and that bound is
    /// what lets any command move onto a spawned task, as `main` does.
    #[allow(clippy::manual_async_fn)]
    fn run<F, T, E>(
        &mut self,
        coroutine: F,
    ) -> impl Future<Output = Result<T, ImapClientError>> + Send
    where
        F: Future<Output = Result<T, E>> + Send,
        T: Send,
        E: Send,
        ImapClientError: From<E>,
    {
        async move {
            let coroutine = pin!(coroutine);
            let mut pump = Pump::<Imap, F, _>::new(coroutine, &mut self.buffer);

            let output = loop {
                match pump.resume() {
                    PumpState::Yielded {
                        request,
                        mut answer,
                    } => match request {
                        ImapYield::Tag(()) => answer.reply(ImapOutput::Tag(self.tags.generate())),
                        ImapYield::Net(NetYield::Read((handle, _))) => {
                            let spare = match answer.spare(handle) {
                                Ok(spare) => spare,
                                Err(err) => {
                                    answer.fail::<NetRead>(err.into());
                                    continue;
                                }
                            };

                            match self.stream.read(spare).await {
                                Ok(n) => answer.filled(handle, n),
                                Err(err) => answer.fail::<NetRead>(NetError::failed(err)),
                            }
                        }
                        ImapYield::Net(NetYield::Write((_, bytes))) => {
                            let written = self.stream.write_all(&bytes).await;
                            answer.reply(ImapOutput::Net(NetOutput::Write(
                                written.map_err(NetError::failed),
                            )));
                        }
                        ImapYield::Net(NetYield::Connect(_)) => {
                            answer.fail::<NetConnect>(other_transport())
                        }
                        ImapYield::Net(NetYield::TlsUpgrade(_)) => {
                            answer.fail::<NetTlsUpgrade>(other_transport())
                        }
                        ImapYield::Net(NetYield::Close(_)) => {
                            answer.fail::<NetClose>(other_transport())
                        }
                    },
                    PumpState::Complete(output) => break output,
                }
            };

            Ok(output?)
        }
    }
}

/// The sockets [`imap_session_open`] can ask for, plus the TLS session a
/// STARTTLS upgrade swaps in.
enum TokioStream {
    /// Plain TCP, from an `imap://` URL.
    Tcp(TcpStream),
    /// TLS, either from an `imaps://` URL or from a STARTTLS upgrade.
    ///
    /// Boxed because a rustls session is far bigger than a bare socket,
    /// and an enum is as wide as its widest variant.
    Tls(Box<TlsStream<TcpStream>>),
    /// A local unix socket, from a `unix://` URL.
    Unix(UnixStream),
}

impl TokioStream {
    /// Reads whatever the socket has.
    async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(stream) => stream.read(buf).await,
            Self::Tls(stream) => stream.read(buf).await,
            Self::Unix(stream) => stream.read(buf).await,
        }
    }

    /// Writes a whole piece, then flushes it; a short write would
    /// desynchronise the exchange, and TLS bytes left in the session
    /// would keep the response read next from ever coming.
    async fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        match self {
            Self::Tcp(stream) => stream.write_all(bytes).await,
            Self::Tls(stream) => {
                stream.write_all(bytes).await?;
                stream.flush().await
            }
            Self::Unix(stream) => stream.write_all(bytes).await,
        }
    }

    /// Consumes the plaintext socket and hands it to rustls, the
    /// STARTTLS half the coroutine cannot perform itself, verifying the
    /// certificate against `host`, the one the session asked.
    ///
    /// The STARTTLS exchange already came back clean: the coroutine
    /// refuses the upgrade itself when the server appended bytes to its
    /// tagged response, so injected commands cannot ride into the TLS
    /// session.
    async fn upgrade_tls(
        self,
        connector: &TlsConnector,
        host: String,
    ) -> Result<Self, Box<dyn Error>> {
        let Self::Tcp(sock) = self else {
            let err = String::from("IMAP STARTTLS upgrade on an already-encrypted transport");
            return Err(err.into());
        };

        let name = ServerName::try_from(host)?;
        let tls = connector.connect(name, sock).await?;

        Ok(Self::Tls(Box::new(tls)))
    }
}

/// A TLS connector offering the ALPN protocols the session asked, none
/// skipping ALPN.
fn connector(config: &ClientConfig, alpn: Vec<String>) -> TlsConnector {
    let mut config = config.clone();
    config.alpn_protocols = alpn.into_iter().map(String::into_bytes).collect();
    TlsConnector::from(Arc::new(config))
}

/// A connected client answering a request for another transport.
fn other_transport() -> NetError {
    NetError::failed(io::Error::other("IMAP command asked for another transport"))
}
