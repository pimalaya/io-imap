//! # Tokio session
//!
//! An `app_async!` catalogue on tokio: a net module of its own answering
//! every network request with tokio sockets and tokio-rustls, a random
//! module of its own drawing from rustls' secure source, io-imap's tag
//! module, and the commands of `ImapRunAsync` run on it, one of them on a
//! spawned task.
//!
//! This is the "any other runtime" case: the runtime, the sockets and the
//! TLS stack belong to the application's module; the protocol thinking
//! stays in io-imap's coroutines. The module answers requests, it decides
//! nothing: which socket the URL scheme implies, that the greeting
//! precedes STARTTLS, that CAPABILITY is re-issued after the upgrade and
//! whether the initial response rides along are the session's. Unlike
//! io-free-hosts' net module, it knows no proxy.
//!
//! Run with: `URL=imaps://imap.example.org LOGIN=alice PASSWORD=secret cargo run --example tokio_session`
//!
//! `imap://` opens plain TCP, `imaps://` implicit TLS and `unix://` a
//! local socket. Setting `STARTTLS=1` on an `imap://` URL takes the
//! upgrade path. Omitting the credentials stops after the greeting,
//! which is what a pre-authenticated socket proxy wants.

use std::{env, error::Error};

use io_imap::{
    client::ImapRunAsync,
    session::{ImapSessionOpenOptions, ImapSessionTransport},
    types::mailbox::{ListMailbox, Mailbox},
};
use io_sasl::{mechanism::Sasl, rfc4616::plain::SaslPlainCreds};
use url::Url;

/// The net module: tokio sockets, one per handle.
mod net {
    use std::{io, sync::Arc};

    use io_free::{
        app::{self, ServeAsync},
        buffer::HostBuffers,
        net::{
            Handle, Net, NetClose, NetError, NetIo, NetRead, NetWrite, NetYield,
            connect::{NetConnect, NetConnectTo, NetEndpoint},
            tls::NetTlsUpgrade,
        },
        pump::Answer,
        slot,
        vocab::Yields,
    };
    use rustls::{ClientConfig, pki_types::ServerName};
    use rustls_platform_verifier::ConfigVerifierExt;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpStream, UnixStream},
        time,
    };
    use tokio_rustls::{TlsConnector, client::TlsStream};

    /// The TLS settings and the open streams, by handle.
    pub struct NetTokio {
        config: ClientConfig,
        streams: Vec<Option<TokioStream>>,
    }

    impl app::Module<'_> for NetTokio {
        type Vocab = Net;
        type View = ();

        fn new((): ()) -> Self {
            rustls::crypto::ring::default_provider()
                .install_default()
                .ok();

            Self {
                config: ClientConfig::with_platform_verifier().expect("platform verifier"),
                streams: Vec::new(),
            }
        }
    }

    impl<V: NetIo> ServeAsync<Net, V> for NetTokio {
        async fn serve<B: HostBuffers>(&mut self, ask: NetYield, mut answer: Answer<'_, V, B>) {
            match ask {
                NetYield::Connect(to) => {
                    let opened = self.connect(to).await;
                    answer.reply(<V as Yields<NetConnect>>::reply(opened));
                }
                NetYield::TlsUpgrade(params) => {
                    let upgraded = self.upgrade(params.handle, params.host, params.alpn).await;
                    answer.reply(<V as Yields<NetTlsUpgrade>>::reply(upgraded));
                }
                NetYield::Read(params) => {
                    let handle = params.handle;

                    let Some(Some(stream)) = self.streams.get_mut(handle.0 as usize) else {
                        return answer.fail::<NetRead>(NetError::failed(closed()));
                    };

                    let spare = match answer.spare(handle) {
                        Ok(spare) => spare,
                        Err(err) => return answer.fail::<NetRead>(err.into()),
                    };

                    let read = match params.timeout {
                        Some(timeout) => match time::timeout(timeout, stream.read(spare)).await {
                            Ok(read) => read.map_err(NetError::failed),
                            Err(_) => Err(NetError::TimedOut),
                        },
                        None => stream.read(spare).await.map_err(NetError::failed),
                    };

                    match read {
                        Ok(n) => answer.filled(handle, n),
                        Err(err) => answer.fail::<NetRead>(err),
                    }
                }
                NetYield::Write(params) => {
                    let written = match self.streams.get_mut(params.handle.0 as usize) {
                        Some(Some(stream)) => stream.write_all(&params.bytes).await,
                        _ => Err(closed()),
                    };

                    let written = written.map_err(NetError::failed);
                    answer.reply(<V as Yields<NetWrite>>::reply(written));
                }
                NetYield::Close(handle) => {
                    if let Some(stream) = self.streams.get_mut(handle.0 as usize) {
                        stream.take();
                    }

                    answer.buffers().remove(handle);
                    answer.reply(<V as Yields<NetClose>>::reply(Ok(())));
                }
                _ => unreachable!("an IMAP session asks no other stream request"),
            }
        }
    }

    impl NetTokio {
        /// Opens the stream `to` names, as its handle.
        async fn connect(&mut self, to: NetConnectTo) -> Result<Handle, NetError> {
            let stream = match to.endpoint {
                NetEndpoint::Tcp { host, port } => {
                    let sock = TcpStream::connect((host.as_str(), port)).await;
                    TokioStream::Tcp(sock.map_err(NetError::failed)?)
                }
                NetEndpoint::Tls { host, port, alpn } => {
                    let sock = TcpStream::connect((host.as_str(), port)).await;
                    let sock = sock.map_err(NetError::failed)?;
                    let name = ServerName::try_from(host).map_err(NetError::failed)?;
                    let tls = self.connector(alpn).connect(name, sock).await;
                    TokioStream::Tls(Box::new(tls.map_err(NetError::failed)?))
                }
                NetEndpoint::Unix(path) => {
                    let sock = UnixStream::connect(path).await;
                    TokioStream::Unix(sock.map_err(NetError::failed)?)
                }
            };

            self.streams.push(Some(stream));
            Ok(Handle(self.streams.len() as u32 - 1))
        }

        /// Hands the plaintext socket of `handle` to rustls, verifying the
        /// certificate against `host`.
        async fn upgrade(
            &mut self,
            handle: Handle,
            host: String,
            alpn: Vec<String>,
        ) -> Result<(), NetError> {
            let slot = self.streams.get_mut(handle.0 as usize);
            let Some(Some(TokioStream::Tcp(_))) = slot.as_deref() else {
                return Err(NetError::failed(io::Error::other("no plaintext stream")));
            };

            let connector = self.connector(alpn);
            let slot = &mut self.streams[handle.0 as usize];
            let Some(TokioStream::Tcp(sock)) = slot.take() else {
                unreachable!("checked above");
            };

            let name = ServerName::try_from(host).map_err(NetError::failed)?;
            let tls = connector.connect(name, sock).await;
            *slot = Some(TokioStream::Tls(Box::new(tls.map_err(NetError::failed)?)));
            Ok(())
        }

        /// A connector offering the ALPN protocols the session asked.
        fn connector(&self, alpn: Vec<String>) -> TlsConnector {
            let mut config = self.config.clone();
            config.alpn_protocols = alpn.into_iter().map(String::into_bytes).collect();
            TlsConnector::from(Arc::new(config))
        }
    }

    /// The sockets a session asks for.
    enum TokioStream {
        Tcp(TcpStream),
        Tls(Box<TlsStream<TcpStream>>),
        Unix(UnixStream),
    }

    impl TokioStream {
        async fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self {
                Self::Tcp(stream) => stream.read(buf).await,
                Self::Tls(stream) => stream.read(buf).await,
                Self::Unix(stream) => stream.read(buf).await,
            }
        }

        /// Writes and flushes, so no TLS record stays in the session.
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
    }

    fn closed() -> io::Error {
        io::Error::from(io::ErrorKind::NotConnected)
    }

    pub type Module<'a> = NetTokio;

    pub type Slot = slot::Net;
}

/// The random module: the secure source of the TLS provider, for a SCRAM
/// client nonce left empty.
mod random {
    use io_free::{
        app::{self, ServeAsync},
        buffer::HostBuffers,
        pump::Answer,
        random::{RandomBytes, RandomError},
        slot,
        vocab::Yields,
    };

    /// Draws the random bytes the coroutines ask for.
    pub struct RandomTokio;

    impl app::Module<'_> for RandomTokio {
        type Vocab = RandomBytes;
        type View = ();

        fn new((): ()) -> Self {
            Self
        }
    }

    impl<V: Yields<RandomBytes>> ServeAsync<RandomBytes, V> for RandomTokio {
        async fn serve<B: HostBuffers>(&mut self, len: usize, answer: Answer<'_, V, B>) {
            let mut bytes = vec![0; len];
            let random = rustls::crypto::ring::default_provider().secure_random;
            let drawn = random.fill(&mut bytes).map(|()| bytes);
            answer.reply(V::reply(drawn.map_err(|_| RandomError::Unavailable)));
        }
    }

    pub type Module<'a> = RandomTokio;

    pub type Slot = slot::Random;
}

io_free::app_async! {
    net: crate::net;
    random: crate::random;
    tag: io_imap::tag;
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let url = Url::parse(&env::var("URL")?)?;
    let transport = ImapSessionTransport::from_url(&url)?;

    let sasl = env::var("LOGIN")
        .ok()
        .zip(env::var("PASSWORD").ok())
        .map(|(authcid, passwd)| {
            Sasl::Plain(SaslPlainCreds {
                authzid: None,
                authcid,
                passwd: passwd.into(),
            })
        });

    let opts = ImapSessionOpenOptions {
        starttls: env::var("STARTTLS").is_ok(),
        ..Default::default()
    };

    let mut app = App::new(&());
    let (mut session, capabilities) = app.imap_session_open(&transport, sasl, opts).await?;

    for capability in &capabilities {
        println!("{capability:?}");
    }

    let reference = Mailbox::try_from(String::new())?;
    let pattern = ListMailbox::try_from("*")?;

    let listing = tokio::spawn(async move {
        let listing = app
            .imap_mailbox_list(&mut session, reference, pattern)
            .await;
        listing.map(|listing| listing.data)
    });

    for (mailbox, _delimiter, _attributes) in listing.await?? {
        println!("{mailbox:?}");
    }

    Ok(())
}
