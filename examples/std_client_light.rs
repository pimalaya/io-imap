//! # Light std client
//!
//! Light std client: build the TLS stream yourself, implement the one
//! [`ImapClient::run`] method over it, and every command of the trait
//! comes with it; here the greeting. Requires the `std` feature.
//!
//! [`ImapClientStd`](io_imap::client::std::ImapClientStd) does the same over
//! pimalaya-stream's `NetHost`, opening the stream itself; this is the
//! shape for a stream opened elsewhere (a socket handed over by a proxy,
//! a TLS stack of the application's choosing).
//!
//! Run with: `HOST=imap.example.org cargo run --example std_client_light`

use std::{
    env,
    error::Error,
    io::{self, ErrorKind, Read, Write},
    net::TcpStream,
    pin::pin,
    sync::Arc,
};

use io_free::{buffer::*, net::*, pump::*};
use io_imap::{
    client::{ImapClient, error::ImapClientError},
    coroutine::*,
    types::core::TagGenerator,
};
use rustls::{ClientConfig, ClientConnection, StreamOwned, crypto::ring, pki_types::ServerName};
use rustls_platform_verifier::ConfigVerifierExt;

/// Read buffer, sized for line-oriented protocol traffic; it grows when
/// a response does not fit.
const READ_BUFFER_SIZE: usize = 16 * 1024;
const READ_BUFFER_LIMIT: usize = 4 * 1024 * 1024;

fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let host = env::var("HOST")?;
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(993);

    ring::default_provider().install_default().ok();

    let config = Arc::new(ClientConfig::with_platform_verifier()?);
    let server_name = ServerName::try_from(host.as_str())?.to_owned();
    let tls = ClientConnection::new(config, server_name)?;
    let sock = TcpStream::connect((host.as_str(), port))?;

    let mut client = ImapClientLight {
        stream: StreamOwned::new(tls, sock),
        buffer: ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT),
        tags: TagGenerator::new(),
    };

    for capability in client.greeting()?.capability {
        println!("{capability:?}");
    }

    Ok(())
}

/// A caller-owned TLS stream, the read buffer living as long as it, and
/// the tags of its commands. Every command comes from [`ImapClient`].
struct ImapClientLight {
    stream: StreamOwned<ClientConnection, TcpStream>,
    buffer: ReadBuffer,
    tags: TagGenerator,
}

impl ImapClient for ImapClientLight {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, ImapClientError>
    where
        F: Future<Output = Result<T, E>>,
        ImapClientError: From<E>,
    {
        let coroutine = pin!(coroutine);
        let mut pump = Pump::<Imap, _, _>::new(coroutine, &mut self.buffer);

        let output = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request,
                    mut answer,
                } => match request {
                    ImapYield::Tag(()) => answer.reply(ImapOutput::Tag(self.tags.generate())),
                    ImapYield::Net(NetYield::Read((handle, timeout))) => {
                        let read = match answer.spare(handle) {
                            Ok(spare) => {
                                let sock = self.stream.get_ref();

                                match sock.set_read_timeout(timeout) {
                                    Ok(()) => self.stream.read(spare).map_err(net_error),
                                    Err(err) => Err(NetError::failed(err)),
                                }
                            }
                            Err(err) => Err(err.into()),
                        };

                        match read {
                            Ok(n) => answer.filled(handle, n),
                            Err(err) => answer.fail::<NetRead>(err),
                        }
                    }
                    ImapYield::Net(NetYield::Write((_, bytes))) => {
                        let written = self
                            .stream
                            .write_all(&bytes)
                            .and_then(|()| self.stream.flush());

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

/// The network error of a failed read, a timeout being the one the
/// coroutine asked for.
fn net_error(err: io::Error) -> NetError {
    match err.kind() {
        ErrorKind::WouldBlock | ErrorKind::TimedOut => NetError::TimedOut,
        _ => NetError::failed(err),
    }
}

/// A connected client answering a request for another transport.
fn other_transport() -> NetError {
    NetError::failed(io::Error::other("IMAP command asked for another transport"))
}
