//! # Std coroutine
//!
//! Blocking, rustls-only example: open a TCP+TLS connection by hand,
//! drive [`imap_greeting_get`] with a [`Pump`], print the server's
//! CAPABILITY list, the tags given by io-imap's [`ImapTags`].
//!
//! The host owns the socket, the read buffer and the tags; the coroutine
//! asks for them and parses the responses in place.
//!
//! Run with: `HOST=imap.example.org cargo run --example std_coroutine`

use std::{
    env,
    error::Error,
    io::{Read, Write},
    net::TcpStream,
    pin::pin,
    sync::Arc,
};

use io_free::{buffer::*, io::*, net::*, pump::*};
use io_imap::{
    coroutine::*,
    rfc3501::greeting::{ImapGreetingGetOptions, imap_greeting_get},
    tag::ImapTags,
};
use rustls::{ClientConfig, ClientConnection, StreamOwned, crypto::ring, pki_types::ServerName};
use rustls_platform_verifier::ConfigVerifierExt;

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
    let mut stream = StreamOwned::new(tls, sock);
    let mut tags = ImapTags::default();

    let opts = ImapGreetingGetOptions {
        ensure_capabilities: true,
    };
    let coroutine = pin!(imap_greeting_get(Io::<Imap>::new(), Handle(0), opts));
    let mut pump = Pump::<Imap, _, _>::new(coroutine, ReadBuffer::new(4096, 1024 * 1024));

    let output = loop {
        match pump.resume() {
            PumpState::Yielded {
                request,
                mut answer,
            } => match request {
                ImapYield::Tag(()) => answer.reply(ImapOutput::Tag(tags.generate())),
                ImapYield::Net(NetYield::Read(NetReadParams { handle, .. })) => {
                    let n = stream.read(answer.spare(handle)?)?;
                    answer.filled(handle, n);
                }
                ImapYield::Net(NetYield::Write(NetWriteParams { bytes, .. })) => {
                    stream.write_all(&bytes)?;
                    stream.flush()?;

                    answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
                }
                _ => return Err("unexpected transport request".into()),
            },
            PumpState::Complete(output) => break output,
        }
    };

    for capability in output?.capability {
        println!("{capability:?}");
    }

    Ok(())
}
