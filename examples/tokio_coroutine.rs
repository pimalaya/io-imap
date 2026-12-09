//! # Tokio coroutine
//!
//! Async, tokio-rustls example: same shape as `std_coroutine` but on
//! top of `tokio::net::TcpStream` + `tokio_rustls::TlsConnector`. The
//! coroutine itself is identical; only the I/O glue changes, and the
//! coroutine never sees the runtime.
//!
//! Run with: `HOST=imap.example.org cargo run --example tokio_coroutine`

use std::{env, error::Error, pin::pin, sync::Arc};

use io_free::{buffer::*, io::*, net::*, pump::*};
use io_imap::{
    coroutine::*,
    rfc3501::greeting::{ImapGreetingGetOptions, imap_greeting_get},
    tag::ImapTags,
};
use rustls::{ClientConfig, crypto::ring, pki_types::ServerName};
use rustls_platform_verifier::ConfigVerifierExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
};
use tokio_rustls::TlsConnector;

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let host = env::var("HOST")?;
    let port: u16 = env::var("PORT")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(993);

    ring::default_provider().install_default().ok();

    let config = Arc::new(ClientConfig::with_platform_verifier()?);
    let connector = TlsConnector::from(config);
    let server_name = ServerName::try_from(host.as_str())?.to_owned();
    let sock = TcpStream::connect((host.as_str(), port)).await?;
    let mut stream = connector.connect(server_name, sock).await?;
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
                    let n = stream.read(answer.spare(handle)?).await?;
                    answer.filled(handle, n);
                }
                ImapYield::Net(NetYield::Write(NetWriteParams { bytes, .. })) => {
                    stream.write_all(&bytes).await?;
                    stream.flush().await?;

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
