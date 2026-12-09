//! # Tokio streamed FETCH
//!
//! Tokio host for the streaming FETCH, landing a message body in an
//! `AsyncWrite` instead of a blocking `Write`.
//!
//! [`imap_message_fetch_stream`] asks two requests beyond the
//! [`Imap`](io_imap::coroutine::Imap) vocabulary: where the body goes, and
//! how it gets there, is the consumer's decision. io-imap's body module
//! (`io_imap::body`) makes it for any catalogue, reading the stream
//! through its net module; this file pumps the coroutine by hand and
//! makes it for an asynchronous sink, with the same semantics on both
//! requests carrying body octets:
//!
//! - [`ImapMessageBodyChunk`] is octets the coroutine already read past
//!   the literal header, appended to the sink as they come.
//! - [`ImapMessageBodyStream`] hands the socket over for exactly `len`
//!   octets. Reading one more would eat the tagged response, reading
//!   fewer would leave the coroutine mid-literal, so the copy is
//!   length-bounded rather than a plain `copy`. Replying
//!   `Err(NetError::Eof)` reports a socket that ran short, which the
//!   coroutine turns into `ShortBody` rather than a hang.
//!
//! The example declares its own vocabulary holding them beside the
//! session's requests, so one host loop answers the whole program: the
//! session opening, the SELECT and the streamed FETCH, chained in one
//! `async` block. The body never lands in memory whole, which is the
//! point of the coroutine.
//!
//! Run with: `HOST=imap.example.org LOGIN=alice PASSWORD=secret UID=42 cargo run --example tokio_fetch_stream`
//!
//! The body is written to the file named by `OUT`, `body.eml` by
//! default.

use core::num::NonZeroU32;

use std::{env, error::Error, io, pin::pin, sync::Arc};

use io_free::{
    buffer::*,
    io::*,
    net::{connect::*, tls::*, *},
    pump::*,
    random::*,
    vocab,
};
use io_imap::{
    coroutine::ImapTagNext,
    rfc3501::{fetch_stream::*, select::*},
    session::*,
    tag::ImapTags,
    types::mailbox::Mailbox,
};
use io_sasl::rfc4616::plain::SaslPlainCreds;
use rustls::{ClientConfig, pki_types::ServerName};
use rustls_platform_verifier::ConfigVerifierExt;
use tokio::{
    fs::File,
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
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
        Chunk(ImapMessageBodyChunk),
        Stream(ImapMessageBodyStream),
    }
}

/// Read buffer, sized for line-oriented protocol traffic; it grows when
/// a response does not fit.
const READ_BUFFER_SIZE: usize = 16 * 1024;
const READ_BUFFER_LIMIT: usize = 4 * 1024 * 1024;

/// Buffer for the body transfer. Bulk data rather than line-oriented
/// parsing, so it is far larger than [`READ_BUFFER_SIZE`]: it cuts the
/// syscall and TLS record count on a big message.
const BODY_COPY_BUFFER_SIZE: usize = 128 * 1024;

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
    let path = env::var("OUT").unwrap_or_else(|_| String::from("body.eml"));
    let uid: NonZeroU32 = env::var("UID")?.parse()?;

    rustls::crypto::ring::default_provider()
        .install_default()
        .ok();

    let config = ClientConfig::with_platform_verifier()?;

    let sasl = SaslPlainCreds {
        authzid: None,
        authcid: env::var("LOGIN")?,
        passwd: env::var("PASSWORD")?.into(),
    };

    let transport = ImapSessionTransport::Tls { host, port };
    let io = Io::<App>::new();
    let program = pin!(async {
        let opts = ImapSessionOpenOptions::default();
        let (handle, _) = imap_session_open(io, &transport, Some(sasl), opts).await?;

        let opts = ImapMailboxSelectOptions::default();
        let selected = imap_mailbox_select(io, handle, mailbox, opts).await?;

        let opts = ImapMessageFetchStreamOptions {
            uid: true,
            ..Default::default()
        };
        imap_message_fetch_stream(io, handle, uid, opts).await?;

        Ok::<_, Box<dyn Error>>(selected.data.exists.unwrap_or(0))
    });

    let mut sink = File::create(&path).await?;
    let mut buffer = ReadBuffer::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT);
    let mut pump = Pump::<App, _, _>::new(program, &mut buffer);
    let mut tags = ImapTags::default();
    let mut stream = None;
    let mut copy = vec![0u8; BODY_COPY_BUFFER_SIZE];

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
            AppYield::Read(NetReadParams { handle, .. }) => {
                let stream = stream.as_mut().ok_or_else(missing)?;
                let n = stream.read(answer.spare(handle)?).await?;
                answer.filled(handle, n);
            }
            AppYield::Write(NetWriteParams { bytes, .. }) => {
                let stream = stream.as_mut().ok_or_else(missing)?;

                stream.write_all(&bytes).await?;
                stream.flush().await?;

                answer.reply(AppOutput::Write(Ok(())));
            }
            AppYield::Chunk(bytes) => {
                let written = sink.write_all(&bytes).await;
                answer.reply(AppOutput::Chunk(written.map_err(NetError::failed)));
            }
            AppYield::Stream((_, len)) => {
                let stream = stream.as_mut().ok_or_else(missing)?;
                let moved = body_copy(stream, &mut sink, len, &mut copy).await;
                answer.reply(AppOutput::Stream(moved));
            }
        }
    };

    let exists = output?;
    sink.flush().await?;

    println!("{exists} messages in the mailbox");
    println!("wrote the body of UID {uid} to {path}");

    Ok(())
}

/// Moves exactly `len` octets from `stream` to `sink`, through `copy`.
///
/// The copy is bounded by the announced length rather than by the end of
/// the stream, so the socket is handed back to the coroutine on the very
/// next octet. A stream ending first answers [`NetError::Eof`], which the
/// coroutine turns into a short body.
async fn body_copy(
    stream: &mut (impl AsyncRead + Unpin),
    sink: &mut (impl AsyncWrite + Unpin),
    len: u32,
    copy: &mut [u8],
) -> Result<(), NetError> {
    let mut remaining = len as usize;

    while remaining > 0 {
        let want = remaining.min(copy.len());
        let n = stream
            .read(&mut copy[..want])
            .await
            .map_err(NetError::failed)?;

        if n == 0 {
            return Err(NetError::Eof);
        }

        sink.write_all(&copy[..n]).await.map_err(NetError::failed)?;

        remaining -= n;
    }

    Ok(())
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
