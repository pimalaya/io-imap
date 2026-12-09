//! # Blocking application
//!
//! An `app!` catalogue running the IMAP commands blocking: opens a session
//! on `URL` authenticated with PLAIN, lists the mailboxes, selects `INBOX`
//! and streams the body of its message `UID` into the file `OUT`
//! (body.eml by default), then logs out.
//!
//! The net module of io-free-hosts opens the stream, through the proxy
//! `ALL_PROXY` names when set, and secures it with its default TLS; the
//! body module writes the body to the file as it comes.
//!
//! Run with: `URL=imaps://imap.example.org LOGIN=alice PASSWORD=secret UID=42 cargo run --example std_app`

use std::{env, error::Error, num::NonZeroU32, sync::Arc};

use io_free_hosts::net::view::NetView;
use io_imap::{
    client::{ImapBodyRun, ImapRun},
    rfc3501::fetch_stream::ImapMessageFetchStreamOptions,
    session::ImapSessionTransport,
    types::mailbox::{ListMailbox, Mailbox},
};
use io_sasl::{mechanism::Sasl, rfc4616::plain::SaslPlainCreds};
use url::Url;

/// The body module: the message body goes to a file.
mod body {
    use std::{fs::File, io, io::Write};

    use io_free::net::NetError;
    use io_imap::body::{ImapMessageBodies, ImapMessageBody, ImapMessageBodySink};

    /// The file the body goes to, opened before the command.
    #[derive(Default)]
    pub struct FileSink(pub Option<File>);

    impl ImapMessageBodySink for FileSink {
        fn start(&mut self, _: u32) -> Result<(), NetError> {
            Err(NetError::failed(io::Error::from(
                io::ErrorKind::Unsupported,
            )))
        }

        fn write(&mut self, bytes: &[u8]) -> Result<(), NetError> {
            match &mut self.0 {
                Some(file) => file.write_all(bytes).map_err(NetError::failed),
                None => Err(NetError::failed(io::Error::other("no file opened"))),
            }
        }

        fn end(&mut self) -> Result<(), NetError> {
            Err(NetError::failed(io::Error::from(
                io::ErrorKind::Unsupported,
            )))
        }

        fn read(&mut self, _: &mut [u8]) -> Result<usize, NetError> {
            Err(NetError::failed(io::Error::from(
                io::ErrorKind::Unsupported,
            )))
        }
    }

    pub type Module<'a> = ImapMessageBodies<FileSink>;

    pub type Slot = ImapMessageBody;
}

io_free::app! {
    net: io_free_hosts::net::std;
    env: io_free_hosts::env::std;
    random: io_free_hosts::random;
    tag: io_imap::tag;
    body: crate::body;
}

/// The application's configuration: the net view alone, shared with the
/// net module.
struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let url = Url::parse(&env::var("URL")?)?;
    let uid: NonZeroU32 = env::var("UID")?.parse()?;
    let out = env::var("OUT").unwrap_or_else(|_| String::from("body.eml"));
    let transport = ImapSessionTransport::from_url(&url)?;

    let sasl = Sasl::Plain(SaslPlainCreds {
        authzid: None,
        authcid: env::var("LOGIN")?,
        passwd: env::var("PASSWORD")?.into(),
    });

    let view = NetView::default();
    let mut app = App::new(&Config(Arc::new(view)));

    let opts = Default::default();
    let (mut session, capabilities) = app.imap_session_open(&transport, Some(sasl), opts)?;
    println!("capabilities: {capabilities:?}");

    let pattern = ListMailbox::try_from("*")?;
    let listing = app.imap_mailbox_list(&mut session, Mailbox::try_from("")?, pattern)?;

    for (mailbox, _, _) in listing.data {
        println!("mailbox: {mailbox:?}");
    }

    app.imap_mailbox_select(&mut session, Mailbox::Inbox, Default::default())?;

    app.modules.body.sink.0 = Some(std::fs::File::create(&out)?);
    let opts = ImapMessageFetchStreamOptions {
        uid: true,
        ..Default::default()
    };
    app.imap_message_fetch_stream(&mut session, uid, opts)?;
    println!("body of {uid} written to {out}");

    app.imap_logout(&mut session)?;
    app.close(session.handle)?;
    Ok(())
}
