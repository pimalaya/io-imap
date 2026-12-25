//! # Server catalogue
//!
//! A whole session served by an application's catalogue, io-net-std's net
//! module over a loopback connection beside a module of the host's
//! decisions.

#![cfg(feature = "server")]

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::Arc,
    thread,
};

use io_free::{
    app::{Module, Serve},
    buffer::HostBuffers,
    pump::Answer,
    run::Run,
    vocab::Yields,
};
use io_imap::{
    server::*,
    types::{
        core::Text,
        response::{Response, Status, StatusBody, StatusKind, Tagged},
    },
};
use io_net_std::view::NetView;
use secrecy::ExposeSecret;

mod app {
    use io_free::app;

    app! {
        net: io_net_std;
        env: io_env_std;
        host: crate::host;
    }
}

mod host {
    pub type Module<'a> = super::Host;
    pub type Slot = io_imap::server::ImapServerHost;
}

/// The host's decisions: alice signs in, every command completes.
pub struct Host;

impl Module<'_> for Host {
    type Vocab = ImapServerHost;
    type View = ();

    fn new((): ()) -> Self {
        Self
    }
}

impl<V> Serve<ImapServerHost, V> for Host
where
    V: ImapServerIo,
{
    fn serve<B: HostBuffers>(&mut self, ask: ImapServerHostYield, answer: Answer<'_, V, B>) {
        let reply = match ask {
            ImapServerHostYield::Login(params) => {
                let known =
                    params.username == "alice" && params.password.expose_secret() == "pencil";
                let verdict = match known {
                    true => ImapServerVerdict::Accept,
                    false => ImapServerVerdict::Reject,
                };
                <V as Yields<ImapServerLogin>>::reply(verdict)
            }
            ImapServerHostYield::Command(params) => {
                let body = StatusBody {
                    kind: StatusKind::Ok,
                    code: None,
                    text: Text::unvalidated("done"),
                };
                let tag = params.command.tag;
                let completion = Response::Status(Status::Tagged(Tagged { tag, body }));
                <V as Yields<ImapServerCommand>>::reply(vec![completion])
            }
            _ => unreachable!("the client neither idles nor authenticates"),
        };

        answer.reply(reply);
    }
}

struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

#[test]
fn a_catalogue_serves_a_session() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let client = thread::spawn(move || {
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(b"1 LOGIN alice wrong\r\n2 LOGIN alice pencil\r\n3 NOOP\r\n4 LOGOUT\r\n")
            .unwrap();
        let mut output = String::new();
        client.read_to_string(&mut output).unwrap();
        output
    });

    let mut app = app::App::new(&Config(Arc::default()));
    let (stream, _) = listener.accept().unwrap();
    let handle = app.modules.net.attach(stream).unwrap();
    let mut session = ImapServerSession::new(ImapServerSessionOptions {
        login_disabled: false,
        ..Default::default()
    });

    app.run(|io| session.serve(io, handle)).unwrap();
    drop(app);

    let output = client.join().unwrap();
    let lines: Vec<&str> = output.lines().skip(1).collect();
    assert_eq!(
        lines[0],
        "1 NO [AUTHENTICATIONFAILED] Authentication failed"
    );
    assert!(lines[1].starts_with("2 OK [CAPABILITY "), "{output}");
    assert_eq!(
        lines[2..],
        ["3 OK done", "* BYE Logging out", "4 OK LOGOUT completed"]
    );
}
