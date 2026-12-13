//! # io-pim backend
//!
//! The io-pim backend against a local server on the loopback, as an
//! application runs it: its own catalogue, secret sources and enum of
//! backends, its net module answering with blocking loopback sockets, the
//! tags given by io-imap's tag module, the program runs and the random
//! bytes from modules of the test.

#![cfg(feature = "pim")]

use std::{
    collections::VecDeque,
    future::Future,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{Arc, Mutex},
    thread,
};

#[cfg(feature = "scram")]
use base64_codec::codec::Base64Codec;
#[cfg(feature = "scram")]
use io_free::random::RandomError;
use io_free::{buffer::ReadBuffers, net::Handle, run::Run};
use io_imap::{
    client::ImapRun,
    pim::{ImapPimBackend, ImapPimConfig, sasl::ImapPimSasl},
    session::{ImapSessionOpenOptions, ImapSessionTransport},
};
use io_pim::{
    capability::{MAIL_MESSAGE_ADD, MAIL_SUBMIT},
    error::PimError,
    mail::{
        message_add::{PimMailMessageAddOutput, PimMailMessageAddParams},
        send::{PimMailSendCopy, PimMailSendOutput, PimMailSendParams, pim_mail_send},
        submit::{PimMailSubmitOutput, PimMailSubmitParams},
    },
    pim::Pim,
    pim_backend, pim_impl, pim_secret,
    pool::PimPool,
    secret::{
        command::PimSecretCommand,
        memo::{PimSecretMemo, PimSecretMemoCommand},
        raw::PimSecretRaw,
    },
};
use io_sasl::{mechanism::Sasl, rfc4616::plain::SaslPlainCreds};
#[cfg(feature = "scram")]
use secrecy::SecretString;

const PASSWORD: &str = "s3cret";

/// The net module: blocking loopback sockets, one per handle, counting
/// the streams it closed.
mod tcp {
    use std::{
        io::{Read, Write},
        net::TcpStream,
    };

    use io_free::{
        app::{self, Serve},
        buffer::HostBuffers,
        net::{
            Handle, Net, NetClose, NetError, NetIo, NetRead, NetWrite, NetYield,
            connect::{NetConnect, NetEndpoint},
        },
        pump::Answer,
        slot,
        vocab::Yields,
    };

    /// The open sockets, by handle.
    #[derive(Debug, Default)]
    pub struct Tcp {
        streams: Vec<Option<TcpStream>>,
        /// How many streams were closed.
        pub closed: usize,
    }

    impl app::Module<'_> for Tcp {
        type Vocab = Net;
        type View = ();

        fn new((): ()) -> Self {
            Self::default()
        }
    }

    impl<V: NetIo> Serve<Net, V> for Tcp {
        fn serve<B: HostBuffers>(&mut self, ask: NetYield, mut answer: Answer<'_, V, B>) {
            match ask {
                NetYield::Connect(to) => {
                    let NetEndpoint::Tcp { host, port } = to.endpoint else {
                        panic!("a loopback socket is plain TCP");
                    };

                    let opened = TcpStream::connect((host.as_str(), port)).map(|stream| {
                        self.streams.push(Some(stream));
                        Handle(self.streams.len() as u32 - 1)
                    });

                    answer.reply(<V as Yields<NetConnect>>::reply(
                        opened.map_err(NetError::failed),
                    ));
                }
                NetYield::Read(params) => {
                    let handle = params.handle;
                    let Some(Some(stream)) = self.streams.get_mut(handle.0 as usize) else {
                        return answer.fail::<NetRead>(NetError::Eof);
                    };

                    let read = match answer.spare(handle) {
                        Ok(spare) => stream.read(spare).map_err(NetError::failed),
                        Err(err) => Err(err.into()),
                    };

                    match read {
                        Ok(n) => answer.filled(handle, n),
                        Err(err) => answer.fail::<NetRead>(err),
                    }
                }
                NetYield::Write(params) => {
                    let written = match self.streams.get_mut(params.handle.0 as usize) {
                        Some(Some(stream)) => stream.write_all(&params.bytes),
                        _ => Err(std::io::ErrorKind::NotConnected.into()),
                    };

                    let written = written.map_err(NetError::failed);
                    answer.reply(<V as Yields<NetWrite>>::reply(written));
                }
                NetYield::Close(handle) => {
                    self.closed += 1;

                    if let Some(stream) = self.streams.get_mut(handle.0 as usize) {
                        stream.take();
                    }

                    answer.buffers().remove(handle);
                    answer.reply(<V as Yields<NetClose>>::reply(Ok(())));
                }
                _ => panic!("unexpected stream request"),
            }
        }
    }

    pub type Module<'a> = Tcp;

    pub type Slot = slot::Net;
}

/// The program module: every program prints the password.
mod pass {
    use io_free::{
        app::{self, Serve},
        buffer::HostBuffers,
        process::{ProcessCommand, ProcessExec, ProcessOutput},
        pump::Answer,
        slot,
        vocab::Yields,
    };

    use crate::PASSWORD;

    /// How many programs ran.
    #[derive(Debug, Default)]
    pub struct Pass {
        pub runs: usize,
    }

    impl app::Module<'_> for Pass {
        type Vocab = ProcessExec;
        type View = ();

        fn new((): ()) -> Self {
            Self::default()
        }
    }

    impl<V: Yields<ProcessExec>> Serve<ProcessExec, V> for Pass {
        fn serve<B: HostBuffers>(&mut self, _: ProcessCommand, answer: Answer<'_, V, B>) {
            self.runs += 1;

            answer.reply(V::reply(ProcessOutput {
                status: Some(0),
                stdout: format!("{PASSWORD}\n").into_bytes(),
                stderr: Vec::new(),
            }));
        }
    }

    pub type Module<'a> = Pass;

    pub type Slot = slot::Process;
}

/// The random module: tags `A1`, `A2` and so on, what it answers to any
/// other request, and how many bytes each of those asked.
mod random {
    use io_free::{
        app::{self, Serve},
        buffer::HostBuffers,
        pump::Answer,
        random::{RandomBytes, RandomError},
        slot,
        vocab::Yields,
    };
    use io_imap::coroutine::IMAP_TAG_LEN;

    /// No source of random bytes but for tags, unless a test gives one.
    #[derive(Debug)]
    pub struct Random {
        pub reply: Result<Vec<u8>, RandomError>,
        pub asked: Vec<usize>,
        pub tags: u64,
    }

    impl app::Module<'_> for Random {
        type Vocab = RandomBytes;
        type View = ();

        fn new((): ()) -> Self {
            Self {
                reply: Err(RandomError::Unavailable),
                asked: Vec::new(),
                tags: 0,
            }
        }
    }

    impl<V: Yields<RandomBytes>> Serve<RandomBytes, V> for Random {
        fn serve<B: HostBuffers>(&mut self, len: usize, answer: Answer<'_, V, B>) {
            if len == IMAP_TAG_LEN {
                self.tags += 1;
                return answer.reply(V::reply(Ok(self.tags.to_be_bytes().to_vec())));
            }

            self.asked.push(len);
            answer.reply(V::reply(self.reply.clone()));
        }
    }

    pub type Module<'a> = Random;

    pub type Slot = slot::Random;
}

io_free::app! {
    net: crate::tcp;
    process: crate::pass;
    random: crate::random;
}

pim_secret! {
    /// The secret sources of the test application.
    enum AppSecret {
        Raw(PimSecretRaw),
        Command(PimSecretMemoCommand),
    }
}

pim_backend! {
    /// The backends of the test application.
    enum AppBackend {
        Imap(ImapPimBackend<AppSecret, AppVocab>),
        Sender(Sender),
    }
}

/// How the local server behaves.
#[derive(Clone, Copy, Default)]
struct Script {
    /// Refuse every authentication.
    refuse_auth: bool,
    /// Close the first connection once its first message is stored.
    drop_after_first: bool,
}

/// What the server received, one list of lines per connection, the
/// literals left out.
type Received = Arc<Mutex<Vec<Vec<String>>>>;

/// Serves every connection on the loopback, each on its own thread,
/// replying by the command word of each line; a mailbox named `Missing`
/// does not exist, and each stored message gets the next UID from 42.
fn serve(script: Script) -> (SocketAddr, Received) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let received = Received::default();
    let all = received.clone();
    let uids = Arc::new(Mutex::new(42));

    thread::spawn(move || {
        for (n, stream) in listener.incoming().enumerate() {
            let Ok(stream) = stream else { break };
            let index = {
                let mut all = all.lock().unwrap();
                all.push(Vec::new());
                all.len() - 1
            };
            let all = all.clone();
            let uids = uids.clone();
            let drop_after_append = script.drop_after_first && n == 0;

            thread::spawn(move || {
                let mut writer = stream.try_clone().unwrap();
                let mut reader = BufReader::new(stream);
                let greeting = "* OK [CAPABILITY IMAP4rev1 AUTH=PLAIN SASL-IR UIDPLUS] ready\r\n";
                writer.write_all(greeting.as_bytes()).unwrap();

                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }

                    let line = line.trim_end().to_owned();
                    all.lock().unwrap()[index].push(line.clone());

                    let mut words = line.split(' ');
                    let tag = words.next().unwrap_or_default();
                    let command = words.next().unwrap_or_default();

                    let reply = match command {
                        "AUTHENTICATE" if script.refuse_auth => {
                            format!("{tag} NO [AUTHENTICATIONFAILED] refused\r\n")
                        }
                        "AUTHENTICATE" => format!("{tag} OK [CAPABILITY IMAP4rev1 UIDPLUS] in\r\n"),
                        "APPEND" if words.next() == Some("Missing") => {
                            format!("{tag} NO [TRYCREATE] no such mailbox\r\n")
                        }
                        "APPEND" => {
                            let len = line.rsplit_once('{').unwrap().1;
                            let len: usize = len.trim_end_matches(['}', '+']).parse().unwrap();
                            writer.write_all(b"+ go\r\n").unwrap();

                            let mut literal = vec![0; len + 2];
                            reader.read_exact(&mut literal).unwrap();

                            let mut uids = uids.lock().unwrap();
                            let uid = *uids;
                            *uids += 1;
                            format!("{tag} OK [APPENDUID 7 {uid}] stored\r\n")
                        }
                        "NOOP" => format!("{tag} OK done\r\n"),
                        "LOGOUT" => format!("* BYE bye\r\n{tag} OK done\r\n"),
                        _ => format!("{tag} BAD what\r\n"),
                    };

                    writer.write_all(reply.as_bytes()).unwrap();

                    if command == "LOGOUT" || (command == "APPEND" && drop_after_append) {
                        break;
                    }
                }
            });
        }
    });

    (addr, received)
}

/// The lines of every connection, each cut to its command word.
fn commands(received: &Received) -> Vec<Vec<String>> {
    let received = received.lock().unwrap();
    received
        .iter()
        .map(|lines| {
            lines
                .iter()
                .map(|line| line.split(' ').nth(1).unwrap_or_default().to_owned())
                .collect()
        })
        .collect()
}

/// An IMAP backend of `addr` authenticating with PLAIN, its password
/// printed by `pass` and kept in `memo`.
fn backend(addr: SocketAddr, memo: &Arc<PimSecretMemo>) -> AppBackend {
    AppBackend::Imap(ImapPimBackend::new(config(addr, memo)))
}

/// The program printing the password.
fn pass() -> Vec<String> {
    vec!["pass".into(), "show".into(), "imap".into()]
}

/// How to reach `addr` with PLAIN, the password printed by `pass` and
/// kept in `memo`.
fn config(addr: SocketAddr, memo: &Arc<PimSecretMemo>) -> ImapPimConfig<AppSecret> {
    let passwd = AppSecret::Command(PimSecretMemoCommand {
        memo: memo.clone(),
        command: PimSecretCommand { argv: pass() },
    });

    ImapPimConfig {
        transport: ImapSessionTransport::Tcp {
            host: addr.ip().to_string(),
            port: addr.port(),
        },
        session: ImapSessionOpenOptions::default(),
        sasl: Some(ImapPimSasl::Plain {
            authzid: None,
            authcid: String::from("alice"),
            passwd,
        }),
    }
}

/// An IMAP backend of `addr` authenticating with SCRAM-SHA-256, the
/// password as [`config`] has it.
#[cfg(feature = "scram")]
fn scram_backend(addr: SocketAddr, memo: &Arc<PimSecretMemo>) -> AppBackend {
    let config = config(addr, memo);
    let Some(ImapPimSasl::Plain {
        authcid, passwd, ..
    }) = config.sasl
    else {
        unreachable!("the configuration authenticates with PLAIN");
    };

    AppBackend::Imap(ImapPimBackend::new(ImapPimConfig {
        sasl: Some(ImapPimSasl::ScramSha256 {
            username: authcid,
            password: passwd,
        }),
        ..config
    }))
}

fn body(n: usize) -> Vec<u8> {
    format!("Subject: {n}\r\n\r\nHello.\r\n").into_bytes()
}

fn message(body: &[u8]) -> PimMailMessageAddParams<'_> {
    PimMailMessageAddParams {
        collection: String::from("Sent"),
        message: body,
        flags: vec![String::from("\\Seen")],
    }
}

/// The catalogue of one backend instance, since a session's stream is
/// its net module's.
struct Host {
    app: App<'static>,
}

impl Host {
    fn new() -> Self {
        let mut app = App::new(&());
        app.buffers = ReadBuffers::new(1024, 64 * 1024);
        Self { app }
    }

    /// Runs `coroutine` on the catalogue.
    fn run<F: Future>(&mut self, coroutine: F) -> F::Output {
        self.app.run(|_| coroutine)
    }

    fn add(
        &mut self,
        backend: &mut AppBackend,
        n: usize,
    ) -> Result<PimMailMessageAddOutput, PimError> {
        self.run(backend.mail_message_add(&message(&body(n))))
    }
}

fn assert_send<T: Send>(value: T) -> T {
    value
}

#[test]
fn the_backend_states_message_add_only() {
    let memo = Arc::new(PimSecretMemo::default());
    let backend = backend("127.0.0.1:1".parse().unwrap(), &memo);
    assert_eq!(backend.capabilities(), [MAIL_MESSAGE_ADD]);
}

#[test]
fn two_additions_share_one_session_and_one_password_run() {
    let (addr, received) = serve(Script::default());
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = Host::new();

    let added = host.run(assert_send(backend.mail_message_add(&message(&body(1)))));
    assert_eq!(added.unwrap().id.as_deref(), Some("42"));
    assert_eq!(host.add(&mut backend, 2).unwrap().id.as_deref(), Some("43"));
    host.run(backend.close());

    let expected = ["AUTHENTICATE", "APPEND", "NOOP", "APPEND", "LOGOUT"];
    assert_eq!(commands(&received), [expected.map(String::from).to_vec()]);
    assert_eq!(host.app.modules.process.runs, 1);
    assert_eq!(host.app.modules.net.closed, 1);

    let received = received.lock().unwrap();
    let append = format!(" APPEND Sent (\\Seen) {{{}}}", body(1).len());
    assert!(received[0][1].ends_with(&append), "{}", received[0][1]);
}

#[test]
fn a_session_the_server_dropped_is_reopened() {
    let script = Script {
        drop_after_first: true,
        ..Default::default()
    };
    let (addr, received) = serve(script);
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = Host::new();

    host.add(&mut backend, 1).unwrap();
    host.add(&mut backend, 2).unwrap();

    let commands = commands(&received);
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[0], ["AUTHENTICATE", "APPEND"]);
    assert_eq!(commands[1], ["AUTHENTICATE", "APPEND"]);
    assert_eq!(host.app.modules.process.runs, 1);
    assert_eq!(host.app.modules.net.closed, 1);
}

#[test]
fn a_session_failing_to_start_closes_its_handle_and_forgets_the_password() {
    let script = Script {
        refuse_auth: true,
        ..Default::default()
    };
    let (addr, received) = serve(script);
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = Host::new();

    assert!(matches!(
        host.add(&mut backend, 1),
        Err(PimError::Failed(_))
    ));
    assert_eq!(host.app.modules.net.closed, 1);
    assert!(memo.get(&pass()).is_none());

    assert!(host.add(&mut backend, 2).is_err());
    assert_eq!(host.app.modules.process.runs, 2);
    assert_eq!(commands(&received).len(), 2);
}

/// A mailbox the server refuses is the request's fault, not the
/// session's: it stays open for the next addition.
#[test]
fn a_refused_append_keeps_the_session() {
    let (addr, received) = serve(Script::default());
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = Host::new();

    let body = body(1);
    let missing = PimMailMessageAddParams {
        collection: String::from("Missing"),
        ..message(&body)
    };
    let refused = host.run(backend.mail_message_add(&missing));
    assert!(matches!(refused, Err(PimError::Refused(_))));
    assert_eq!(host.app.modules.net.closed, 0);

    host.add(&mut backend, 2).unwrap();

    let expected = ["AUTHENTICATE", "APPEND", "NOOP", "APPEND"];
    assert_eq!(commands(&received), [expected.map(String::from).to_vec()]);
}

#[test]
fn a_flag_imap_cannot_carry_is_refused_before_any_io() {
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend("127.0.0.1:1".parse().unwrap(), &memo);
    let mut host = Host::new();

    let body = body(1);
    let params = PimMailMessageAddParams {
        flags: vec![String::from("two words")],
        ..message(&body)
    };
    let refused = host.run(backend.mail_message_add(&params));

    assert!(matches!(refused, Err(PimError::Refused(_))));
    assert_eq!(host.app.modules.process.runs, 0);
}

#[test]
fn a_plain_addition_asks_no_random_bytes() {
    let (addr, _) = serve(Script::default());
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = backend(addr, &memo);
    let mut host = Host::new();

    host.add(&mut backend, 1).unwrap();

    assert!(host.app.modules.random.asked.is_empty());
}

/// The client nonce of a SCRAM exchange is the 18 bytes the host drew,
/// in base64: the client-first-message the server reads carries it.
#[cfg(feature = "scram")]
#[test]
fn a_scram_nonce_is_the_random_bytes_of_the_host() {
    let script = Script {
        refuse_auth: true,
        ..Default::default()
    };
    let (addr, received) = serve(script);
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = scram_backend(addr, &memo);
    let mut host = Host::new();
    host.app.modules.random.reply = Ok((0..18).collect());

    assert!(host.add(&mut backend, 1).is_err());
    assert_eq!(host.app.modules.random.asked, [18]);

    let received = received.lock().unwrap();
    let mut words = received[0][0].split(' ').skip(1);
    assert_eq!(words.next(), Some("AUTHENTICATE"));
    assert_eq!(words.next(), Some("SCRAM-SHA-256"));

    let mut client_first = Vec::new();
    let initial_response = words.next().unwrap().as_bytes();
    assert!(Base64Codec::default().decode_vec(initial_response, &mut client_first));
    assert_eq!(
        String::from_utf8(client_first).unwrap(),
        "n,,n=alice,r=AAECAwQFBgcICQoLDA0ODxAR"
    );
}

/// A host without a source of random bytes fails the addition before
/// the password is asked and before any connection, and no password the
/// memo holds is forgotten.
#[cfg(feature = "scram")]
#[test]
fn a_scram_addition_fails_on_a_host_without_random_bytes() {
    let (addr, received) = serve(Script::default());
    let memo = Arc::new(PimSecretMemo::default());
    let mut backend = scram_backend(addr, &memo);
    let mut host = Host::new();

    let Err(PimError::Failed(err)) = host.add(&mut backend, 1) else {
        panic!("expected a failed addition");
    };
    assert!(matches!(
        err.downcast_ref::<RandomError>(),
        Some(RandomError::Unavailable)
    ));
    assert_eq!(host.app.modules.random.asked, [18]);
    assert_eq!(host.app.modules.process.runs, 0);

    memo.insert(pass(), SecretString::from(PASSWORD));
    assert!(matches!(
        host.add(&mut backend, 2),
        Err(PimError::Failed(_))
    ));
    assert!(memo.get(&pass()).is_some());
    assert_eq!(host.app.modules.net.closed, 0);
    assert!(received.lock().unwrap().is_empty());
}

/// A sender that submits nothing, standing for SMTP.
struct Sender;

pim_impl! {
    impl[] for Sender {
        mail_submit => sender_submit,
    }
}

async fn sender_submit(
    _: &mut Sender,
    _: &PimMailSubmitParams<'_>,
) -> Result<PimMailSubmitOutput, PimError> {
    Ok(PimMailSubmitOutput::default())
}

/// The store path of `pim_mail_send`: once sent, the copy goes to the
/// IMAP store with its flags, and the send reports the id APPENDUID
/// named.
#[test]
fn a_sent_copy_is_filed_through_pim_mail_send() {
    let (addr, received) = serve(Script::default());
    let memo = Arc::new(PimSecretMemo::default());
    let store = backend(addr, &memo);
    let mut host = Host::new();

    assert_eq!(Sender.capabilities(), [MAIL_SUBMIT]);

    let params = PimMailSendParams {
        from: String::from("alice@localhost"),
        rcpts: vec![String::from("bob@localhost")],
        message: b"Subject: hi\r\n\r\nHello.\r\n",
        copy: Some(PimMailSendCopy {
            collection: String::from("Sent"),
            flags: vec![String::from("\\Seen")],
        }),
    };
    let mut backends = [AppBackend::Sender(Sender), store];
    let sent = host.run(pim_mail_send(&mut backends, &params));

    let Ok(PimMailSendOutput::Filed(id)) = sent else {
        panic!("expected a filed copy, got {sent:?}");
    };
    assert_eq!(id.as_deref(), Some("42"));

    let received = received.lock().unwrap();
    assert_eq!(received[0].len(), 2);
    let append = format!(" APPEND Sent (\\Seen) {{{}}}", params.message.len());
    assert!(received[0][1].ends_with(&append), "{}", received[0][1]);
}

/// Opens an authenticated session on `host`, as the application does for
/// its own commands, and returns its handle.
fn open(host: &mut Host, addr: SocketAddr) -> Handle {
    let transport = ImapSessionTransport::Tcp {
        host: addr.ip().to_string(),
        port: addr.port(),
    };
    let sasl = Sasl::Plain(SaslPlainCreds {
        authzid: None,
        authcid: String::from("alice"),
        passwd: String::from(PASSWORD).into(),
    });
    let open = host
        .app
        .imap_session_open(&transport, Some(sasl), Default::default());
    let (session, _) = open.unwrap();
    session.handle
}

/// A backend lent the application's session adds on it, logging in no
/// second time, and leaves it open when closed.
#[test]
fn a_lent_session_is_used_and_left_open() {
    let (addr, received) = serve(Script::default());
    let memo = Arc::new(PimSecretMemo::default());
    let mut host = Host::new();
    let handle = open(&mut host, addr);
    let mut backend = AppBackend::Imap(ImapPimBackend::with_session(config(addr, &memo), handle));

    assert_eq!(host.add(&mut backend, 1).unwrap().id.as_deref(), Some("42"));
    assert_eq!(host.add(&mut backend, 2).unwrap().id.as_deref(), Some("43"));
    host.run(backend.close());

    let expected = ["AUTHENTICATE", "APPEND", "APPEND"];
    assert_eq!(commands(&received), [expected.map(String::from).to_vec()]);
    assert_eq!(host.app.modules.process.runs, 0);
    assert_eq!(host.app.modules.net.closed, 0);
}

/// A lent session failing is dropped without being closed, the
/// application owning it, and the next addition opens the backend's own.
#[test]
fn a_lent_session_failing_is_dropped_not_closed() {
    let script = Script {
        drop_after_first: true,
        ..Default::default()
    };
    let (addr, received) = serve(script);
    let memo = Arc::new(PimSecretMemo::default());
    let mut host = Host::new();
    let handle = open(&mut host, addr);
    let mut backend = AppBackend::Imap(ImapPimBackend::with_session(config(addr, &memo), handle));

    assert!(host.add(&mut backend, 1).is_ok());
    assert!(matches!(
        host.add(&mut backend, 2),
        Err(PimError::Failed(_))
    ));
    assert_eq!(host.app.modules.net.closed, 0);

    assert_eq!(host.add(&mut backend, 3).unwrap().id.as_deref(), Some("43"));
    host.run(backend.close());

    let commands = commands(&received);
    assert_eq!(commands.len(), 2);
    assert_eq!(commands[1], ["AUTHENTICATE", "APPEND", "LOGOUT"]);
    assert_eq!(host.app.modules.process.runs, 1);
    assert_eq!(host.app.modules.net.closed, 1);
}

/// An instance of the backend with its own host, since a session's
/// stream is its host's.
struct Hosted {
    backend: AppBackend,
    host: Host,
}

/// Adds `jobs` messages through a pool of at most `max` instances, as an
/// application running jobs on threads would: one instance first, then
/// as many as the pool gives, each thread pulling the next job from one
/// queue.
fn add_pooled(addr: SocketAddr, max: usize, jobs: usize) -> Vec<Result<usize, PimError>> {
    let memo = Arc::new(PimSecretMemo::default());
    let mut pool = PimPool::<Hosted>::new(max);
    let make = || -> Result<Hosted, ()> {
        Ok(Hosted {
            backend: backend(addr, &memo),
            host: Host::new(),
        })
    };
    let queue = Mutex::new((0..jobs).collect::<VecDeque<_>>());
    let results = Mutex::new(Vec::new());
    let mut warmed = false;

    while !queue.lock().unwrap().is_empty() {
        let pending = queue.lock().unwrap().len();
        let instances = pool.take(pending, &make).unwrap();
        let one_job = !warmed;

        let done: Vec<(Hosted, bool)> = thread::scope(|scope| {
            let threads: Vec<_> = instances
                .into_iter()
                .map(|mut hosted| {
                    let queue = &queue;
                    let results = &results;
                    scope.spawn(move || {
                        let mut warm = false;
                        loop {
                            let Some(n) = queue.lock().unwrap().pop_front() else {
                                break;
                            };
                            let added = hosted.host.add(&mut hosted.backend, n);
                            let failed = added.is_err();
                            warm |= !failed;
                            results.lock().unwrap().push(added.map(|_| n));
                            if failed {
                                queue.lock().unwrap().clear();
                                break;
                            }
                            if one_job {
                                break;
                            }
                        }
                        (hosted, warm)
                    })
                })
                .collect();

            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });

        for (hosted, warm) in done {
            warmed |= warm;
            if let Some(mut excess) = pool.put(hosted, warm) {
                excess.host.run(excess.backend.close());
            }
        }

        if results.lock().unwrap().iter().any(Result::is_err) {
            break;
        }
    }

    for mut hosted in pool.drain() {
        hosted.host.run(hosted.backend.close());
    }

    results.into_inner().unwrap()
}

#[test]
fn three_instances_on_three_threads_add_every_message_once() {
    let (addr, received) = serve(Script::default());

    let results = add_pooled(addr, 3, 10);
    let mut added: Vec<usize> = results.into_iter().map(Result::unwrap).collect();
    added.sort();
    assert_eq!(added, (0..10).collect::<Vec<_>>());

    let commands = commands(&received);
    let auths = commands.iter().flatten().filter(|c| *c == "AUTHENTICATE");
    let appends = commands.iter().flatten().filter(|c| *c == "APPEND");
    assert_eq!(appends.count(), 10);
    assert_eq!(auths.count(), commands.len());
    assert!(commands.len() <= 3);
}

#[test]
fn a_first_authentication_failing_stops_the_batch() {
    let script = Script {
        refuse_auth: true,
        ..Default::default()
    };
    let (addr, received) = serve(script);

    let results = add_pooled(addr, 3, 10);

    assert_eq!(results.len(), 1);
    assert!(results[0].is_err());
    assert_eq!(commands(&received).len(), 1);
}
