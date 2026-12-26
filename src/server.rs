//! # IMAP server
//!
//! I/O-free IMAP server session.
//!
//! [`ImapServerSession::serve`] runs the server side of one connection:
//! it reads and writes the stream, frames lines and literals, enforces
//! the size limits, decodes commands with imap-codec, rejects commands
//! invalid in the current state, and asks the host for what only it
//! knows: the answer to a command ([`ImapServerCommand`]), the verdict
//! on credentials, the changes to push.
//!
//! The session answers CAPABILITY, LOGOUT, STARTTLS, ENABLE and IDLE
//! itself, and runs LOGIN and AUTHENTICATE (PLAIN and LOGIN through
//! io-sasl, with SASL-IR) up to the credentials, which the host judges.
//! It tracks the connection state (RFC 9051 §3) from the completions the
//! host gives: a tagged OK to SELECT or EXAMINE selects the mailbox, a
//! tagged OK to CLOSE or UNSELECT deselects it.
//!
//! A host with something to push interrupts the pending read, failing it
//! with `NetError::Interrupted`: the session asks what to write
//! ([`ImapServerPush`]), then reads again.
//!
//! What the host decides routes to one slot, [`ImapServerHost`], so an
//! application's catalogue (io-free's `app!`) holds a session with a net
//! module and a module serving that slot. A host reacting to its own
//! events while the session reads pumps it by hand, as below: it fails
//! the pending read with `NetError::Interrupted`.
//!
//! Synchronising literals get their `+` continuation, or a tagged BAD
//! when too large; non-synchronising ones (RFC 7888) are accepted when
//! the advertised capabilities allow them. A line longer than
//! [`ImapServerSessionOptions::max_line_len`] or a non-synchronising
//! literal the session cannot take ends the connection with a BYE.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::{
//!     io::{Read, Write},
//!     net::TcpListener,
//!     pin::pin,
//! };
//!
//! use io_free::{
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     server::*,
//!     types::{
//!         core::Text,
//!         response::{Response, Status, StatusBody, StatusKind, Tagged},
//!     },
//! };
//! use io_net::NetAnswer;
//!
//! let listener = TcpListener::bind("127.0.0.1:1143").unwrap();
//! let (mut stream, _) = listener.accept().unwrap();
//!
//! let mut session = ImapServerSession::new(ImapServerSessionOptions {
//!     login_disabled: false,
//!     ..Default::default()
//! });
//!
//! let mut buffer = ReadBuffer::new(4096, 64 * 1024);
//! let serve = pin!(session.serve(Io::<ImapServer>::new(), Handle(0)));
//! let mut pump = Pump::<ImapServer, _, _>::new(serve, &mut buffer);
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded { request, mut answer } => match request {
//!             ImapServerYield::Read(params) => {
//!                 let spare = answer.spare(params.handle).unwrap();
//!                 let n = stream.read(spare).unwrap();
//!                 answer.filled(params.handle, n);
//!             }
//!             ImapServerYield::Write(params) => {
//!                 stream.write_all(&params.bytes).unwrap();
//!                 answer.reply(ImapServerOutput::Write(Ok(())));
//!             }
//!             ImapServerYield::Login(creds) => {
//!                 let verdict = match creds.username == "alice" {
//!                     true => ImapServerVerdict::Accept,
//!                     false => ImapServerVerdict::Reject,
//!                 };
//!                 answer.reply(ImapServerOutput::Login(verdict));
//!             }
//!             ImapServerYield::Authenticate(_) => {
//!                 let verdict = ImapServerVerdict::Reject;
//!                 answer.reply(ImapServerOutput::Authenticate(verdict));
//!             }
//!             ImapServerYield::Command(params) => {
//!                 let body = StatusBody {
//!                     kind: StatusKind::No,
//!                     code: None,
//!                     text: Text::unvalidated("Not implemented"),
//!                 };
//!                 let tagged = Tagged {
//!                     tag: params.command.tag,
//!                     body,
//!                 };
//!                 let responses =
//!                     vec![Response::Status(Status::Tagged(tagged))];
//!                 answer.reply(ImapServerOutput::Command(responses));
//!             }
//!             ImapServerYield::Idle(()) => {
//!                 answer.reply(ImapServerOutput::Idle(Vec::new()));
//!             }
//!             ImapServerYield::IdleDone(()) => {
//!                 answer.reply(ImapServerOutput::IdleDone(()));
//!             }
//!             _ => unreachable!("neither TLS nor interrupted reads"),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! output.unwrap();
//! ```

use core::{error::Error, fmt, mem, pin::pin};

use alloc::{
    string::{String, ToString},
    vec,
    vec::Vec,
};

use imap_codec::{
    AuthenticateDataCodec, CommandCodec, GreetingCodec, IdleDoneCodec, ResponseCodec,
    encode::Encoder,
    fragmentizer::{FragmentInfo, Fragmentizer},
    imap_types::{
        IntoStatic,
        auth::{AuthMechanism, AuthenticateData},
        command::{Command, CommandBody},
        core::{LiteralMode, Tag, Text, Vec1},
        extensions::{enable::CapabilityEnable, utf8::Utf8Kind},
        mailbox::Mailbox,
        response::{
            Bye, Capability, Code, CodeOther, CommandContinuationRequest, Data, Greeting,
            GreetingKind, Response, Status, StatusBody, StatusKind, Tagged,
        },
    },
};
use io_free::{
    buffer::{Handle, ReadBufferNone},
    io::Io,
    pump::{Pump, PumpState},
    slot::Route,
    vocab,
    vocab::{Request, Yields},
};
use io_net::{NetAsk, NetError, NetRead, NetWrite, tls::NetTlsAccept};
use io_sasl::server::*;
use log::{debug, trace};
use secrecy::SecretString;

/// The largest non-synchronising literal a LITERAL- server accepts
/// (RFC 7888 §5).
const LITERAL_MINUS_MAX_LEN: u32 = 4096;

/// Options of an [`ImapServerSession`].
#[derive(Clone, Debug)]
pub struct ImapServerSessionOptions {
    /// The text of the greeting.
    pub greeting: String,
    /// Whether the connection is authenticated by external means: the
    /// greeting is PREAUTH and the session starts authenticated.
    pub preauth: bool,
    /// The capabilities the server supports in every state, IMAP4rev1
    /// added when missing; STARTTLS, LOGINDISABLED, AUTH= and SASL-IR
    /// are computed from the options below.
    pub capabilities: Vec<Capability<'static>>,
    /// Replaces the computed capabilities of the not authenticated
    /// state.
    pub not_authenticated_capabilities: Option<Vec<Capability<'static>>>,
    /// Replaces the computed capabilities of the authenticated and
    /// selected states.
    pub authenticated_capabilities: Option<Vec<Capability<'static>>>,
    /// Whether the connection runs over TLS from the start.
    pub tls: bool,
    /// Whether STARTTLS is offered on a plaintext connection.
    pub starttls: bool,
    /// Whether LOGIN and AUTHENTICATE are refused on a plaintext
    /// connection, advertising LOGINDISABLED.
    pub login_disabled: bool,
    /// The SASL mechanisms AUTHENTICATE accepts.
    pub auth_mechanisms: Vec<SaslServerMechanism>,
    /// The longest line a client may send, in octets.
    pub max_line_len: u32,
    /// The largest literal an authenticated client may send; before
    /// authentication the bound is the lower of this and the line
    /// limit.
    pub max_literal_len: u32,
    /// The largest command, lines and literals together; before
    /// authentication the bound is the lower of this and four times the
    /// line limit.
    pub max_command_len: u32,
}

impl Default for ImapServerSessionOptions {
    fn default() -> Self {
        Self {
            greeting: "IMAP server ready".into(),
            preauth: false,
            capabilities: vec![Capability::Imap4Rev1],
            not_authenticated_capabilities: None,
            authenticated_capabilities: None,
            tls: false,
            starttls: false,
            login_disabled: true,
            auth_mechanisms: vec![SaslServerMechanism::Plain, SaslServerMechanism::Login],
            max_line_len: 64 * 1024,
            max_literal_len: 64 * 1024 * 1024,
            max_command_len: 64 * 1024 * 1024 + 128 * 1024,
        }
    }
}

/// The connection state of RFC 9051 §3.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ImapServerState {
    /// Before LOGIN or AUTHENTICATE succeeds.
    NotAuthenticated,
    /// Authenticated, no mailbox selected.
    Authenticated,
    /// A mailbox is selected.
    Selected {
        /// The selected mailbox.
        mailbox: Mailbox<'static>,
        /// Whether it was opened by EXAMINE or reported READ-ONLY.
        read_only: bool,
    },
    /// After LOGOUT or a BYE.
    Logout,
}

/// The extensions a client turned on with ENABLE (RFC 5161).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ImapServerEnabled {
    /// CONDSTORE (RFC 7162), also turned on by QRESYNC.
    pub condstore: bool,
    /// QRESYNC (RFC 7162).
    pub qresync: bool,
    /// UTF8=ACCEPT (RFC 6855).
    pub utf8_accept: bool,
    /// IMAP4rev2 (RFC 9051).
    pub imap4rev2: bool,
}

/// Why a session ended other than by its own close.
#[derive(Clone, Debug)]
pub enum ImapServerError {
    /// The session already served its connection.
    Closed,
    /// The host failed a read, a write or the TLS upgrade.
    Net(NetError),
}

impl fmt::Display for ImapServerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("IMAP server session already ended"),
            Self::Net(_) => f.write_str("IMAP server session failed"),
        }
    }
}

impl Error for ImapServerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Closed => None,
            Self::Net(err) => Some(err),
        }
    }
}

impl From<NetError> for ImapServerError {
    fn from(err: NetError) -> Self {
        Self::Net(err)
    }
}

/// A command the session cannot answer alone.
#[derive(Clone, Debug)]
pub struct ImapServerCommandParams {
    /// The command, whose tag its completion carries.
    pub command: Command<'static>,
    /// The extensions the client turned on so far.
    pub enabled: ImapServerEnabled,
}

/// Asks the answer to a command.
///
/// The command ends with the tagged completion carrying its tag: as long
/// as it is not among the responses, [`ImapServerCommandNext`] asks for
/// more.
pub enum ImapServerCommand {}

impl Request for ImapServerCommand {
    type Params = ImapServerCommandParams;
    type Output<'a> = Vec<Response<'static>>;
}

/// Asks what follows in the answer to the command of this tag.
pub enum ImapServerCommandNext {}

impl Request for ImapServerCommandNext {
    type Params = Tag<'static>;
    type Output<'a> = Vec<Response<'static>>;
}

/// The host's answer to credentials.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ImapServerVerdict {
    /// Accepts them.
    Accept,
    /// Rejects them, NO with the AUTHENTICATIONFAILED code.
    Reject,
    /// Refuses the command for a reason of the host, NO with this code and
    /// text: UNAVAILABLE when the host cannot check credentials, say.
    No {
        /// The response code (RFC 5530).
        code: Option<Code<'static>>,
        /// The text shown to the user.
        text: Text<'static>,
    },
    /// Ends the session with this BYE, the command left uncompleted.
    Bye(Bye<'static>),
}

/// The credentials of a LOGIN.
#[derive(Clone, Debug)]
pub struct ImapServerLoginParams {
    /// The user name.
    pub username: String,
    /// The password.
    pub password: SecretString,
}

/// Asks whether the credentials of a LOGIN are valid.
pub enum ImapServerLogin {}

impl Request for ImapServerLogin {
    type Params = ImapServerLoginParams;
    type Output<'a> = ImapServerVerdict;
}

/// Asks whether the credentials of an AUTHENTICATE are valid.
pub enum ImapServerAuthenticate {}

impl Request for ImapServerAuthenticate {
    type Params = SaslServerCredentials;
    type Output<'a> = ImapServerVerdict;
}

/// Tells that IDLE started, asking the untagged responses to push first.
///
/// Later ones go through [`ImapServerPush`].
pub enum ImapServerIdle {}

impl Request for ImapServerIdle {
    type Params = ();
    type Output<'a> = Vec<Response<'static>>;
}

/// Tells that the client ended IDLE, whose completion is written.
pub enum ImapServerIdleDone {}

impl Request for ImapServerIdleDone {
    type Params = ();
    type Output<'a> = ();
}

/// Asks what to write after the host interrupted a read: untagged data,
/// or a BYE closing the connection.
pub enum ImapServerPush {}

impl Request for ImapServerPush {
    type Params = ();
    type Output<'a> = Vec<Response<'static>>;
}

/// What serving a session asks of a host.
///
/// STARTTLS asks the server side of the handshake with no ALPN protocol:
/// the host brings its own certificate.
pub trait ImapServerIo:
    Yields<NetRead>
    + Yields<NetWrite>
    + Yields<NetTlsAccept>
    + Yields<ImapServerCommand>
    + Yields<ImapServerCommandNext>
    + Yields<ImapServerLogin>
    + Yields<ImapServerAuthenticate>
    + Yields<ImapServerIdle>
    + Yields<ImapServerIdleDone>
    + Yields<ImapServerPush>
{
}

impl<V> ImapServerIo for V where
    V: Yields<NetRead>
        + Yields<NetWrite>
        + Yields<NetTlsAccept>
        + Yields<ImapServerCommand>
        + Yields<ImapServerCommandNext>
        + Yields<ImapServerLogin>
        + Yields<ImapServerAuthenticate>
        + Yields<ImapServerIdle>
        + Yields<ImapServerIdleDone>
        + Yields<ImapServerPush>
{
}

vocab! {
    ImapServer, ImapServerYield, ImapServerOutput {
        Read(NetRead),
        Write(NetWrite),
        TlsAccept(NetTlsAccept),
        Command(ImapServerCommand),
        CommandNext(ImapServerCommandNext),
        Login(ImapServerLogin),
        Authenticate(ImapServerAuthenticate),
        Idle(ImapServerIdle),
        IdleDone(ImapServerIdleDone),
        Push(ImapServerPush),
    }
}

vocab! {
    ImapServerHost, ImapServerHostYield, ImapServerHostOutput {
        Command(ImapServerCommand),
        CommandNext(ImapServerCommandNext),
        Login(ImapServerLogin),
        Authenticate(ImapServerAuthenticate),
        Idle(ImapServerIdle),
        IdleDone(ImapServerIdleDone),
        Push(ImapServerPush),
    }
}

/// What only the host decides goes to [`ImapServerHost`], the network
/// requests to io-net's own slot.
macro_rules! host_route {
    ($($q:ty),* $(,)?) => {
        $(
            impl Route for $q {
                type Slot = ImapServerHost;
            }
        )*
    };
}

host_route!(
    ImapServerCommand,
    ImapServerCommandNext,
    ImapServerLogin,
    ImapServerAuthenticate,
    ImapServerIdle,
    ImapServerIdleDone,
    ImapServerPush,
);

/// I/O-free IMAP server session over one client connection.
pub struct ImapServerSession {
    opts: ImapServerSessionOptions,
    state: ImapServerState,
    enabled: ImapServerEnabled,
    tls: bool,
    fragmentizer: Fragmentizer,
    line_start: usize,
    in_literal: bool,
    eof: bool,
    served: bool,
    outbound: Vec<u8>,
}

impl ImapServerSession {
    /// Builds a session; serving it writes the greeting first.
    pub fn new(opts: ImapServerSessionOptions) -> Self {
        let state = if opts.preauth {
            ImapServerState::Authenticated
        } else {
            ImapServerState::NotAuthenticated
        };

        Self {
            fragmentizer: Fragmentizer::new(opts.max_command_len),
            tls: opts.tls,
            opts,
            state,
            enabled: ImapServerEnabled::default(),
            line_start: 0,
            in_literal: false,
            eof: false,
            served: false,
            outbound: Vec::new(),
        }
    }

    /// Returns the connection state.
    pub fn state(&self) -> &ImapServerState {
        &self.state
    }

    /// Returns the extensions turned on with ENABLE.
    pub fn enabled(&self) -> &ImapServerEnabled {
        &self.enabled
    }

    /// Returns whether the connection runs over TLS.
    pub fn tls(&self) -> bool {
        self.tls
    }

    /// Returns the capabilities advertised in the current state.
    pub fn capabilities(&self) -> Vec<Capability<'static>> {
        let mut caps = match self.state {
            ImapServerState::NotAuthenticated => match &self.opts.not_authenticated_capabilities {
                Some(caps) => caps.clone(),
                None => self.not_authenticated_capabilities(),
            },
            _ => match &self.opts.authenticated_capabilities {
                Some(caps) => caps.clone(),
                None => self.opts.capabilities.clone(),
            },
        };

        if !caps.contains(&Capability::Imap4Rev1) {
            caps.insert(0, Capability::Imap4Rev1);
        }

        caps
    }

    /// Serves the connection of `handle` until either side ends it: a
    /// LOGOUT, a BYE or the client closing the stream.
    ///
    /// A session serves once: serving it again fails with
    /// [`ImapServerError::Closed`], asking nothing.
    pub async fn serve<V: ImapServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
    ) -> Result<(), ImapServerError> {
        if mem::replace(&mut self.served, true) {
            return Err(ImapServerError::Closed);
        }

        self.greet();

        while let Received::Message = self.receive(io, handle, true).await? {
            self.command(io, handle).await?;
        }

        self.flush(io, handle).await?;
        debug!("closing the connection");
        Ok(())
    }

    /// Receives one message, a command when `literals` are allowed or else
    /// a lone line, writing what is pending before each read.
    async fn receive<V: ImapServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
        literals: bool,
    ) -> Result<Received, ImapServerError> {
        while self.state != ImapServerState::Logout {
            match self.frame(literals) {
                Frame::Message => return Ok(Received::Message),
                Frame::Invalid => return Ok(Received::Invalid),
                Frame::Abuse(text) => {
                    debug!("client abuse: {text}");
                    self.bye(text);
                }
                Frame::Wait => {
                    self.flush(io, handle).await?;

                    if self.eof {
                        break;
                    }

                    self.read(io, handle).await?;
                }
            }
        }

        Ok(Received::End)
    }

    async fn read<V: ImapServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
    ) -> Result<(), ImapServerError> {
        let fragmentizer = &mut self.fragmentizer;

        let read = io.read(handle, |mut view| {
            let bytes = view.data();
            trace!("read {} octets", bytes.len());
            fragmentizer.enqueue_bytes(bytes);
            view.consume(bytes.len());
            view.eof()
        });

        match read.await {
            Ok(eof) => {
                if eof {
                    debug!("client closed the connection");
                }

                self.eof = eof;
            }
            Err(NetError::Interrupted) => {
                let push = io.r#yield::<ImapServerPush, _, _>((), |responses| responses);
                let responses = push.await;
                self.respond(responses, None);
            }
            Err(err) => return Err(err.into()),
        }

        Ok(())
    }

    /// Writes what is pending, if anything.
    async fn flush<V: ImapServerIo>(&mut self, io: Io<V>, handle: Handle) -> Result<(), NetError> {
        if self.outbound.is_empty() {
            return Ok(());
        }

        io.write_owned(handle, mem::take(&mut self.outbound)).await
    }

    fn not_authenticated_capabilities(&self) -> Vec<Capability<'static>> {
        let mut caps = self.opts.capabilities.clone();

        if self.opts.starttls && !self.tls {
            caps.push(Capability::StartTls);
        }

        if self.login_disabled() {
            caps.push(Capability::LoginDisabled);
            return caps;
        }

        for mechanism in &self.opts.auth_mechanisms {
            caps.push(Capability::Auth(match mechanism {
                SaslServerMechanism::Plain => AuthMechanism::Plain,
                SaslServerMechanism::Login => AuthMechanism::Login,
            }));
        }

        if !self.opts.auth_mechanisms.is_empty() {
            caps.push(Capability::SaslIr);
        }

        caps
    }

    fn login_disabled(&self) -> bool {
        self.opts.login_disabled && !self.tls
    }

    fn capability_code(&self) -> Code<'static> {
        let caps = self.capabilities();
        Code::Capability(Vec1::try_from(caps).unwrap_or(Vec1::from(Capability::Imap4Rev1)))
    }

    fn greet(&mut self) {
        let kind = match self.state {
            ImapServerState::NotAuthenticated => GreetingKind::Ok,
            _ => GreetingKind::PreAuth,
        };

        let text = Text::try_from(self.opts.greeting.clone())
            .unwrap_or(Text::unvalidated("IMAP server ready"));

        let greeting = Greeting {
            kind,
            code: Some(self.capability_code()),
            text,
        };

        debug!("greet the client");
        self.outbound
            .extend(GreetingCodec::new().encode(&greeting).dump());
    }

    fn write(&mut self, response: &Response<'_>) {
        self.outbound
            .extend(ResponseCodec::new().encode(response).dump());
    }

    fn status(
        &mut self,
        tag: Option<Tag<'static>>,
        kind: StatusKind,
        code: Option<Code<'static>>,
        text: &'static str,
    ) {
        let body = StatusBody {
            kind,
            code,
            text: Text::unvalidated(text),
        };

        let status = match tag {
            Some(tag) => Status::Tagged(Tagged { tag, body }),
            None => Status::Untagged(body),
        };

        self.write(&Response::Status(status));
    }

    fn bye(&mut self, text: &'static str) {
        let bye = Bye {
            code: None,
            text: Text::unvalidated(text),
        };

        self.write(&Response::Status(Status::Bye(bye)));
        self.state = ImapServerState::Logout;
    }

    fn frame(&mut self, literals: bool) -> Frame {
        let max_line_len = self.opts.max_line_len as usize;

        loop {
            let Some(fragment) = self.fragmentizer.progress() else {
                if !self.in_literal {
                    let len = self.fragmentizer.message_bytes().len();
                    let partial = len.saturating_sub(self.line_start);

                    if partial > max_line_len || self.fragmentizer.is_max_message_size_exceeded() {
                        return Frame::Abuse("Line too long");
                    }
                }

                return Frame::Wait;
            };

            match fragment {
                FragmentInfo::Line {
                    start,
                    end,
                    announcement,
                    ..
                } => {
                    if end - start > max_line_len {
                        return Frame::Abuse("Line too long");
                    }

                    let Some(announcement) = announcement else {
                        self.line_start = 0;
                        self.in_literal = false;

                        if self.fragmentizer.is_max_message_size_exceeded() {
                            return Frame::Abuse("Command too long");
                        }

                        return Frame::Message;
                    };

                    if !literals {
                        self.fragmentizer.skip_message();
                        self.line_start = 0;
                        return Frame::Invalid;
                    }

                    let length = announcement.length;
                    let (max_literal_len, max_command_len) = match self.state {
                        ImapServerState::NotAuthenticated => {
                            let lines = self.opts.max_line_len.saturating_mul(4);
                            (
                                self.opts.max_literal_len.min(self.opts.max_line_len),
                                self.opts.max_command_len.min(lines),
                            )
                        }
                        _ => (self.opts.max_literal_len, self.opts.max_command_len),
                    };
                    let total = self.fragmentizer.message_bytes().len() as u64 + length as u64;
                    let too_large = length > max_literal_len || total > max_command_len as u64;
                    let tag = self.fragmentizer.decode_tag().map(IntoStatic::into_static);

                    match announcement.mode {
                        LiteralMode::Sync if too_large => {
                            debug!("refuse a literal of {length} octets");
                            self.status(tag, StatusKind::Bad, None, "Literal too large");
                            self.fragmentizer.skip_message();
                            self.line_start = 0;
                        }
                        LiteralMode::Sync => {
                            trace!("accept a literal of {length} octets");
                            let cont =
                                CommandContinuationRequest::basic(None, "Ready for literal data")
                                    .unwrap_or(CommandContinuationRequest::base64(Vec::new()));
                            self.write(&Response::CommandContinuationRequest(cont));
                            self.in_literal = true;
                        }
                        LiteralMode::NonSync => {
                            let caps = self.capabilities();
                            let allowed = caps.contains(&Capability::LiteralPlus)
                                || (caps.contains(&Capability::LiteralMinus)
                                    && length <= LITERAL_MINUS_MAX_LEN);

                            if too_large || !allowed {
                                debug!("refuse a non-synchronising literal of {length} octets");
                                self.status(tag, StatusKind::Bad, None, "Literal too large");
                                return Frame::Abuse("Literal too large");
                            }

                            trace!("accept a non-synchronising literal of {length} octets");
                            self.in_literal = true;
                        }
                    }
                }
                FragmentInfo::Literal { end, .. } => {
                    self.in_literal = false;
                    self.line_start = end;
                }
            }
        }
    }

    async fn command<V: ImapServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
    ) -> Result<(), ImapServerError> {
        let command = match self.fragmentizer.decode_message(&CommandCodec::new()) {
            Ok(command) => command.into_static(),
            Err(_) => {
                let tag = self.fragmentizer.decode_tag().map(IntoStatic::into_static);
                debug!("invalid command");
                self.status(tag, StatusKind::Bad, None, "Invalid command");
                return Ok(());
            }
        };

        debug!("command {}", command.body.name());

        if !self.allows(&command.body) {
            debug!("command {} invalid in this state", command.body.name());
            let tag = Some(command.tag);
            self.status(tag, StatusKind::Bad, None, "Command invalid in this state");
            return Ok(());
        }

        let Command { tag, body } = command;

        match body {
            CommandBody::Capability => {
                let caps = self.capabilities();
                let caps = Vec1::try_from(caps).unwrap_or(Vec1::from(Capability::Imap4Rev1));
                self.write(&Response::Data(Data::Capability(caps)));
                self.status(Some(tag), StatusKind::Ok, None, "CAPABILITY completed");
            }
            CommandBody::Logout => {
                self.bye("Logging out");
                self.status(Some(tag), StatusKind::Ok, None, "LOGOUT completed");
            }
            CommandBody::StartTLS => {
                if !self.opts.starttls || self.tls {
                    self.status(Some(tag), StatusKind::Bad, None, "STARTTLS unavailable");
                    return Ok(());
                }

                self.status(Some(tag), StatusKind::Ok, None, "Begin TLS negotiation now");
                self.fragmentizer = Fragmentizer::new(self.opts.max_command_len);
                self.line_start = 0;
                self.in_literal = false;

                self.flush(io, handle).await?;
                io.tls_accept(handle, Vec::new()).await?;

                debug!("stream upgraded to TLS");
                self.tls = true;
            }
            CommandBody::Login { username, password } => {
                if self.login_disabled() {
                    let code = Some(code_other("PRIVACYREQUIRED"));
                    self.status(Some(tag), StatusKind::No, code, "LOGIN disabled");
                    return Ok(());
                }

                let username = String::from_utf8(username.as_ref().to_vec());
                let password = String::from_utf8(password.declassify().as_ref().to_vec());

                let (Ok(username), Ok(password)) = (username, password) else {
                    self.status(
                        Some(tag),
                        StatusKind::Bad,
                        None,
                        "Credentials are not UTF-8",
                    );
                    return Ok(());
                };

                let params = ImapServerLoginParams {
                    username,
                    password: SecretString::from(password),
                };

                self.flush(io, handle).await?;

                let check = io.r#yield::<ImapServerLogin, _, _>(params, |verdict| verdict);

                match check.await {
                    ImapServerVerdict::Accept => self.authenticated(tag, "LOGIN completed"),
                    refusal => self.refused(tag, refusal),
                }
            }
            CommandBody::Authenticate {
                mechanism,
                initial_response,
            } => {
                let name = mechanism.to_string();
                let mechanism = SaslServerMechanism::from_name(&name)
                    .filter(|mechanism| self.opts.auth_mechanisms.contains(mechanism));

                let Some(mechanism) = mechanism else {
                    self.status(Some(tag), StatusKind::No, None, "Unsupported mechanism");
                    return Ok(());
                };

                if self.login_disabled() {
                    let code = Some(code_other("PRIVACYREQUIRED"));
                    self.status(Some(tag), StatusKind::No, code, "AUTHENTICATE disabled");
                    return Ok(());
                }

                let initial_response = initial_response.map(|ir| ir.declassify().to_vec());
                self.authenticate(io, handle, tag, mechanism, initial_response)
                    .await?;
            }
            CommandBody::Enable { capabilities } => {
                let enabled = self.enable(capabilities.into_inner());
                let data = Data::Enabled {
                    capabilities: enabled,
                };
                self.write(&Response::Data(data));
                self.status(Some(tag), StatusKind::Ok, None, "ENABLE completed");
            }
            CommandBody::Idle => {
                let cont = CommandContinuationRequest::basic(None, "idling")
                    .unwrap_or(CommandContinuationRequest::base64(Vec::new()));
                self.write(&Response::CommandContinuationRequest(cont));
                self.idle(io, handle, tag).await?;
            }
            body => {
                let transition = match &body {
                    CommandBody::Select { mailbox, .. } => Transition::Select {
                        mailbox: mailbox.clone(),
                        read_only: false,
                    },
                    CommandBody::Examine { mailbox, .. } => Transition::Select {
                        mailbox: mailbox.clone(),
                        read_only: true,
                    },
                    CommandBody::Close | CommandBody::Unselect => Transition::Deselect,
                    _ => Transition::None,
                };

                self.answer(io, handle, Command { tag, body }, transition)
                    .await?;
            }
        }

        Ok(())
    }

    /// Has the host answer `command` up to its tagged completion, then
    /// moves the connection state.
    async fn answer<V: ImapServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
        command: Command<'static>,
        transition: Transition,
    ) -> Result<(), ImapServerError> {
        self.flush(io, handle).await?;

        let tag = command.tag.clone();
        let enabled = self.enabled;
        let params = ImapServerCommandParams { command, enabled };
        let first = io.r#yield::<ImapServerCommand, _, _>(params, |responses| responses);
        let mut responses = first.await;

        let body = loop {
            if let Some(body) = self.respond(responses, Some(&tag)) {
                break body;
            }

            if self.state == ImapServerState::Logout {
                return Ok(());
            }

            self.flush(io, handle).await?;

            let tag = tag.clone();
            let next = io.r#yield::<ImapServerCommandNext, _, _>(tag, |responses| responses);
            responses = next.await;
        };

        if self.state == ImapServerState::Logout {
            return Ok(());
        }

        match (transition, body.kind) {
            (Transition::Select { mailbox, read_only }, StatusKind::Ok) => {
                let read_only = read_only || matches!(body.code, Some(Code::ReadOnly));
                debug!("mailbox selected");
                self.state = ImapServerState::Selected { mailbox, read_only };
            }
            (Transition::Select { .. }, StatusKind::No)
            | (Transition::Deselect, StatusKind::Ok) => {
                debug!("mailbox deselected");
                self.state = ImapServerState::Authenticated;
            }
            _ => {}
        }

        Ok(())
    }

    /// Idles until the client sends a line, DONE or not.
    async fn idle<V: ImapServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
        tag: Tag<'static>,
    ) -> Result<(), ImapServerError> {
        self.flush(io, handle).await?;

        let start = io.r#yield::<ImapServerIdle, _, _>((), |responses| responses);
        let responses = start.await;
        self.respond(responses, None);

        let done = match self.receive(io, handle, false).await? {
            Received::End => return Ok(()),
            Received::Invalid => false,
            Received::Message => {
                let done = self.fragmentizer.decode_message(&IdleDoneCodec::new());
                done.is_ok()
            }
        };

        if !done {
            debug!("invalid IDLE termination");
            self.status(Some(tag), StatusKind::Bad, None, "Expected DONE");
            return Ok(());
        }

        debug!("idle done");
        self.status(Some(tag), StatusKind::Ok, None, "IDLE terminated");
        self.flush(io, handle).await?;
        io.r#yield::<ImapServerIdleDone, _, _>((), |()| ()).await;
        Ok(())
    }

    /// Runs a SASL exchange, one continuation request and one line per
    /// challenge, up to the verdict of the host.
    async fn authenticate<V: ImapServerIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
        tag: Tag<'static>,
        mechanism: SaslServerMechanism,
        initial: Option<Vec<u8>>,
    ) -> Result<(), ImapServerError> {
        let sasl = pin!(sasl_server(
            Io::<SaslServerVocab>::new(),
            mechanism,
            initial
        ));
        let mut sasl = Pump::<SaslServerVocab, _, _>::new(sasl, ReadBufferNone::default());
        let mut verdict = ImapServerVerdict::Reject;

        let result = loop {
            let (request, answer) = match sasl.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(result) => break result,
            };

            match request {
                SaslServerYield::Challenge(challenge) => {
                    trace!("send a SASL challenge");
                    let cont = CommandContinuationRequest::base64(challenge);
                    self.write(&Response::CommandContinuationRequest(cont));

                    let response = match self.receive(io, handle, false).await? {
                        Received::End => return Ok(()),
                        Received::Invalid => None,
                        Received::Message => self.sasl_response(),
                    };

                    let Some(response) = response else {
                        debug!("invalid SASL response");
                        self.status(Some(tag), StatusKind::Bad, None, "Invalid SASL response");
                        return Ok(());
                    };

                    answer.reply(SaslServerReply::Challenge(response));
                }
                SaslServerYield::Verify(creds) => {
                    self.flush(io, handle).await?;
                    let check = io.r#yield::<ImapServerAuthenticate, _, _>(creds, |v| v);
                    verdict = check.await;

                    let accepted = verdict == ImapServerVerdict::Accept;
                    answer.reply(SaslServerReply::Verify(accepted));
                }
            }
        };

        match result {
            Ok(_) => self.authenticated(tag, "AUTHENTICATE completed"),
            Err(SaslServerError::Rejected) => self.refused(tag, verdict),
            Err(SaslServerError::Cancelled) => {
                self.status(Some(tag), StatusKind::Bad, None, "AUTHENTICATE cancelled");
            }
            Err(err) => {
                debug!("{err}");
                self.status(Some(tag), StatusKind::Bad, None, "Invalid SASL response");
            }
        }

        Ok(())
    }

    /// Decodes the received line as a SASL response, `None` when it is not.
    fn sasl_response(&mut self) -> Option<SaslClientResponse> {
        let codec = AuthenticateDataCodec::new();

        match self.fragmentizer.decode_message(&codec).ok()? {
            AuthenticateData::Continue(data) => {
                Some(SaslClientResponse::Response(data.declassify().to_vec()))
            }
            AuthenticateData::Cancel => Some(SaslClientResponse::Cancel),
        }
    }

    fn allows(&self, body: &CommandBody<'_>) -> bool {
        let state = &self.state;
        let not_authenticated = matches!(state, ImapServerState::NotAuthenticated);
        let authenticated = matches!(state, ImapServerState::Authenticated);
        let selected = matches!(state, ImapServerState::Selected { .. });

        match body {
            CommandBody::Capability
            | CommandBody::Noop
            | CommandBody::Logout
            | CommandBody::Id { .. } => true,
            CommandBody::StartTLS
            | CommandBody::Authenticate { .. }
            | CommandBody::Login { .. } => not_authenticated,
            CommandBody::Enable { .. } => authenticated,
            CommandBody::Select { .. }
            | CommandBody::Examine { .. }
            | CommandBody::Create { .. }
            | CommandBody::Delete { .. }
            | CommandBody::Rename { .. }
            | CommandBody::Subscribe { .. }
            | CommandBody::Unsubscribe { .. }
            | CommandBody::List { .. }
            | CommandBody::Lsub { .. }
            | CommandBody::Status { .. }
            | CommandBody::Append { .. }
            | CommandBody::Idle
            | CommandBody::Namespace
            | CommandBody::GetQuota { .. }
            | CommandBody::GetQuotaRoot { .. }
            | CommandBody::SetQuota { .. }
            | CommandBody::GetMetadata { .. }
            | CommandBody::SetMetadata { .. }
            | CommandBody::Compress { .. } => authenticated || selected,
            _ => selected,
        }
    }

    fn enable(
        &mut self,
        requested: Vec<CapabilityEnable<'static>>,
    ) -> Vec<CapabilityEnable<'static>> {
        let caps = self.capabilities();
        let mut enabled = Vec::new();

        for capability in requested {
            let name = capability.to_string();

            let turned_on = match &capability {
                CapabilityEnable::CondStore if caps.contains(&Capability::CondStore) => {
                    !mem::replace(&mut self.enabled.condstore, true)
                }
                CapabilityEnable::Utf8(Utf8Kind::Accept)
                    if caps.contains(&Capability::Utf8(Utf8Kind::Accept)) =>
                {
                    !mem::replace(&mut self.enabled.utf8_accept, true)
                }
                CapabilityEnable::Other(_)
                    if name.eq_ignore_ascii_case("QRESYNC")
                        && caps.contains(&Capability::QResync) =>
                {
                    self.enabled.condstore = true;
                    !mem::replace(&mut self.enabled.qresync, true)
                }
                CapabilityEnable::Other(_)
                    if name.eq_ignore_ascii_case("IMAP4REV2")
                        && caps
                            .iter()
                            .any(|cap| cap.to_string().eq_ignore_ascii_case("IMAP4REV2")) =>
                {
                    !mem::replace(&mut self.enabled.imap4rev2, true)
                }
                _ => false,
            };

            if turned_on {
                trace!("enable {name}");
                enabled.push(capability);
            }
        }

        enabled
    }

    fn authenticated(&mut self, tag: Tag<'static>, text: &'static str) {
        debug!("client authenticated");
        self.state = ImapServerState::Authenticated;
        let code = Some(self.capability_code());
        self.status(Some(tag), StatusKind::Ok, code, text);
    }

    /// Writes the refusal of credentials, a BYE ending the session.
    fn refused(&mut self, tag: Tag<'static>, verdict: ImapServerVerdict) {
        let (code, text) = match verdict {
            ImapServerVerdict::Accept | ImapServerVerdict::Reject => {
                let code = Some(code_other("AUTHENTICATIONFAILED"));
                (code, Text::unvalidated("Authentication failed"))
            }
            ImapServerVerdict::No { code, text } => (code, text),
            ImapServerVerdict::Bye(bye) => {
                self.respond(vec![Response::Status(Status::Bye(bye))], None);
                return;
            }
        };

        let body = StatusBody {
            kind: StatusKind::No,
            code,
            text,
        };

        self.write(&Response::Status(Status::Tagged(Tagged { tag, body })));
    }

    /// Writes `responses`, a BYE ending the session, and returns the
    /// completion of the pending command when it is among them.
    fn respond(
        &mut self,
        responses: Vec<Response<'static>>,
        pending: Option<&Tag<'static>>,
    ) -> Option<StatusBody<'static>> {
        let mut completion = None;

        for response in responses {
            self.write(&response);

            match response {
                Response::Status(Status::Bye(_)) => {
                    debug!("host said bye");
                    self.state = ImapServerState::Logout;
                }
                Response::Status(Status::Tagged(tagged))
                    if completion.is_none() && pending == Some(&tagged.tag) =>
                {
                    completion = Some(tagged.body);
                }
                _ => {}
            }
        }

        completion
    }
}

/// What [`ImapServerSession::receive`] received.
enum Received {
    /// A whole message, left in the fragmentizer.
    Message,
    /// A line announcing a literal where none is allowed.
    Invalid,
    /// Nothing more: the session is over.
    End,
}

enum Transition {
    None,
    Select {
        mailbox: Mailbox<'static>,
        read_only: bool,
    },
    Deselect,
}

enum Frame {
    Message,
    Invalid,
    Wait,
    Abuse(&'static str),
}

fn code_other(code: &'static str) -> Code<'static> {
    Code::Other(CodeOther::unvalidated(code.as_bytes()))
}

#[cfg(test)]
mod tests {
    use io_free::{buffer::Handle, io::Io};

    use crate::server::*;

    /// A multi-thread runtime moves a session between threads while it
    /// waits.
    #[test]
    fn serving_is_send() {
        fn send<T: Send>(_: &T) {}

        let mut session = ImapServerSession::new(ImapServerSessionOptions::default());
        send(&session.serve(Io::<ImapServer>::new(), Handle(0)));
    }
}
