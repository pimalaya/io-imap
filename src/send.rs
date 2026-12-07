//! The command exchange every IMAP coroutine runs on: asks the tag of
//! the command, writes it (a synchronising literal only once the server
//! asked for it), then reads responses until the command's own
//! completion.
//!
//! Responses are framed in the host's read buffer and consumed one by
//! one, so the bytes past a completion stay unread for the next exchange
//! on the stream.
//!
//! A command with no failure of its own fails with [`ImapCommandError`],
//! which names it and holds how it failed, an [`ImapCommandFailure`]: the
//! NO or BAD that refused it, the BYE that closed the session, its
//! missing completion, or the exchange that failed.

use core::{error::Error, fmt, mem, num::NonZeroU32};

use alloc::{
    boxed::Box,
    string::{String, ToString},
    vec::Vec,
};

use imap_codec::{
    CommandCodec, ResponseCodec,
    decode::Decoder,
    encode::{Encoder, Fragment},
    imap_types::{
        IntoStatic,
        command::{Command, CommandBody},
        core::{LiteralMode, Tag, Text, Vec1},
        fetch::MessageDataItem,
        response::{
            Bye, Code, CommandContinuationRequest, Data, Response, Status, StatusBody, StatusKind,
            Tagged,
        },
        secret::Secret,
        utils::escape_byte_string,
    },
};
use io_free::{
    io::Io,
    net::{Handle, NetError},
};
use log::{debug, trace};

use crate::coroutine::{ImapIo, ImapTagNext};

/// Largest number of octets of one response, by default: 100 MiB.
///
/// A FETCH of a whole message is one response, so this bounds the
/// largest message a buffered FETCH reads; the streamed FETCH reads
/// bodies past it.
pub const IMAP_MAX_MESSAGE_LEN: usize = 100 * 1024 * 1024;

/// Failure causes of a command exchange.
#[derive(Clone, Debug)]
pub enum ImapSendError {
    /// The stream reached EOF before the tagged response arrived.
    Eof,
    /// A response could not be decoded; carries its first octets.
    DecodingFailure(Secret<Box<[u8]>>),
    /// A response grew past [`ImapSendBudget::message`] octets before it
    /// ended; carries its first octets.
    MessageTooLong(Secret<Box<[u8]>>),
    /// The untagged responses collected before the completion exceeded
    /// the given budget.
    ResponseTooLong(ImapSendBudget),
    /// The host failed a network request.
    ///
    /// The stream is then mid-exchange, an interruption included: close
    /// it.
    Net(NetError),
}

impl fmt::Display for ImapSendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Eof => f.write_str("Reached unexpected EOF on IMAP stream"),
            Self::DecodingFailure(_) => f.write_str("Decode IMAP response error"),
            Self::MessageTooLong(_) => {
                f.write_str("Parse IMAP response error: message is too long")
            }
            Self::ResponseTooLong(budget) => write!(
                f,
                "Read IMAP response error: over {} responses or {} octets",
                budget.responses, budget.octets
            ),
            Self::Net(_) => f.write_str("IMAP command failed"),
        }
    }
}

impl Error for ImapSendError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Net(err) => Some(err),
            _ => None,
        }
    }
}

impl From<NetError> for ImapSendError {
    fn from(err: NetError) -> Self {
        Self::Net(err)
    }
}

impl ImapSendError {
    /// Turns the failure of a read into an IMAP one, EOF included.
    pub(crate) fn read(err: NetError) -> Self {
        match err {
            NetError::Eof => Self::Eof,
            err => Self::Net(err),
        }
    }
}

/// A NO or BAD completion: its kind, its response code and its text.
///
/// Shared by the command errors, so a caller reads the response code
/// instead of parsing the text. Displays as the text alone.
///
/// Refs: <https://datatracker.ietf.org/doc/html/rfc3501#section-7.1>
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImapStatusError {
    /// Whether the server answered NO or BAD.
    pub kind: StatusKind,
    /// The response code, such as `AUTHENTICATIONFAILED` or `TRYCREATE`.
    pub code: Option<Code<'static>>,
    /// The human-readable text.
    pub text: String,
}

impl From<StatusBody<'static>> for ImapStatusError {
    fn from(body: StatusBody<'static>) -> Self {
        Self {
            kind: body.kind,
            code: body.code,
            text: body.text.to_string(),
        }
    }
}

impl ImapStatusError {
    /// The response code as spelled on the wire, without its brackets,
    /// such as `COPYUID 7 1:3 4:6`.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc3501#section-7.1>
    pub fn code_bytes(&self) -> Option<Vec<u8>> {
        let body = StatusBody {
            kind: StatusKind::Ok,
            code: Some(self.code.clone()?),
            text: Text::unvalidated("x"),
        };

        let response = Response::Status(Status::Untagged(body));
        let bytes = ResponseCodec::new().encode(&response).dump();

        Some(bytes[b"* OK [".len()..bytes.len() - b"] x\r\n".len()].to_vec())
    }
}

impl fmt::Display for ImapStatusError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// The failure of a command: which one, and how it failed.
///
/// It is the error of every command with no failure of its own, and what
/// the others hold in a variant.
#[derive(Clone, Debug)]
pub struct ImapCommandError {
    /// The command as its failure names it, such as `SELECT`: a label
    /// for the message, not a key to match on.
    pub command: &'static str,
    /// How the command failed.
    pub failure: ImapCommandFailure,
}

impl fmt::Display for ImapCommandError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let command = self.command;

        match &self.failure {
            ImapCommandFailure::No(status) => write!(f, "IMAP {command} failed: NO {status}"),
            ImapCommandFailure::Bad(status) => write!(f, "IMAP {command} failed: BAD {status}"),
            ImapCommandFailure::Bye(text) => write!(f, "IMAP {command} failed: BYE {text}"),
            ImapCommandFailure::MissingTagged => write!(
                f,
                "IMAP {command} failed: server did not return a tagged response"
            ),
            ImapCommandFailure::Send(_) => write!(f, "IMAP {command} failed"),
        }
    }
}

impl Error for ImapCommandError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.failure {
            ImapCommandFailure::Send(err) => Some(err),
            ImapCommandFailure::No(_)
            | ImapCommandFailure::Bad(_)
            | ImapCommandFailure::Bye(_)
            | ImapCommandFailure::MissingTagged => None,
        }
    }
}

impl ImapCommandError {
    /// The status of the NO or BAD that refused the command.
    pub fn status(&self) -> Option<&ImapStatusError> {
        match &self.failure {
            ImapCommandFailure::No(status) | ImapCommandFailure::Bad(status) => Some(status),
            ImapCommandFailure::Bye(_)
            | ImapCommandFailure::MissingTagged
            | ImapCommandFailure::Send(_) => None,
        }
    }

    /// Whether the server closed the session with BYE.
    pub fn is_bye(&self) -> bool {
        match &self.failure {
            ImapCommandFailure::Bye(_) => true,
            ImapCommandFailure::No(_)
            | ImapCommandFailure::Bad(_)
            | ImapCommandFailure::MissingTagged
            | ImapCommandFailure::Send(_) => false,
        }
    }
}

/// How a command fails.
#[derive(Clone, Debug)]
pub enum ImapCommandFailure {
    /// The server rejected the command with a NO response; its status
    /// is boxed to keep the error small.
    No(Box<ImapStatusError>),
    /// The server rejected the command with a BAD response; its status
    /// is boxed to keep the error small.
    Bad(Box<ImapStatusError>),
    /// The server closed the session with an untagged BYE.
    Bye(String),
    /// The exchange ended without a tagged response from the server.
    MissingTagged,
    /// The underlying send/receive exchange failed (EOF, decode, framing).
    Send(ImapSendError),
}

/// The result of a command, with what its response held beside it.
#[derive(Clone, Debug, Default)]
pub struct ImapCommandOutput<T> {
    /// The result of the command.
    pub data: T,
    /// The texts of the `ALERT` response codes, to show to the user.
    pub alerts: Vec<String>,
    /// The untagged responses skipped for not decoding, and the ones a
    /// FETCH could not place (see `imap_message_fetch`, re-encoded), as
    /// raw bytes: data the result may be missing.
    pub skipped: Vec<Secret<Box<[u8]>>>,
    /// The FETCH responses recovered in part, naming the items missing
    /// from the data.
    pub partial: Vec<ImapFetchPartial>,
}

/// A FETCH response whose items decoded only in part.
///
/// The items that decoded join the data of the command under `seq`.
#[derive(Clone, Debug)]
pub struct ImapFetchPartial {
    /// The sequence number of the message.
    pub seq: NonZeroU32,
    /// The UID of the message, when its `UID` item decoded.
    pub uid: Option<NonZeroU32>,
    /// The items that did not decode, in the order sent.
    pub failed: Vec<ImapFetchFailedItem>,
}

/// An item of a FETCH response that did not decode.
#[derive(Clone, Debug)]
pub struct ImapFetchFailedItem {
    /// The name of the item as sent, such as `BODY[HEADER]<0>`, read
    /// lossily as UTF-8.
    pub name: String,
    /// The raw bytes of the item, its name and its value.
    pub raw: Secret<Box<[u8]>>,
}

/// Bounds on what one exchange reads.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ImapSendBudget {
    /// Largest number of responses collected.
    pub responses: usize,
    /// Largest number of octets these responses add up to on the wire.
    pub octets: usize,
    /// Largest number of octets of one response, its literals included.
    pub message: usize,
}

impl ImapSendBudget {
    /// Budget of the commands sent before authentication, which are
    /// answered in a handful of lines.
    pub const PRE_AUTH: Self = Self {
        responses: 1024,
        octets: 1024 * 1024,
        message: 1024 * 1024,
    };
}

impl Default for ImapSendBudget {
    fn default() -> Self {
        Self {
            responses: 16 * 1024 * 1024,
            octets: 1024 * 1024 * 1024,
            message: IMAP_MAX_MESSAGE_LEN,
        }
    }
}

/// Sends `body` and reads until its completion, within the default
/// budget.
///
/// Asks the tag of the command first. The command is dropped once
/// encoded, each literal written as a request of its own, uncopied: a
/// synchronising literal only once the server asked for it with a
/// continuation request, the exchange ending with the literal unsent when
/// a completion or a BYE comes instead.
///
/// A BYE ends the exchange, but for a LOGOUT, whose BYE precedes its
/// completion (RFC 3501 §6.1.3): it reads on to that completion, or to
/// the end of the stream.
pub async fn imap_send<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    body: CommandBody<'_>,
) -> Result<ImapSendOutput, ImapSendError> {
    imap_send_with(io, handle, body, ImapSendBudget::default()).await
}

/// Sends `body` and reads until its completion, within `budget`.
///
/// See [`imap_send`].
pub async fn imap_send_with<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    body: CommandBody<'_>,
    budget: ImapSendBudget,
) -> Result<ImapSendOutput, ImapSendError> {
    let logout = matches!(body, CommandBody::Logout);
    let tag = io.r#yield::<ImapTagNext, _, _>((), |tag| tag).await;

    let command = Command {
        tag: tag.clone(),
        body,
    };
    let fragments = CommandCodec::new().encode(&command);
    drop(command);

    let mut exchange = ImapExchange::new(tag, budget, logout);
    exchange.drain(io, handle).await?;
    exchange.send(io, handle, fragments).await?;
    Ok(exchange.finish())
}

/// Sends `message`, which carries no tag of its own, and reads until the
/// completion of the command tagged `tag`, within `budget`.
///
/// For the messages continuing a command: SASL continuation data, IDLE
/// DONE.
pub async fn imap_send_message<V: ImapIo, E: Encoder>(
    io: Io<V>,
    handle: Handle,
    encoder: &E,
    message: &E::Message<'_>,
    tag: Tag<'static>,
    budget: ImapSendBudget,
) -> Result<ImapSendOutput, ImapSendError> {
    let fragments = encoder.encode(message);
    let mut exchange = ImapExchange::new(tag, budget, false);
    exchange.send(io, handle, fragments).await?;
    Ok(exchange.finish())
}

/// Reads until the completion of the command tagged `tag`, within
/// `budget`, writing nothing.
///
/// For a command whose bytes were written apart, such as the literal of a
/// streamed APPEND.
pub async fn imap_receive<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    tag: Tag<'static>,
    budget: ImapSendBudget,
) -> Result<ImapSendOutput, ImapSendError> {
    let mut exchange = ImapExchange::new(tag, budget, false);
    exchange.read(io, handle).await?;
    Ok(exchange.finish())
}

/// Sends `body` within the default budget and returns its exchange on
/// its tagged OK, or the failure of the command.
///
/// See [`imap_send_ok_with`].
pub(crate) async fn imap_send_ok<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    body: CommandBody<'_>,
) -> Result<ImapSendOutput, ImapCommandError> {
    imap_send_ok_with(io, handle, body, ImapSendBudget::default()).await
}

/// Sends `body` within `budget` and returns its exchange on its tagged
/// OK, or the failure of the command: its exchange that failed, its BYE,
/// its missing completion, its NO or BAD.
///
/// It names the command in the failure, a UID EXPUNGE as such: nothing
/// else builds the error of a command with no failure of its own.
pub(crate) async fn imap_send_ok_with<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    body: CommandBody<'_>,
    budget: ImapSendBudget,
) -> Result<ImapSendOutput, ImapCommandError> {
    let command = match &body {
        CommandBody::ExpungeUid { .. } => "UID EXPUNGE",
        body => body.name(),
    };

    let sent = imap_send_with(io, handle, body, budget).await;
    let out = sent.map_err(|err| ImapCommandError {
        command,
        failure: ImapCommandFailure::Send(err),
    })?;
    out.completed(command)?;

    Ok(out)
}

/// The responses of one command, read until its completion.
pub(crate) struct ImapExchange {
    tag: Tag<'static>,
    codec: ResponseCodec,
    budget: ImapSendBudget,
    logout: bool,
    octets: usize,
    responses: usize,
    data: Vec<Data<'static>>,
    untagged: Vec<StatusBody<'static>>,
    skipped: Vec<Secret<Box<[u8]>>>,
    partial: Vec<ImapFetchPartial>,
    tagged: Option<Tagged<'static>>,
    bye: Option<Bye<'static>>,
    continuation_request: Option<CommandContinuationRequest<'static>>,
}

impl ImapExchange {
    /// An exchange of the command tagged `tag`; a LOGOUT reads past BYE.
    pub(crate) fn new(tag: Tag<'static>, budget: ImapSendBudget, logout: bool) -> Self {
        Self {
            tag,
            codec: ResponseCodec::new(),
            budget,
            logout,
            octets: 0,
            responses: 0,
            data: Vec::new(),
            untagged: Vec::new(),
            skipped: Vec::new(),
            partial: Vec::new(),
            tagged: None,
            bye: None,
            continuation_request: None,
        }
    }

    /// Writes `fragments` and reads until the completion: each run of
    /// lines in one write, each literal in a write of its own, a
    /// synchronising literal once a continuation request released it.
    async fn send<V: ImapIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
        fragments: impl Iterator<Item = Fragment>,
    ) -> Result<(), ImapSendError> {
        let mut line = Vec::new();

        for fragment in fragments {
            match fragment {
                Fragment::Line { data } => line.extend(data),
                Fragment::Literal {
                    data,
                    mode: LiteralMode::NonSync,
                } => {
                    io.write_owned(handle, mem::take(&mut line)).await?;
                    io.write_owned(handle, data).await?;
                }
                Fragment::Literal {
                    data,
                    mode: LiteralMode::Sync,
                } => {
                    io.write_owned(handle, mem::take(&mut line)).await?;
                    self.read(io, handle).await?;

                    if self.continuation_request.take().is_none() {
                        debug!("command completed before its literal was sent");
                        return Ok(());
                    }

                    io.write_owned(handle, data).await?;
                }
            }
        }

        io.write_owned(handle, line).await?;
        self.read(io, handle).await
    }

    /// Reads until the completion of the command, a BYE (but for a
    /// LOGOUT) or a continuation request, consuming no byte past it.
    ///
    /// Each byte is traced once and searched once for the end of its
    /// response, however many reads the response takes.
    pub(crate) async fn read<V: ImapIo>(
        &mut self,
        io: Io<V>,
        handle: Handle,
    ) -> Result<(), ImapSendError> {
        let mut end = ImapMessageEnd::default();
        let mut traced = 0;
        let mut completed = false;

        let read = io.read_until(handle, |mut view| {
            loop {
                let data = view.data();

                if let Some(fresh) = data.get(traced..).filter(|fresh| !fresh.is_empty()) {
                    trace!("read bytes: {}", escape_byte_string(fresh));
                }

                traced = data.len();

                let Some(len) = end.find(data) else {
                    if completed {
                        return Some(Ok(()));
                    }

                    if data.len() >= self.budget.message {
                        let err = ImapSendError::MessageTooLong(error_bytes(data));
                        return Some(Err(err));
                    }

                    let closed = view.eof() && self.logout && self.bye.is_some();
                    return closed.then_some(Ok(()));
                };

                if len > self.budget.message {
                    let err = ImapSendError::MessageTooLong(error_bytes(data));
                    return Some(Err(err));
                }

                if completed && !is_bye(&data[..len]) {
                    return Some(Ok(()));
                }

                view.consume(len);
                traced -= len;

                match self.take(&data[..len]) {
                    Ok(false) => continue,
                    Ok(true) if self.logout && self.bye.is_none() => {
                        completed = true;
                        continue;
                    }
                    Ok(true) => return Some(Ok(())),
                    Err(err) => return Some(Err(err)),
                }
            }
        });

        match read.await {
            Ok(read) => read,
            Err(err) if self.logout && self.bye.is_some() => {
                debug!("stream failed after the BYE of a LOGOUT: {err}");
                Ok(())
            }
            Err(err) => Err(ImapSendError::read(err)),
        }
    }

    /// Takes the whole responses read before the command was written.
    ///
    /// Untagged data and statuses join the exchange, as a read would
    /// take them. A completion or a continuation request cannot answer a
    /// command not yet sent: it is skipped, so that a request read early
    /// never releases a synchronising literal nor ends the command. A BYE
    /// is left for the read.
    async fn drain<V: ImapIo>(&mut self, io: Io<V>, handle: Handle) -> Result<(), ImapSendError> {
        let drain = io.peek(handle, |mut view| {
            let mut end = ImapMessageEnd::default();

            loop {
                let data = view.data();

                let Some(len) = end.find(data) else {
                    return Ok(());
                };

                let bytes = &data[..len];

                if is_bye(bytes) {
                    return Ok(());
                }

                if len > self.budget.message {
                    return Err(ImapSendError::MessageTooLong(error_bytes(bytes)));
                }

                view.consume(len);

                if !bytes.starts_with(b"* ") {
                    debug!("skipping a response read before its command");
                    trace!("{}", escape_byte_string(bytes));
                    continue;
                }

                self.take(bytes)?;
            }
        });

        drain.await
    }

    /// Takes one whole response; true when it ends the read.
    ///
    /// A completion of another command, late or forged, is skipped: it
    /// must neither end this exchange nor lend it its status.
    fn take(&mut self, bytes: &[u8]) -> Result<bool, ImapSendError> {
        let octets = bytes.len();

        match self.codec.decode(bytes) {
            Ok(([], Response::Data(data))) => {
                self.spend(octets)?;
                self.data.push(data.into_static());
                Ok(false)
            }
            Ok(([], Response::Status(Status::Untagged(status)))) => {
                self.spend(octets)?;
                self.untagged.push(status.into_static());
                Ok(false)
            }
            Ok(([], Response::Status(Status::Tagged(tagged)))) if tagged.tag != self.tag => {
                debug!("skipping tagged response of another command");
                trace!("tag: {}", tagged.tag.as_ref());
                Ok(false)
            }
            Ok(([], Response::Status(Status::Tagged(tagged)))) => {
                self.tagged = Some(tagged.into_static());
                Ok(true)
            }
            Ok(([], Response::Status(Status::Bye(bye)))) => {
                self.bye = Some(bye.into_static());
                Ok(!self.logout)
            }
            Ok(([], Response::CommandContinuationRequest(cr))) => {
                self.continuation_request = Some(cr.into_static());
                Ok(true)
            }
            _ => self.take_undecodable(bytes, octets),
        }
    }

    /// Recovers what it can of a response that does not decode whole.
    ///
    /// An untagged response is not worth failing the command for
    /// (pimalaya/himalaya#641): a FETCH keeps the items that decode, any
    /// other is skipped and kept raw.
    fn take_undecodable(&mut self, bytes: &[u8], octets: usize) -> Result<bool, ImapSendError> {
        if let Some((items, partial)) = decode_fetch_items(&self.codec, bytes) {
            self.spend(octets)?;

            if let Ok(items) = Vec1::try_from(items) {
                let seq = partial.seq;
                self.data.push(Data::Fetch { seq, items });
            }

            if !partial.failed.is_empty() {
                self.partial.push(partial);
            }

            return Ok(false);
        }

        if bytes.starts_with(b"* ") {
            debug!("skipping undecodable untagged response");
            trace!("{}", escape_byte_string(bytes));
            self.spend(octets)?;
            self.skipped.push(Secret::new(bytes.into()));
            return Ok(false);
        }

        if let Some(tagged) = decode_lossy_tagged(&self.codec, bytes) {
            if tagged.tag != self.tag {
                debug!("skipping tagged response of another command");
                trace!("tag: {}", tagged.tag.as_ref());
                return Ok(false);
            }

            debug!("read a completion holding 8-bit text");
            self.tagged = Some(tagged);
            return Ok(true);
        }

        Err(ImapSendError::DecodingFailure(error_bytes(bytes)))
    }

    /// Charges one more collected response of `octets` to the budget.
    fn spend(&mut self, octets: usize) -> Result<(), ImapSendError> {
        self.octets = self.octets.saturating_add(octets);

        if self.responses >= self.budget.responses || self.octets > self.budget.octets {
            debug!("collected responses exceed the budget");
            return Err(ImapSendError::ResponseTooLong(self.budget));
        }

        self.responses += 1;
        Ok(())
    }

    /// What the exchange read.
    pub(crate) fn finish(self) -> ImapSendOutput {
        ImapSendOutput {
            tag: self.tag,
            data: self.data,
            untagged: self.untagged,
            skipped: self.skipped,
            partial: self.partial,
            tagged: self.tagged,
            bye: self.bye,
            continuation_request: self.continuation_request,
        }
    }
}

/// The search for the end of the first whole response of a buffer,
/// resumed across reads.
///
/// A response is a line up to its LF, going on past the octets of each
/// literal a line ends announcing (`{n}`, `{n+}`, `~{n}`): a line inside a
/// literal never starts a response. The search keeps where it stopped, so
/// a response arriving in k reads of a buffer growing from the same start
/// costs its length, not k times it.
#[derive(Debug, Default)]
pub(crate) struct ImapMessageEnd {
    /// Where the line being searched starts.
    line: usize,
    /// How far the search for that line's LF went.
    searched: usize,
}

impl ImapMessageEnd {
    /// The index just past the end of the first whole response of `buf`,
    /// `None` while it is incomplete.
    ///
    /// `buf` holds every byte of the previous call's, and maybe more after
    /// them. Once it returns an end, the search starts over: the caller
    /// consumes the response, and the next one starts the buffer.
    pub(crate) fn find(&mut self, buf: &[u8]) -> Option<usize> {
        loop {
            let unsearched = buf.get(self.searched..)?;

            let Some(rel) = unsearched.iter().position(|byte| *byte == b'\n') else {
                self.searched = buf.len();
                return None;
            };

            let end = self.searched + rel + 1;

            let Some(literal) = literal_len(&buf[self.line..end]) else {
                *self = Self::default();
                return Some(end);
            };

            self.line = end.saturating_add(literal);
            self.searched = self.line;
        }
    }
}

/// The octets of the literal the line `line` ends announcing.
pub(crate) fn literal_len(line: &[u8]) -> Option<usize> {
    let line = line.strip_suffix(b"\n")?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let line = line.strip_suffix(b"}")?;
    let open = line.iter().rposition(|byte| *byte == b'{')?;
    let digits = &line[open + 1..];
    let digits = digits.strip_suffix(b"+").unwrap_or(digits);

    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }

    let len = digits.iter().fold(0usize, |len, digit| {
        len.saturating_mul(10)
            .saturating_add(usize::from(digit - b'0'))
    });

    Some(len)
}

/// What ends the exchange of the command tagged `tag`, read from the
/// whole response `bytes`: its tagged completion, or a BYE.
///
/// A completion of another command and any other response give `None`.
/// Shared by the coroutines reading their responses one by one.
pub(crate) fn decode_completion(
    codec: &ResponseCodec,
    bytes: &[u8],
    tag: &Tag<'_>,
) -> Option<ImapCompletion> {
    let tagged = match codec.decode(bytes) {
        Ok((_, Response::Status(Status::Tagged(tagged)))) => tagged.into_static(),
        Ok((_, Response::Status(Status::Bye(bye)))) => {
            return Some(ImapCompletion::Bye(bye.into_static()));
        }
        Ok(_) => return None,
        Err(_) => decode_lossy_tagged(codec, bytes)?,
    };

    if tagged.tag != *tag {
        debug!("skipping tagged response of another command");
        trace!("tag: {}", tagged.tag.as_ref());
        return None;
    }

    Some(ImapCompletion::Tagged(tagged))
}

/// Whether the whole response `bytes` is an untagged BYE.
fn is_bye(bytes: &[u8]) -> bool {
    bytes
        .get(..6)
        .is_some_and(|head| head.eq_ignore_ascii_case(b"* BYE "))
}

/// The tagged completion `bytes` hold when they only fail to decode for
/// the 8-bit bytes of its text, which IMAP4rev1 keeps ASCII but servers
/// send: it is decoded again with each of them read as `?`.
pub(crate) fn decode_lossy_tagged(codec: &ResponseCodec, bytes: &[u8]) -> Option<Tagged<'static>> {
    let ascii: Vec<u8> = bytes
        .iter()
        .map(|&byte| if byte.is_ascii() { byte } else { b'?' })
        .collect();

    match codec.decode(&ascii) {
        Ok((_, Response::Status(Status::Tagged(tagged)))) => Some(tagged.into_static()),
        _ => None,
    }
}

/// The response ending an exchange read response by response.
pub(crate) enum ImapCompletion {
    /// The tagged completion of the command.
    Tagged(Tagged<'static>),
    /// The BYE closing the session.
    Bye(Bye<'static>),
}

/// The items of the FETCH response `bytes` that decode alone, beside
/// those that do not, when its top level scans.
fn decode_fetch_items(
    codec: &ResponseCodec,
    bytes: &[u8],
) -> Option<(Vec<MessageDataItem<'static>>, ImapFetchPartial)> {
    let FetchLine {
        seq,
        prefix,
        items: scanned,
    } = FetchScanner { bytes, pos: 0 }.scan()?;
    debug!("recovering the items of a fetch response");

    let mut items = Vec::new();
    let mut failed = Vec::new();
    let mut message = Vec::new();

    for (name, raw) in scanned {
        message.clear();
        message.extend_from_slice(prefix);
        message.extend_from_slice(raw);
        message.extend_from_slice(b")\r\n");

        match codec.decode(&message) {
            Ok(([], Response::Data(Data::Fetch { items: decoded, .. }))) => {
                items.extend(decoded.into_static());
            }
            _ => {
                let name = String::from_utf8_lossy(name).into_owned();
                debug!("fetch item {name} did not decode");
                trace!("{}", escape_byte_string(raw));

                let raw = Secret::new(raw.into());
                failed.push(ImapFetchFailedItem { name, raw });
            }
        }
    }

    let uid = items.iter().find_map(|item| match item {
        MessageDataItem::Uid(uid) => Some(*uid),
        _ => None,
    });

    Some((items, ImapFetchPartial { seq, uid, failed }))
}

/// Largest number of octets of a response an error carries.
const MAX_ERROR_LEN: usize = 1024;

/// The first octets of the response `bytes`, for an error to carry in
/// place of a message of any length.
pub(crate) fn error_bytes(bytes: &[u8]) -> Secret<Box<[u8]>> {
    let len = bytes.len().min(MAX_ERROR_LEN);

    Secret::new(bytes[..len].into())
}

/// The top level of a `* <number> FETCH (…)` message.
struct FetchLine<'a> {
    /// The sequence number of the message.
    seq: NonZeroU32,
    /// The `* <number> FETCH (` prefix, as sent.
    prefix: &'a [u8],
    /// The items, a name and its raw bytes each.
    items: Vec<(&'a [u8], &'a [u8])>,
}

/// A cursor over the top level of a `* <number> FETCH (…)` message.
///
/// Lists are walked with a depth counter, never recursion, and quoted
/// strings and literals are taken whole.
struct FetchScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> FetchScanner<'a> {
    /// The top level of the message, `None` when it does not scan.
    fn scan(mut self) -> Option<FetchLine<'a>> {
        self.tag(b"* ")?;
        let seq = NonZeroU32::new(self.number()?)?;
        self.tag(b" FETCH (")?;

        let prefix = &self.bytes[..self.pos];
        let mut items = Vec::new();

        loop {
            let start = self.pos;
            let name = self.name()?;
            self.tag(b" ")?;
            self.value()?;
            items.push((name, &self.bytes[start..self.pos]));

            match self.next()? {
                b' ' => continue,
                b')' => break,
                _ => return None,
            }
        }

        match self.rest() {
            b"\r\n" | b"\n" => Some(FetchLine { seq, prefix, items }),
            _ => None,
        }
    }

    fn rest(&self) -> &'a [u8] {
        self.bytes.get(self.pos..).unwrap_or_default()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    /// Takes `token`, ASCII case-insensitively.
    fn tag(&mut self, token: &[u8]) -> Option<()> {
        let bytes = self.rest().get(..token.len())?;

        if !bytes.eq_ignore_ascii_case(token) {
            return None;
        }

        self.pos += token.len();
        Some(())
    }

    /// Takes a run of digits.
    fn digits(&mut self) -> Option<()> {
        let start = self.pos;

        while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
            self.pos += 1;
        }

        (self.pos > start).then_some(())
    }

    /// Takes a run of digits fitting a `u32`.
    fn number(&mut self) -> Option<u32> {
        let mut number: u32 = 0;
        let start = self.pos;

        while let Some(byte @ b'0'..=b'9') = self.peek() {
            number = number
                .checked_mul(10)?
                .checked_add(u32::from(byte - b'0'))?;
            self.pos += 1;
        }

        (self.pos > start).then_some(number)
    }

    /// Takes an item name with its section and its origin, such as
    /// `BODY[HEADER.FIELDS (FROM TO)]<0>`.
    fn name(&mut self) -> Option<&'a [u8]> {
        let start = self.pos;

        while self
            .peek()
            .is_some_and(|byte| byte.is_ascii_graphic() && !b"()[]{}<>\"".contains(&byte))
        {
            self.pos += 1;
        }

        if self.pos == start {
            return None;
        }

        if self.peek() == Some(b'[') {
            self.section()?;
        }

        if self.peek() == Some(b'<') {
            self.pos += 1;
            self.digits()?;
            self.tag(b">")?;
        }

        Some(&self.bytes[start..self.pos])
    }

    /// Takes a section, from its opening bracket to its closing one.
    fn section(&mut self) -> Option<()> {
        self.tag(b"[")?;

        loop {
            if self.at_literal() {
                self.literal()?;
                continue;
            }

            match self.peek()? {
                b']' => {
                    self.pos += 1;
                    return Some(());
                }
                b'"' => self.quoted()?,
                b'\r' | b'\n' => return None,
                _ => self.pos += 1,
            }
        }
    }

    /// Takes a value: `NIL`, a number, a quoted string, a literal or a
    /// parenthesised list.
    fn value(&mut self) -> Option<()> {
        if self.at_literal() {
            return self.literal();
        }

        match self.peek()? {
            b'(' => self.list(),
            b'"' => self.quoted(),
            b'0'..=b'9' => self.digits(),
            _ => self.tag(b"NIL"),
        }
    }

    /// Takes a parenthesised list, its depth counted without recursion.
    fn list(&mut self) -> Option<()> {
        let mut depth: usize = 0;

        loop {
            if self.at_literal() {
                self.literal()?;
                continue;
            }

            match self.peek()? {
                b'(' => {
                    depth += 1;
                    self.pos += 1;
                }
                b')' => {
                    depth = depth.checked_sub(1)?;
                    self.pos += 1;

                    if depth == 0 {
                        return Some(());
                    }
                }
                b'"' => self.quoted()?,
                b'\r' | b'\n' => return None,
                _ => self.pos += 1,
            }
        }
    }

    /// Takes a quoted string with its `\\` and `\"` escapes.
    fn quoted(&mut self) -> Option<()> {
        self.tag(b"\"")?;

        loop {
            match self.next()? {
                b'"' => return Some(()),
                b'\\' if matches!(self.next()?, b'\r' | b'\n') => return None,
                b'\r' | b'\n' => return None,
                _ => {}
            }
        }
    }

    /// Whether a literal starts here: `{` or `~{`, then a digit.
    fn at_literal(&self) -> bool {
        let rest = self.rest();
        let rest = rest.strip_prefix(b"~").unwrap_or(rest);

        matches!(rest, [b'{', b'0'..=b'9', ..])
    }

    /// Takes a literal, `{n}`, `{n+}` or `~{n}`, its line end and its
    /// octets.
    fn literal(&mut self) -> Option<()> {
        if self.peek() == Some(b'~') {
            self.pos += 1;
        }

        self.tag(b"{")?;
        let len = usize::try_from(self.number()?).ok()?;

        if self.peek() == Some(b'+') {
            self.pos += 1;
        }

        self.tag(b"}")?;

        if self.peek() == Some(b'\r') {
            self.pos += 1;
        }

        self.tag(b"\n")?;

        if self.rest().len() < len {
            return None;
        }

        self.pos += len;
        Some(())
    }
}

/// Successful output of one command exchange: everything the server
/// answered up to the tagged response.
#[derive(Debug)]
pub struct ImapSendOutput {
    /// The tag of the command the exchange belongs to.
    pub tag: Tag<'static>,
    /// The untagged data responses collected during the exchange.
    pub data: Vec<Data<'static>>,
    /// The untagged status responses collected during the exchange.
    pub untagged: Vec<StatusBody<'static>>,
    /// The untagged responses that did not decode and were skipped, as
    /// raw bytes: data the result may be missing.
    pub skipped: Vec<Secret<Box<[u8]>>>,
    /// The FETCH responses recovered in part, whose decoded items are
    /// in `data`.
    pub partial: Vec<ImapFetchPartial>,
    /// The tagged response terminating the exchange, when one arrived.
    pub tagged: Option<Tagged<'static>>,
    /// The BYE response, when the server closed the session instead.
    pub bye: Option<Bye<'static>>,
    /// The continuation request that paused the exchange, when the
    /// server asked for more data.
    pub continuation_request: Option<CommandContinuationRequest<'static>>,
}

impl ImapSendOutput {
    /// The texts of the `ALERT` response codes of the exchange, which a
    /// client shows to its user.
    ///
    /// Refs: <https://datatracker.ietf.org/doc/html/rfc3501#section-7.1>
    pub fn alerts(&self) -> Vec<String> {
        let tagged = self.tagged.iter().map(|tagged| &tagged.body);
        let bodies = self.untagged.iter().chain(tagged);
        let alerts = bodies.filter(|body| matches!(body.code, Some(Code::Alert)));

        alerts.map(|body| body.text.to_string()).collect()
    }

    /// The tagged OK completion of `command`, or its failure: its BYE, its
    /// missing completion, its NO or BAD, in that order.
    pub(crate) fn completed(
        &self,
        command: &'static str,
    ) -> Result<&StatusBody<'static>, ImapCommandError> {
        let failed = |failure| ImapCommandError { command, failure };

        if let Some(bye) = &self.bye {
            return Err(failed(ImapCommandFailure::Bye(bye.text.to_string())));
        }

        let Some(tagged) = &self.tagged else {
            return Err(failed(ImapCommandFailure::MissingTagged));
        };

        let status = || Box::new(tagged.body.clone().into());

        match tagged.body.kind {
            StatusKind::Ok => Ok(&tagged.body),
            StatusKind::No => Err(failed(ImapCommandFailure::No(status()))),
            StatusKind::Bad => Err(failed(ImapCommandFailure::Bad(status()))),
        }
    }

    /// The response code of the tagged completion, if any.
    pub(crate) fn code(&self) -> Option<&Code<'static>> {
        self.tagged.as_ref()?.body.code.as_ref()
    }

    /// The output of the command returning `data`, with the alerts, the
    /// skipped responses and the FETCH responses recovered in part.
    pub(crate) fn output<T>(self, data: T) -> ImapCommandOutput<T> {
        ImapCommandOutput {
            alerts: self.alerts(),
            data,
            skipped: self.skipped,
            partial: self.partial,
        }
    }
}

#[cfg(test)]
mod tests {
    use core::error::Error;

    use alloc::{
        string::{String, ToString},
        vec,
        vec::Vec,
    };

    use imap_codec::imap_types::{
        core::Literal, extensions::binary::LiteralOrLiteral8, mailbox::Mailbox,
        response::StatusKind,
    };
    use io_free::{io::Io, net::NetError};

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step::*, run, script},
        },
        rfc3501::select::imap_mailbox_select,
        send::*,
    };

    const IO: Io<Imap> = Io::new();

    fn noop_with(steps: &[crate::coroutine::script::Step<'_>]) -> ImapSendOutput {
        script(imap_send(IO, HANDLE, CommandBody::Noop), steps).unwrap()
    }

    fn append_hi(mode: LiteralMode) -> CommandBody<'static> {
        let literal = match mode {
            LiteralMode::Sync => Literal::unvalidated(b"hi".to_vec()),
            LiteralMode::NonSync => Literal::unvalidated_non_sync(b"hi".to_vec()),
        };

        CommandBody::Append {
            mailbox: Mailbox::Inbox,
            flags: Vec::new(),
            date: None,
            message: LiteralOrLiteral8::Literal(literal),
        }
    }

    /// Each message of a failure chain says its own level once: the
    /// wrapped error is reached through `source()` only.
    #[test]
    fn a_failure_chain_says_each_level_once() {
        let steps = [Write(b"A1 SELECT INBOX\r\n"), Fail(NetError::TimedOut)];
        let select = imap_mailbox_select(IO, HANDLE, Mailbox::Inbox, Default::default());
        let err = script(select, &steps).unwrap_err();
        let mut chain: Vec<String> = Vec::new();
        let mut level: Option<&dyn Error> = Some(&err);

        while let Some(err) = level {
            chain.push(err.to_string());
            level = err.source();
        }

        assert_eq!(
            chain,
            [
                "IMAP SELECT failed",
                "IMAP command failed",
                "Network request timed out",
            ]
        );
    }

    #[test]
    fn command_tag_answered_writes_tagged_command() {
        let steps = [Write(b"A1 NOOP\r\n"), Read(b"A1 OK NOOP completed\r\n")];
        let run = run(imap_send(IO, HANDLE, CommandBody::Noop), &steps);

        assert_eq!(1, run.tags);
        assert_eq!(
            StatusKind::Ok,
            run.output.unwrap().tagged.unwrap().body.kind
        );
    }

    /// The foreign completion arrives alone, so that taking it would end
    /// the exchange before the right one is read.
    #[test]
    fn foreign_tagged_completion_is_skipped() {
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(b"B9 NO not yours\r\n"),
            Read(b"A1 OK NOOP completed\r\n"),
        ];
        let tagged = noop_with(&steps).tagged.expect("tagged completion");

        assert_eq!("A1", tagged.tag.as_ref());
        assert_eq!(StatusKind::Ok, tagged.body.kind);
    }

    /// Dovecot echoes a UTF-8 mailbox name in the text of a `NO`, which
    /// IMAP4rev1 keeps ASCII: the completion still ends the exchange.
    #[test]
    fn a_completion_holding_8bit_text_is_read() {
        let reply = "A1 NO [NONEXISTENT] Mailbox doesn't exist: Été\r\n";
        let steps = [Write(b"A1 NOOP\r\n"), Read(reply.as_bytes())];
        let tagged = noop_with(&steps).tagged.expect("tagged completion");

        assert_eq!(StatusKind::No, tagged.body.kind);
        assert!(tagged.body.text.as_ref().ends_with("exist: ??t??"));
    }

    #[test]
    fn a_foreign_completion_holding_8bit_text_is_skipped() {
        let foreign = "B9 NO [NONEXISTENT] Mailbox doesn't exist: Été\r\n";
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(foreign.as_bytes()),
            Read(b"A1 OK NOOP completed\r\n"),
        ];
        let tagged = noop_with(&steps).tagged.expect("tagged completion");

        assert_eq!(StatusKind::Ok, tagged.body.kind);
    }

    #[test]
    fn skipped_untagged_response_is_kept_in_output() {
        let line = b"* FLAGS (OIB-Seen-[Gmail]/All Mail)\r\n";
        let reply = [line.as_slice(), b"A1 OK NOOP completed\r\n"].concat();
        let out = noop_with(&[Write(b"A1 NOOP\r\n"), Read(&reply)]);

        assert_eq!(1, out.skipped.len());
        assert_eq!(line, &**out.skipped[0].declassify());
    }

    #[test]
    fn undecodable_response_error_carries_its_first_octets() {
        let mut reply = b"A1 ".to_vec();
        reply.resize(64 * 1024, b'x');
        reply.extend_from_slice(b"\r\n");

        let steps = [Write(b"A1 NOOP\r\n"), Read(&reply)];
        let err = script(imap_send(IO, HANDLE, CommandBody::Noop), &steps).unwrap_err();

        let ImapSendError::DecodingFailure(bytes) = err else {
            panic!("expected ImapSendError::DecodingFailure, got {err:?}");
        };
        assert_eq!(&reply[..1024], &**bytes.declassify());
    }

    #[test]
    fn alerts_are_read_off_untagged_and_tagged_statuses() {
        let reply = b"* OK [ALERT] disk almost full\r\n\
            * OK still here\r\n\
            A1 OK [ALERT] maintenance at midnight\r\n";
        let out = noop_with(&[Write(b"A1 NOOP\r\n"), Read(reply)]);

        let expected = ["disk almost full", "maintenance at midnight"];
        assert_eq!(expected, *out.alerts());
    }

    #[test]
    fn responses_over_budget_return_too_long_error() {
        for budget in [
            ImapSendBudget {
                responses: 2,
                ..Default::default()
            },
            ImapSendBudget {
                octets: 24,
                ..Default::default()
            },
        ] {
            let steps = [
                Write(b"A1 NOOP\r\n"),
                Read(b"* 1 EXISTS\r\n* 2 EXISTS\r\n"),
                Read(b"* 3 EXISTS\r\n"),
            ];
            let send = imap_send_with(IO, HANDLE, CommandBody::Noop, budget);
            let err = script(send, &steps).unwrap_err();

            let ImapSendError::ResponseTooLong(exceeded) = err else {
                panic!("expected ImapSendError::ResponseTooLong, got {err:?}");
            };
            assert_eq!(budget, exceeded);
        }
    }

    #[test]
    fn responses_filling_budget_are_collected() {
        let budget = ImapSendBudget {
            responses: 2,
            octets: 24,
            ..Default::default()
        };
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(b"* 1 EXISTS\r\n* 2 EXISTS\r\nA1 OK NOOP completed\r\n"),
        ];
        let send = imap_send_with(IO, HANDLE, CommandBody::Noop, budget);

        assert_eq!(2, script(send, &steps).unwrap().data.len());
    }

    /// A response past the bound fails before it ends, whatever reads it
    /// came in, and so does a literal announced past it.
    #[test]
    fn a_response_past_its_bound_returns_too_long_error() {
        let budget = ImapSendBudget {
            message: 32,
            ..Default::default()
        };

        let line = [b"* OK ".as_slice(), &[b'x'; 40]].concat();
        let literal = b"* 1 FETCH (BODY[] {99999999999999999999}\r\n";

        for reads in [vec![&line[..20], &line[20..]], vec![&literal[..]]] {
            let mut steps = vec![Write(b"A1 NOOP\r\n")];
            steps.extend(reads.into_iter().map(Read));

            let send = imap_send_with(IO, HANDLE, CommandBody::Noop, budget);
            let err = script(send, &steps).unwrap_err();

            let ImapSendError::MessageTooLong(bytes) = err else {
                panic!("expected ImapSendError::MessageTooLong, got {err:?}");
            };
            assert!(bytes.declassify().starts_with(b"* "));
        }
    }

    #[test]
    fn sync_literal_waits_through_untagged_line() {
        let steps = [
            Write(b"A1 APPEND INBOX {2}\r\n"),
            Read(b"* OK [ALERT] mailbox almost full\r\n"),
            Read(b"+ go\r\n"),
            Write(b"hi"),
            Write(b"\r\n"),
            Read(b"A1 OK APPEND completed\r\n"),
        ];
        let send = imap_send(IO, HANDLE, append_hi(LiteralMode::Sync));
        let out = script(send, &steps).unwrap();

        assert_eq!(StatusKind::Ok, out.tagged.unwrap().body.kind);
        assert_eq!(1, out.untagged.len());
        assert!(out.continuation_request.is_none());
    }

    /// The literal is a write of its own, never copied behind or before a
    /// line.
    #[test]
    fn sync_literal_waits_through_split_continuation_request() {
        let steps = [
            Write(b"A1 APPEND INBOX {2}\r\n"),
            Read(b"+ g"),
            Read(b"o\r\n"),
            Write(b"hi"),
            Write(b"\r\n"),
            Read(b"A1 OK APPEND completed\r\n"),
        ];
        let send = imap_send(IO, HANDLE, append_hi(LiteralMode::Sync));
        let tagged = script(send, &steps).unwrap().tagged.unwrap();

        assert_eq!(StatusKind::Ok, tagged.body.kind);
    }

    #[test]
    fn sync_literal_stays_unsent_on_split_no() {
        let steps = [
            Write(b"A1 APPEND INBOX {2}\r\n"),
            Read(b"A1 NO [OVERQUOTA] quota exc"),
            Read(b"eeded\r\n"),
        ];
        let send = imap_send(IO, HANDLE, append_hi(LiteralMode::Sync));
        let tagged = script(send, &steps).unwrap().tagged.unwrap();

        assert_eq!(StatusKind::No, tagged.body.kind);
    }

    #[test]
    fn nonsync_literal_is_written_in_three_writes_without_reading() {
        let steps = [
            Write(b"A1 APPEND INBOX {2+}\r\n"),
            Write(b"hi"),
            Write(b"\r\n"),
            Read(b"A1 OK APPEND completed\r\n"),
        ];
        let send = imap_send(IO, HANDLE, append_hi(LiteralMode::NonSync));

        assert!(script(send, &steps).unwrap().tagged.is_some());
    }

    /// The untagged data read past a completion joins the next command,
    /// and the bytes of an unended response stay unread past it.
    #[test]
    fn bytes_past_the_completion_are_left_for_the_next_exchange() {
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(b"A1 OK done\r\n* 4 EXISTS\r\n"),
            Write(b"A2 NOOP\r\n"),
            Read(b"A2 OK done\r\n* BYE"),
        ];
        let sends = async {
            let first = imap_send(IO, HANDLE, CommandBody::Noop).await;
            let second = imap_send(IO, HANDLE, CommandBody::Noop).await;
            (first, second)
        };
        let run = run(sends, &steps);
        let (first, second) = run.output;

        assert!(first.unwrap().data.is_empty());
        assert!(matches!(second.unwrap().data[..], [Data::Exists(4)]));
        assert_eq!(b"* BYE", &*run.unread);
    }

    /// A LOGOUT reads past its BYE, to its completion or to the end of
    /// the stream.
    #[test]
    fn logout_reads_past_bye() {
        let steps = [
            Write(b"A1 LOGOUT\r\n"),
            Read(b"* BYE bye\r\n"),
            Read(b"A1 OK LOGOUT completed\r\n"),
        ];
        let out = script(imap_send(IO, HANDLE, CommandBody::Logout), &steps).unwrap();
        assert!(out.bye.is_some() && out.tagged.is_some());

        let steps = [Write(b"A1 LOGOUT\r\n"), Read(b"* BYE bye\r\n"), Read(b"")];
        let out = script(imap_send(IO, HANDLE, CommandBody::Logout), &steps).unwrap();
        assert!(out.bye.is_some() && out.tagged.is_none());
    }

    /// A continuation request read before a command was written answers
    /// no line of it: the synchronising literal waits for one read after
    /// its line.
    #[test]
    fn a_stale_continuation_request_releases_no_literal() {
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(b"A1 OK done\r\n+ go\r\n"),
            Write(b"A2 APPEND INBOX {2}\r\n"),
            Read(b"+ ok\r\n"),
            Write(b"hi"),
            Write(b"\r\n"),
            Read(b"A2 OK APPEND completed\r\n"),
        ];
        let sends = async {
            imap_send(IO, HANDLE, CommandBody::Noop).await.unwrap();
            imap_send(IO, HANDLE, append_hi(LiteralMode::Sync)).await
        };
        let tagged = script(sends, &steps).unwrap().tagged.unwrap();

        assert_eq!("APPEND completed", tagged.body.text.as_ref());
    }

    /// A completion read before its command was written cannot be its
    /// answer, whatever its tag.
    #[test]
    fn a_stale_completion_ends_no_command() {
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(b"A1 OK done\r\nA2 OK early\r\n"),
            Write(b"A2 NOOP\r\n"),
            Read(b"A2 OK real\r\n"),
        ];
        let sends = async {
            imap_send(IO, HANDLE, CommandBody::Noop).await.unwrap();
            imap_send(IO, HANDLE, CommandBody::Noop).await
        };
        let tagged = script(sends, &steps).unwrap().tagged.unwrap();

        assert_eq!("real", tagged.body.text.as_ref());
    }

    /// A LOGOUT completed before its BYE, both in one read, takes the BYE
    /// it already holds rather than leaving it to no one.
    #[test]
    fn logout_takes_a_bye_read_past_its_completion() {
        let steps = [
            Write(b"A1 LOGOUT\r\n"),
            Read(b"A1 OK LOGOUT completed\r\n* BYE bye\r\n"),
        ];
        let run = run(imap_send(IO, HANDLE, CommandBody::Logout), &steps);
        let out = run.output.unwrap();

        assert!(out.bye.is_some() && out.tagged.is_some());
        assert!(run.unread.is_empty());
    }

    /// Over TLS, a server closing after its BYE may fail the read rather
    /// than end the stream: the LOGOUT is done all the same.
    #[test]
    fn logout_completes_on_a_failed_read_after_its_bye() {
        let reset = core::fmt::Error;
        let steps = [
            Write(b"A1 LOGOUT\r\n"),
            Read(b"* BYE bye\r\n"),
            Fail(NetError::failed(reset)),
        ];
        let out = script(imap_send(IO, HANDLE, CommandBody::Logout), &steps).unwrap();

        assert!(out.bye.is_some() && out.tagged.is_none());
    }

    /// A response reaching the bound unended fails at once: a host whose
    /// buffer is as large as the bound would refuse the next read.
    #[test]
    fn a_response_reaching_its_bound_fails_without_reading_on() {
        let budget = ImapSendBudget {
            message: 32,
            ..Default::default()
        };
        let line = [b"* OK ".as_slice(), &[b'x'; 27]].concat();
        let steps = [Write(b"A1 NOOP\r\n"), Read(&line)];
        let send = imap_send_with(IO, HANDLE, CommandBody::Noop, budget);

        let err = script(send, &steps).unwrap_err();
        assert!(matches!(err, ImapSendError::MessageTooLong(_)));
    }

    #[test]
    fn eof_before_completion_returns_eof_error() {
        let steps = [
            Write(b"A1 NOOP\r\n"),
            Read(b"* 1 EXISTS\r\nA1 O"),
            Read(b""),
        ];
        let err = script(imap_send(IO, HANDLE, CommandBody::Noop), &steps).unwrap_err();

        assert!(matches!(err, ImapSendError::Eof));
    }

    #[test]
    fn a_failed_read_returns_the_host_error() {
        let steps = [Write(b"A1 NOOP\r\n"), Fail(NetError::Interrupted)];
        let err = script(imap_send(IO, HANDLE, CommandBody::Noop), &steps).unwrap_err();

        assert!(matches!(err, ImapSendError::Net(NetError::Interrupted)));
    }

    /// The end of the first response, searched from the start of `buf`.
    fn fresh_message_end(buf: &[u8]) -> Option<usize> {
        let mut at = 0;

        loop {
            let end = at + buf.get(at..)?.iter().position(|byte| *byte == b'\n')? + 1;

            match literal_len(&buf[at..end]) {
                None => return Some(end),
                Some(len) => at = end.saturating_add(len),
            }
        }
    }

    #[test]
    fn message_end_frames_lines_and_literals() {
        let cases: [(&[u8], Option<usize>); 7] = [
            (b"* 1 EXISTS\r\n* 2", Some(12)),
            (b"* 1 EXISTS", None),
            (b"* 1 FETCH (BODY[] {3}\r\nabc)\r\n", Some(29)),
            (b"* 1 FETCH (BODY[] {3}\r\nab", None),
            (b"* 1 FETCH (BODY[] ~{2}\n\r\n)\n", Some(27)),
            (b"* OK {x}\r\n", Some(10)),
            (b"* OK {99999999999999999999999}\r\n", None),
        ];

        for (buf, expected) in cases {
            assert_eq!(expected, ImapMessageEnd::default().find(buf), "{buf:?}");
        }
    }

    /// A seeded stream of response-like bytes, each cut into seeded reads:
    /// at every read, the resumed search finds what a fresh one finds.
    #[test]
    fn a_resumed_search_matches_a_fresh_one_over_any_reads() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut bytes = Vec::new();
        let mut found = 0;

        for _ in 0..20_000 {
            bytes.clear();

            for _ in 0..next() % 30 {
                let piece: &[u8] = match next() % 12 {
                    0..=2 => b"* 1 EXISTS\r\n",
                    3 => b"{3}\r\n",
                    4 => b"{0+}\r\n",
                    5 => b"~{2}\n",
                    6 => b"\n",
                    7 => b"\r\n",
                    8 => b"{",
                    9 => b"}",
                    10 => b"7",
                    _ => b"x",
                };
                bytes.extend_from_slice(piece);
            }

            let mut search = ImapMessageEnd::default();
            let mut len = 0;

            loop {
                let rest = bytes.len() - len;
                len += if rest == 0 {
                    0
                } else {
                    1 + (next() as usize) % rest.min(24)
                };

                let resumed = search.find(&bytes[..len]);
                assert_eq!(
                    resumed,
                    fresh_message_end(&bytes[..len]),
                    "{bytes:?} at {len}"
                );

                if resumed.is_some() {
                    found += 1;
                    break;
                }

                if len == bytes.len() {
                    break;
                }
            }
        }

        assert!(found > 10_000, "only {found} streams held a response");
    }

    const FETCH_LINE: &[u8] = b"* 12 fetch (BODY[HEADER.FIELDS (FROM \"TO]\")]<0> {5}\r\nab)cd \
        FLAGS (\\Seen (x) \"a\\\"b)\") X-GM-MSGID 1278455344230334865 \
        BINARY[1] ~{2}\r\n() THREADID NIL)\r\n";

    #[test]
    fn fetch_scanner_reads_items_whole() {
        let scanner = FetchScanner {
            bytes: FETCH_LINE,
            pos: 0,
        };
        let FetchLine { seq, prefix, items } = scanner.scan().expect("scanned line");

        assert_eq!(12, seq.get());
        assert_eq!(b"* 12 fetch (", prefix);

        let names: Vec<&[u8]> = items.iter().map(|(name, _)| *name).collect();
        let expected: [&[u8]; 5] = [
            b"BODY[HEADER.FIELDS (FROM \"TO]\")]<0>",
            b"FLAGS",
            b"X-GM-MSGID",
            b"BINARY[1]",
            b"THREADID",
        ];
        assert_eq!(expected, *names);
        assert_eq!(b"FLAGS (\\Seen (x) \"a\\\"b)\")", items[1].1);
        assert_eq!(b"BINARY[1] ~{2}\r\n()", items[3].1);
    }

    #[test]
    fn fetch_scanner_refuses_a_line_that_does_not_scan() {
        let lines: [&[u8]; 12] = [
            b"* 2 FETCH (UID 5 FLAGS (\\Seen)\r\n",
            b"* 2 FETCH (UID 5 BODY[] {10}\r\nshort)\r\n",
            b"* 2 FETCH (UID 5)) \r\n",
            b"* 2 FETCH ()\r\n",
            b"* 2 FETCH (INTERNALDATE oops)\r\n",
            b"* 0 FETCH (UID 5)\r\n",
            b"* 4294967296 FETCH (UID 5)\r\n",
            b"* 2 FETCH (BODY[] {5}x)\r\n",
            b"* 2 FETCH (ENVELOPE (\"open))\r\n",
            b"* 2 FETCH (BODY[HEADER {2}\r\n)]\r\n",
            b"* 2 FETCH (UID  5)\r\n",
            b"* 2 EXISTS\r\n",
        ];

        for line in lines {
            let scanner = FetchScanner {
                bytes: line,
                pos: 0,
            };
            let scanned = scanner.scan();
            assert!(scanned.is_none(), "{}", escape_byte_string(line));
        }
    }

    #[test]
    fn fetch_scanner_survives_truncated_and_altered_lines() {
        let check = |bytes: &[u8]| {
            let scanner = FetchScanner { bytes, pos: 0 };

            if let Some(FetchLine { prefix, items, .. }) = scanner.scan() {
                let len: usize = items.iter().map(|(_, raw)| raw.len()).sum();
                assert!(prefix.len() + len <= bytes.len());
                assert!(items.iter().all(|(name, raw)| raw.starts_with(name)));
            }
        };

        for len in 0..=FETCH_LINE.len() {
            check(&FETCH_LINE[..len]);
        }

        for pos in 0..FETCH_LINE.len() {
            for &byte in b"()[]{}<>\"\\~+ 0\r\nN" {
                let mut altered = FETCH_LINE.to_vec();
                altered[pos] = byte;
                check(&altered);
            }
        }
    }

    #[test]
    fn fetch_scanner_walks_deep_lists_without_recursion() {
        let depth = 1_000_000;
        let mut line = b"* 1 FETCH (FLAGS ".to_vec();
        line.resize(line.len() + depth, b'(');
        line.resize(line.len() + depth, b')');
        line.extend_from_slice(b")\r\n");

        let scanner = FetchScanner {
            bytes: &line,
            pos: 0,
        };
        let FetchLine { items, .. } = scanner.scan().expect("scanned line");
        assert_eq!(1, items.len());
    }

    #[test]
    fn status_code_bytes_spell_the_wire_code() {
        let wire: [&[u8]; 4] = [
            b"COPYUID 7 1:3 4:6",
            b"TRYCREATE",
            b"PERMANENTFLAGS (\\Seen \\*)",
            b"X-WEIRD \xe9t\xe9",
        ];

        for code in wire {
            let mut line = b"a1 NO [".to_vec();
            line.extend_from_slice(code);
            line.extend_from_slice(b"] refused\r\n");

            let (_, response) = ResponseCodec::new().decode(&line).unwrap();
            let Response::Status(Status::Tagged(Tagged { body, .. })) = response else {
                panic!("expected a tagged status, got {response:?}");
            };

            let status = ImapStatusError::from(body.into_static());
            assert_eq!(status.code_bytes().as_deref(), Some(code));
        }
    }
}
