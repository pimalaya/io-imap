//! # SASL exchange
//!
//! The AUTHENTICATE exchange shared by every SASL mechanism (RFC 3501
//! §6.2.2, RFC 4959): the mechanism computes, this module writes and
//! reads. Also the steps every authentication ends with, LOGIN's
//! included: the capability refresh and the ID round-trip.
//!
//! Refs: <https://datatracker.ietf.org/doc/html/rfc3501#section-6.2.2>

use alloc::{boxed::Box, string::ToString, vec::Vec};

use imap_codec::{
    AuthenticateDataCodec,
    imap_types::{
        auth::{AuthMechanism, AuthenticateData},
        command::CommandBody,
        core::{IString, NString, Tag},
        response::{Capability, CommandContinuationRequest, StatusKind},
        secret::Secret,
    },
};
use io_free::{io::Io, net::Handle};
use io_sasl::coroutine::{SaslArg, SaslCoroutine, SaslCoroutineState, SaslYield};
use log::{debug, trace};

use crate::{
    coroutine::ImapIo,
    rfc2971::id::{ImapServerIdOptions, imap_server_id},
    rfc3501::capability::{ImapCapabilityGetError, capability_from, imap_capability_get},
    send::{
        ImapCommandError, ImapCommandFailure, ImapSendBudget, ImapStatusError, imap_send_message,
        imap_send_with,
    },
};

/// The ID parameters sent after authentication: an empty list sends
/// `ID NIL`.
pub(crate) type ImapAutoId = Option<Vec<(IString<'static>, NString<'static>)>>;

/// How the error of an AUTHENTICATE coroutine reports its failures.
///
/// The failure of the command itself converts into it; the failure of
/// the ID chained after it is the same type and never converts: it goes
/// through [`server_id`](Self::server_id).
pub(crate) trait ImapAuthFailure<M: SaslCoroutine>:
    From<ImapCommandError> + From<M::Error> + From<ImapCapabilityGetError>
{
    /// The command as its failure names it, such as `AUTHENTICATE PLAIN`.
    const COMMAND: &'static str;

    /// The ID chained after the authentication failed.
    fn server_id(err: ImapCommandError) -> Self;

    /// The server refused the exchange with NO.
    ///
    /// A mechanism holding why (the JSON of a rejected token, sent in a
    /// challenge) gives it up once told the exchange is over.
    fn refused(mechanism: &mut M, status: ImapStatusError) -> Self {
        let _ = mechanism;

        Self::from(ImapCommandError {
            command: Self::COMMAND,
            failure: ImapCommandFailure::No(Box::new(status)),
        })
    }

    /// The server completed the command without the continuation request
    /// the exchange needed.
    fn expected_continuation() -> Self;

    /// The server accepted before asking for the credentials held back.
    fn unexpected_ok() -> Self;

    /// Whether the mechanism may complete on the first response, once its
    /// initial response went inline.
    ///
    /// LOGIN may not: its initial response is the user name alone, the
    /// password answering the next prompt, so a server accepting first
    /// never asked for what it is authenticating.
    fn completes_inline() -> bool {
        true
    }
}

/// The policy of an AUTHENTICATE exchange.
pub(crate) struct ImapAuthPolicy {
    /// Whether the initial response travels inline (SASL-IR, RFC 4959).
    pub initial_request: bool,
    /// Whether to fetch the capabilities when the completion carries
    /// none.
    pub ensure_capabilities: bool,
    /// The ID round-trip to chain once authenticated.
    pub auto_id: ImapAutoId,
}

/// Runs the AUTHENTICATE exchange of `mechanism` under `name`, within
/// the budget of the commands sent before authentication.
///
/// The initial response travels inline only when the server was found
/// to support RFC 4959, a decision taken before the exchange; otherwise
/// it answers the empty challenge. With it inlined, a challenge carries
/// what only the mechanism reads (an OAuth rejection JSON), and the
/// tagged response may end the exchange at once. Without it, a server
/// accepting first never asked for what it is authenticating.
///
/// A mechanism refusing a challenge cancels the exchange with `*`. The
/// mechanism is told the exchange ended rather than dropped, so that a
/// mechanism with something left to verify refuses a success it cannot
/// prove.
pub(crate) async fn imap_authenticate<V, M, E>(
    io: Io<V>,
    handle: Handle,
    name: AuthMechanism<'static>,
    mut mechanism: M,
    policy: ImapAuthPolicy,
) -> Result<Vec<Capability<'static>>, E>
where
    V: ImapIo,
    M: SaslCoroutine,
    E: ImapAuthFailure<M>,
{
    let budget = ImapSendBudget::PRE_AUTH;
    let failed = |failure| {
        E::from(ImapCommandError {
            command: E::COMMAND,
            failure,
        })
    };

    let payload = sasl_resume::<M, E>(&mut mechanism, SaslArg::None)?;

    let (initial_response, mut pending) = match payload {
        Some(payload) if policy.initial_request => (Some(Secret::new(payload.into())), None),
        payload => (None, payload),
    };

    let inlined = pending.is_none();

    let body = CommandBody::Authenticate {
        mechanism: name,
        initial_response,
    };

    trace!("send IMAP command {}", body.name());
    let sent = imap_send_with(io, handle, body, budget).await;
    let mut out = sent.map_err(|err| failed(ImapCommandFailure::Send(err)))?;
    let mut first = true;

    loop {
        if let Some(bye) = &out.bye {
            return Err(failed(ImapCommandFailure::Bye(bye.text.to_string())));
        }

        if let Some(cr) = out.continuation_request.take() {
            let payload = match pending.take() {
                Some(payload) => payload,
                None => match sasl_resume::<M, E>(&mut mechanism, SaslArg::Input(&challenge(cr))) {
                    Ok(payload) => payload.unwrap_or_default(),
                    Err(err) => return Err(auth_cancel(io, handle, out.tag, err).await),
                },
            };

            debug!("send authentication data");
            let data = AuthenticateData::r#continue(payload);
            let codec = AuthenticateDataCodec::new();
            let sent = imap_send_message(io, handle, &codec, &data, out.tag, budget).await;
            out = sent.map_err(|err| failed(ImapCommandFailure::Send(err)))?;
            first = false;
            continue;
        }

        let Some(tagged) = &out.tagged else {
            return Err(match first {
                true => E::expected_continuation(),
                false => failed(ImapCommandFailure::MissingTagged),
            });
        };

        match tagged.body.kind {
            StatusKind::Ok if first && !(inlined && E::completes_inline()) => {
                return Err(E::unexpected_ok());
            }
            StatusKind::Ok => {}
            StatusKind::No => {
                let status = tagged.body.clone().into();
                return Err(E::refused(&mut mechanism, status));
            }
            StatusKind::Bad => {
                let status = Box::new(tagged.body.clone().into());
                return Err(failed(ImapCommandFailure::Bad(status)));
            }
        }

        sasl_resume::<M, E>(&mut mechanism, SaslArg::Done)?;

        let observed = capability_from(tagged.body.code.as_ref(), &out);
        let ensure = policy.ensure_capabilities;

        return imap_auth_done(io, handle, observed, ensure, policy.auto_id, E::server_id).await;
    }
}

/// Ends a successful authentication: fetches the capabilities when asked
/// and none were observed, then sends ID when asked.
///
/// A failed ID is handed to `server_id`, never converted: its error is
/// the type of a failed command, which the caller holds for its own
/// command too.
pub(crate) async fn imap_auth_done<V, E>(
    io: Io<V>,
    handle: Handle,
    observed: Option<Vec<Capability<'static>>>,
    ensure_capabilities: bool,
    auto_id: ImapAutoId,
    server_id: fn(ImapCommandError) -> E,
) -> Result<Vec<Capability<'static>>, E>
where
    V: ImapIo,
    E: From<ImapCapabilityGetError>,
{
    debug!("authenticated");
    let mut capability = observed.unwrap_or_default();

    if ensure_capabilities && capability.is_empty() {
        debug!("fetch capabilities");
        capability = imap_capability_get(io, handle).await?;
    }

    if let Some(parameters) = auto_id {
        debug!("send id");
        let parameters = (!parameters.is_empty()).then_some(parameters);
        let id = imap_server_id(io, handle, ImapServerIdOptions { parameters }).await;
        id.map_err(server_id)?;
    }

    Ok(capability)
}

/// Resumes a mechanism, returning the payload it wants written.
pub(crate) fn sasl_resume<M, E>(mechanism: &mut M, arg: SaslArg<'_>) -> Result<Option<Vec<u8>>, E>
where
    M: SaslCoroutine,
    E: From<M::Error>,
{
    match mechanism.resume(arg) {
        SaslCoroutineState::Yielded(SaslYield::WantsWrite(payload)) => Ok(Some(payload)),
        SaslCoroutineState::Yielded(SaslYield::WantsRead) => Ok(None),
        SaslCoroutineState::Complete(result) => result.map(|()| None).map_err(Into::into),
    }
}

/// Sends the `*` cancelling the exchange tagged `tag` and reads its
/// tagged reply, then gives back `err`, the error of the mechanism that
/// refused, whatever the reply: an unanswered cancellation must not hide
/// why the mechanism refused.
async fn auth_cancel<V: ImapIo, E>(io: Io<V>, handle: Handle, tag: Tag<'static>, err: E) -> E {
    debug!("cancel exchange");

    let codec = AuthenticateDataCodec::new();
    let data = AuthenticateData::Cancel;
    let budget = ImapSendBudget::PRE_AUTH;

    if let Err(err) = imap_send_message(io, handle, &codec, &data, tag, budget).await {
        debug!("cancellation got no reply: {err}");
    }

    err
}

/// The decoded challenge of a continuation request, empty when it holds
/// none.
fn challenge(cr: CommandContinuationRequest<'static>) -> Vec<u8> {
    match cr {
        CommandContinuationRequest::Base64(data) => data.into_owned(),
        CommandContinuationRequest::Basic(_) => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use core::pin::pin;

    use alloc::vec::Vec;

    use imap_codec::imap_types::core::Tag;
    use io_free::{
        buffer::ReadBuffer,
        io::Io,
        net::{Handle, NetOutput, NetYield},
        pump::{Pump, PumpState},
    };

    use crate::{
        coroutine::{Imap, ImapOutput, ImapYield},
        sasl::exchange::*,
    };

    /// The server ends the stream instead of answering the `*` line.
    #[test]
    fn unanswered_cancellation_returns_the_given_error() {
        let tag = Tag::try_from("A1").expect("valid tag");
        let cancel = pin!(auth_cancel(Io::<Imap>::new(), Handle(0), tag, "refused"));
        let mut buffer = ReadBuffer::new(1024, 1024);
        let mut pump = Pump::<Imap, _, _>::new(cancel, &mut buffer);
        let mut written = Vec::new();

        let err = loop {
            match pump.resume() {
                PumpState::Yielded {
                    request: ImapYield::Net(NetYield::Write((_, bytes))),
                    answer,
                } => {
                    written.extend_from_slice(&bytes);
                    answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
                }
                PumpState::Yielded {
                    request: ImapYield::Net(NetYield::Read((handle, _))),
                    answer,
                } => answer.filled(handle, 0),
                PumpState::Yielded { .. } => panic!("unexpected request"),
                PumpState::Complete(err) => break err,
            }
        };

        assert_eq!(b"*\r\n", written.as_slice());
        assert_eq!("refused", err);
    }
}
