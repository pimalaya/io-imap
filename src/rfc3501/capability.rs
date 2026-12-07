//! IMAP CAPABILITY coroutine returning the advertised capability list.
//!
//! # Example
//!
//! ```rust,no_run
//! use std::{
//!     io::{Read, Write},
//!     net::TcpStream,
//!     pin::pin,
//! };
//!
//! use io_free::{
//!     buffer::ReadBuffer,
//!     io::Io,
//!     net::{Handle, NetOutput, NetYield},
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::capability::imap_capability_get,
//!     types::core::TagGenerator,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let coroutine = pin!(imap_capability_get(Io::<Imap>::new(), Handle(0)));
//! let buffer = ReadBuffer::new(4096, 1024 * 1024);
//! let mut pump = Pump::<Imap, _, _>::new(coroutine, buffer);
//!
//! let output = loop {
//!     match pump.resume() {
//!         PumpState::Yielded {
//!             request,
//!             mut answer,
//!         } => match request {
//!             ImapYield::Tag(()) => {
//!                 answer.reply(ImapOutput::Tag(tags.generate()))
//!             }
//!             ImapYield::Net(NetYield::Write((_, bytes))) => {
//!                 stream.write_all(&bytes).unwrap();
//!                 answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
//!             }
//!             ImapYield::Net(NetYield::Read((handle, _))) => {
//!                 let n =
//!                     stream.read(answer.spare(handle).unwrap()).unwrap();
//!                 answer.filled(handle, n);
//!             }
//!             _ => unreachable!(
//!                 "CAPABILITY only asks tags, reads and writes"
//!             ),
//!         },
//!         PumpState::Complete(output) => break output,
//!     }
//! };
//!
//! println!("{:?}", output.unwrap());
//! ```

use core::{error::Error, fmt};

use alloc::vec::Vec;

use imap_codec::imap_types::{
    auth::AuthMechanism,
    command::CommandBody,
    response::{Capability, Code, Data, StatusBody},
};
use io_free::{io::Io, net::Handle};
use io_sasl::mechanism::SaslMechanism;
use log::trace;

use crate::{
    coroutine::ImapIo,
    send::{ImapCommandError, ImapSendBudget, ImapSendOutput, ImapStatusError, imap_send_ok_with},
};

/// Failure causes during the IMAP CAPABILITY flow.
#[derive(Clone, Debug)]
pub enum ImapCapabilityGetError {
    /// The command failed.
    Command(ImapCommandError),
    /// The response carried no capability list, neither as untagged
    /// data nor as a response code.
    MissingCapability,
}

impl fmt::Display for ImapCapabilityGetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::MissingCapability => {
                f.write_str("IMAP CAPABILITY failed: server did not advertise any capability")
            }
        }
    }
}

impl Error for ImapCapabilityGetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::MissingCapability => None,
        }
    }
}

impl From<ImapCommandError> for ImapCapabilityGetError {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

impl ImapCapabilityGetError {
    /// The status of the NO or BAD that refused the command.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Command(err) => err.status(),
            Self::MissingCapability => None,
        }
    }

    /// Whether the server closed the session with BYE.
    pub(crate) fn is_bye(&self) -> bool {
        match self {
            Self::Command(err) => err.is_bye(),
            Self::MissingCapability => false,
        }
    }
}

/// Requests the advertised capability list with `CAPABILITY`, within the
/// budget of the commands sent before authentication.
pub async fn imap_capability_get<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
) -> Result<Vec<Capability<'static>>, ImapCapabilityGetError> {
    let body = CommandBody::Capability;
    trace!("send IMAP command {body:?}");

    let out = imap_send_ok_with(io, handle, body, ImapSendBudget::PRE_AUTH).await?;

    capability_from(out.code(), &out).ok_or(ImapCapabilityGetError::MissingCapability)
}

/// The capability list an exchange announced: in the response code of
/// its completion, in an untagged CAPABILITY, or in the response code of
/// an untagged status, the last one read winning in that order.
pub(crate) fn capability_from(
    completion: Option<&Code<'static>>,
    out: &ImapSendOutput,
) -> Option<Vec<Capability<'static>>> {
    let mut capability = None;

    if let Some(Code::Capability(announced)) = completion {
        capability = Some(announced);
    }

    for data in &out.data {
        if let Data::Capability(announced) = data {
            capability = Some(announced);
        }
    }

    for StatusBody { code, .. } in &out.untagged {
        if let Some(Code::Capability(announced)) = code {
            capability = Some(announced);
        }
    }

    capability.map(|capability| capability.as_ref().to_vec())
}

/// Returns the authentication mechanisms available for `capabilities`,
/// most preferred first and the legacy `LOGIN` command last, as the
/// [`SaslMechanism`] tags a client authenticates with.
///
/// Every advertised `AUTH=` capability maps to its mechanism; unknown
/// ones are ignored. `SaslMechanism::Login` (the plain IMAP `LOGIN`
/// command, per this crate's SASL convention) is offered unless the
/// server advertises `LOGINDISABLED`, the last-resort mechanism. A
/// perdition-style proxy advertising a bare `IMAP4 IMAP4REV1`, with no
/// `AUTH=` and no `LOGINDISABLED`, therefore yields just
/// `[SaslMechanism::Login]`.
pub fn available_auth_mechanisms(capabilities: &[Capability]) -> Vec<SaslMechanism> {
    let advertises = |name: &str| {
        capabilities.iter().any(|capability| match capability {
            Capability::Auth(mechanism) => {
                AuthMechanism::as_ref(mechanism).eq_ignore_ascii_case(name)
            }
            _ => false,
        })
    };

    let mut mechanisms = Vec::new();

    if advertises("SCRAM-SHA-256") {
        mechanisms.push(SaslMechanism::ScramSha256);
    }

    if advertises("PLAIN") {
        mechanisms.push(SaslMechanism::Plain);
    }

    if advertises("OAUTHBEARER") {
        mechanisms.push(SaslMechanism::OAuthBearer);
    }

    if advertises("XOAUTH2") {
        mechanisms.push(SaslMechanism::XOAuth2);
    }

    if advertises("ANONYMOUS") {
        mechanisms.push(SaslMechanism::Anonymous);
    }

    let login_disabled = capabilities
        .iter()
        .any(|capability| matches!(capability, Capability::LoginDisabled));

    if !login_disabled {
        mechanisms.push(SaslMechanism::Login);
    }

    mechanisms
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned;

    use io_free::io::Io;

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc3501::capability::*,
        send::{ImapCommandFailure, ImapSendError},
    };

    fn capability(steps: &[Step<'_>]) -> Result<Vec<Capability<'static>>, ImapCapabilityGetError> {
        script(imap_capability_get(Io::<Imap>::new(), HANDLE), steps)
    }

    #[test]
    fn data_capability_returns_capabilities() {
        let reply = b"* CAPABILITY IMAP4REV1 STARTTLS IDLE\r\nA1 OK CAPABILITY completed\r\n";
        let caps = capability(&[Write(b"A1 CAPABILITY\r\n"), Read(reply)]).unwrap();

        assert_eq!(3, caps.len());
        assert!(caps.contains(&Capability::Imap4Rev1));
        assert!(caps.contains(&Capability::StartTls));
        assert!(caps.contains(&Capability::Idle));
    }

    #[test]
    fn tagged_code_capability_returns_capabilities() {
        let reply = b"A1 OK [CAPABILITY IMAP4REV1 IDLE] done\r\n";
        let caps = capability(&[Write(b"A1 CAPABILITY\r\n"), Read(reply)]).unwrap();

        assert_eq!(2, caps.len());
    }

    #[test]
    fn no_capability_returns_missing_error() {
        let reply = b"A1 OK CAPABILITY completed\r\n";
        let err = capability(&[Write(b"A1 CAPABILITY\r\n"), Read(reply)]).unwrap_err();

        assert!(matches!(err, ImapCapabilityGetError::MissingCapability));
    }

    #[test]
    fn endless_untagged_run_returns_too_long_error() {
        let reply = "* 1 EXISTS\r\n".repeat(2000);
        let steps = [Write(b"A1 CAPABILITY\r\n"), Read(reply.as_bytes())];
        let err = capability(&steps).unwrap_err();

        let ImapCapabilityGetError::Command(ImapCommandError {
            command: "CAPABILITY",
            failure: ImapCommandFailure::Send(ImapSendError::ResponseTooLong(budget)),
        }) = err
        else {
            panic!("expected ImapSendError::ResponseTooLong, got {err:?}");
        };
        assert_eq!(ImapSendBudget::PRE_AUTH, budget);
    }

    #[test]
    fn tagged_no_returns_no_error() {
        let reply = b"A1 NO server is sulking\r\n";
        let err = capability(&[Write(b"A1 CAPABILITY\r\n"), Read(reply)]).unwrap_err();

        let ImapCapabilityGetError::Command(ImapCommandError {
            command: "CAPABILITY",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "server is sulking");
    }

    #[test]
    fn bye_returns_bye_error() {
        let reply = b"* BYE going down\r\n";
        let err = capability(&[Write(b"A1 CAPABILITY\r\n"), Read(reply)]).unwrap_err();

        let ImapCapabilityGetError::Command(ImapCommandError {
            command: "CAPABILITY",
            failure: ImapCommandFailure::Bye(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bye, got {err:?}");
        };
        assert_eq!(text, "going down");
    }

    fn auth(name: &str) -> Capability<'static> {
        Capability::Auth(AuthMechanism::try_from(name.to_owned()).expect("valid mechanism"))
    }

    /// A perdition-style proxy: no AUTH=, no LOGINDISABLED.
    #[test]
    fn bare_capabilities_offer_only_the_login_command() {
        let caps = [Capability::Imap4Rev1];
        assert!(matches!(
            available_auth_mechanisms(&caps).as_slice(),
            [SaslMechanism::Login]
        ));
    }

    /// Advertisement order is PLAIN then SCRAM, but SCRAM outranks it and
    /// LOGIN always trails.
    #[test]
    fn advertised_mechanisms_are_ordered_by_preference_with_login_last() {
        let caps = [Capability::Imap4Rev1, auth("PLAIN"), auth("SCRAM-SHA-256")];
        assert!(matches!(
            available_auth_mechanisms(&caps).as_slice(),
            [
                SaslMechanism::ScramSha256,
                SaslMechanism::Plain,
                SaslMechanism::Login,
            ]
        ));
    }

    #[test]
    fn login_disabled_drops_the_login_command() {
        let caps = [auth("PLAIN"), Capability::LoginDisabled];
        assert!(matches!(
            available_auth_mechanisms(&caps).as_slice(),
            [SaslMechanism::Plain]
        ));
    }

    #[test]
    fn token_and_anonymous_mechanisms_are_recognised() {
        let caps = [auth("XOAUTH2"), auth("OAUTHBEARER"), auth("ANONYMOUS")];
        assert!(matches!(
            available_auth_mechanisms(&caps).as_slice(),
            [
                SaslMechanism::OAuthBearer,
                SaslMechanism::XOAuth2,
                SaslMechanism::Anonymous,
                SaslMechanism::Login,
            ]
        ));
    }
}
