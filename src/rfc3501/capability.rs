//! # CAPABILITY
//!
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
//!     buffer::{Handle, ReadBuffer},
//!     io::Io,
//!     pump::{Pump, PumpState},
//! };
//! use io_imap::{
//!     coroutine::{Imap, ImapOutput, ImapYield},
//!     rfc3501::capability::imap_capability_get,
//! };
//! use io_net::{NetAnswer, NetOutput, NetYield};
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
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
//!             ImapYield::Random(len) => {
//!                 let mut bytes = vec![0; len];
//!                 getrandom::fill(&mut bytes).unwrap();
//!                 answer.reply(ImapOutput::Random(Ok(bytes)))
//!             }
//!             ImapYield::Net(NetYield::Write(write)) => {
//!                 stream.write_all(&write.bytes).unwrap();
//!                 answer.reply(ImapOutput::Net(NetOutput::Write(Ok(()))));
//!             }
//!             ImapYield::Net(NetYield::Read(read)) => {
//!                 let spare = answer.spare(read.handle).unwrap();
//!                 let n = stream.read(spare).unwrap();
//!                 answer.filled(read.handle, n);
//!             }
//!             _ => unreachable!(
//!                 "CAPABILITY only asks random octets, reads and writes"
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
use io_free::{buffer::Handle, io::Io};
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

    use imap_codec::imap_types::{auth::AuthMechanism, response::Capability};
    use io_sasl::mechanism::SaslMechanism;

    use crate::rfc3501::capability::*;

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
