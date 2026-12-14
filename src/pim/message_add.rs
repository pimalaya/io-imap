//! # Message add
//!
//! The `mail.message.add` capability of the backend: the mailbox name and
//! the flags checked before any I/O, then the message APPENDed on the
//! session it keeps. An APPEND needs no selected mailbox.

use core::{error::Error, fmt};

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use imap_codec::imap_types::{IntoStatic, flag::Flag, mailbox::Mailbox};
use io_net::NetAsk;
use io_pim::{
    error::PimError,
    mail::message_add::{PimMailMessageAddOutput, PimMailMessageAddParams},
    secret::PimSecret,
};
use log::debug;

use crate::{
    pim::{
        ImapPimBackend, ImapPimVocab,
        session::{
            ImapPimOutcome, ImapPimSessionFate, imap_pim_session_fate, imap_pim_session_open,
        },
    },
    rfc3501::append::{ImapMessageAppendOptions, imap_message_append},
    send::{ImapCommandError, ImapCommandFailure},
};

/// A mailbox name or a flag IMAP cannot carry.
#[derive(Clone, Debug)]
pub enum ImapPimInputError {
    /// The mailbox name, with why IMAP refuses it.
    Mailbox(String, String),
    /// The flag, with why IMAP refuses it.
    Flag(String, String),
}

impl fmt::Display for ImapPimInputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mailbox(name, reason) => write!(f, "Invalid IMAP mailbox `{name}`: {reason}"),
            Self::Flag(flag, reason) => write!(f, "Invalid IMAP flag `{flag}`: {reason}"),
        }
    }
}

impl Error for ImapPimInputError {}

/// Adds a message to a mailbox on the kept session, or on one it opens.
///
/// The id is the UID the server names through APPENDUID (RFC 4315), none
/// without it. A server refusing the APPEND leaves the session kept; an
/// APPEND failing otherwise closes it, the next addition opening another.
pub(crate) async fn imap_pim_message_add<S: PimSecret<V>, V: ImapPimVocab>(
    backend: &mut ImapPimBackend<S, V>,
    params: &PimMailMessageAddParams<'_>,
) -> Result<PimMailMessageAddOutput, PimError> {
    let (mailbox, flags) = imap_pim_message_input(params)?;

    let io = backend.io;
    let session = imap_pim_session_open(backend).await?;
    let opts = ImapMessageAppendOptions {
        flags,
        ..Default::default()
    };

    debug!("append message");
    let append = imap_message_append(io, session.handle, mailbox, params.message, opts);
    let appended = append.await;
    let outcome = ImapPimOutcome::Appended(appended.as_ref().map(|_| ()));

    match imap_pim_session_fate(session.lent, outcome) {
        ImapPimSessionFate::Keep => backend.session = Some(session),
        ImapPimSessionFate::Close => {
            let _ = io.close(session.handle).await;
        }
        _ => {}
    }

    match appended {
        Ok((_, appenduid)) => {
            let id = appenduid.map(|(_, uid)| uid.to_string());
            Ok(PimMailMessageAddOutput { id })
        }
        Err(
            err @ ImapCommandError {
                failure: ImapCommandFailure::No(_) | ImapCommandFailure::Bad(_),
                ..
            },
        ) => Err(PimError::refused(err)),
        Err(err) => Err(PimError::failed(err)),
    }
}

/// The mailbox and the flags of `params`, refused before any I/O when
/// IMAP cannot carry them.
fn imap_pim_message_input<'a>(
    params: &'a PimMailMessageAddParams<'_>,
) -> Result<(Mailbox<'a>, Vec<Flag<'static>>), PimError> {
    let mailbox = Mailbox::try_from(params.collection.as_str()).map_err(|err| {
        PimError::refused(ImapPimInputError::Mailbox(
            params.collection.clone(),
            err.to_string(),
        ))
    })?;

    let mut flags = Vec::with_capacity(params.flags.len());

    for flag in &params.flags {
        let parsed = Flag::try_from(flag.as_str()).map_err(|err| {
            PimError::refused(ImapPimInputError::Flag(flag.clone(), err.to_string()))
        })?;
        flags.push(parsed.into_static());
    }

    Ok((mailbox, flags))
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::String, vec};

    use imap_codec::imap_types::mailbox::Mailbox;
    use io_free::buffer::Handle;
    use io_pim::{
        error::PimError, mail::message_add::PimMailMessageAddParams, secret::raw::PimSecretRaw,
    };

    use crate::{
        coroutine::Imap,
        pim::{ImapPimBackend, ImapPimConfig, message_add::*},
        session::ImapSessionTransport,
        tests::Hand,
    };

    fn params(flag: &str) -> PimMailMessageAddParams<'static> {
        PimMailMessageAddParams {
            collection: String::from("Sent"),
            message: b"Subject: 1\r\n\r\nHello.\r\n",
            flags: vec![String::from(flag)],
        }
    }

    #[test]
    fn a_flag_imap_cannot_carry_is_refused_before_any_io() {
        let refused = params("two words");
        let refused = imap_pim_message_input(&refused);
        assert!(matches!(refused, Err(PimError::Refused(_))), "{refused:?}");

        let seen = params("\\Seen");
        let (mailbox, flags) = imap_pim_message_input(&seen).unwrap();
        assert!(matches!(mailbox, Mailbox::Other(_)), "{mailbox:?}");
        assert_eq!(1, flags.len());
    }

    /// The UID APPENDUID names is the id of the message added, on the
    /// session the application lent and kept for the next addition.
    #[test]
    fn the_appenduid_is_the_id_of_the_message_added() {
        let config = ImapPimConfig::<PimSecretRaw> {
            transport: ImapSessionTransport::Tcp {
                host: String::from("imap.example.org"),
                port: 143,
            },
            session: Default::default(),
            sasl: None,
        };
        let mut backend = ImapPimBackend::<_, Imap>::with_session(config, Handle(0));
        let mut hand = Hand::new(&[b"+ go\r\n", b"A1 OK [APPENDUID 7 42] stored\r\n"]);

        let params = params("\\Seen");
        let added = hand.pump(imap_pim_message_add(&mut backend, &params));

        assert_eq!(added.unwrap().id.as_deref(), Some("42"));
        assert!(backend.session.is_some());

        let written = String::from_utf8_lossy(&hand.written);
        let append = format!("A1 APPEND Sent (\\Seen) {{{}}}\r\n", params.message.len());
        assert!(written.starts_with(&append), "{written}");
        assert!(hand.closed.is_empty());
    }
}
