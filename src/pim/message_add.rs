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
    pim::{ImapPimBackend, ImapPimVocab, session::imap_pim_session_open},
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

    let io = backend.io;
    let session = imap_pim_session_open(backend).await?;
    let opts = ImapMessageAppendOptions {
        flags,
        ..Default::default()
    };

    debug!("append message");
    let appended = imap_message_append(io, session.handle, mailbox, params.message, opts);

    match appended.await {
        Ok((_, appenduid)) => {
            backend.session = Some(session);
            let id = appenduid.map(|(_, uid)| uid.to_string());
            Ok(PimMailMessageAddOutput { id })
        }
        Err(
            err @ ImapCommandError {
                failure: ImapCommandFailure::No(_) | ImapCommandFailure::Bad(_),
                ..
            },
        ) => {
            backend.session = Some(session);
            Err(PimError::refused(err))
        }
        Err(err) => {
            if !session.lent {
                let _ = io.close(session.handle).await;
            }

            Err(PimError::failed(err))
        }
    }
}
