//! # io-pim backend
//!
//! IMAP as an io-pim backend, serving `mail.message.add`:
//! [`ImapPimBackend`] holds its configuration, the session it keeps
//! between additions and the token of the application's vocabulary, and
//! resolves its credentials through an io-pim secret source when it opens
//! a session, or adds on a session the application opened and lends it.
//!
//! It runs [`imap_session_connect`], [`imap_session_start`],
//! [`imap_message_append`], [`imap_noop`] and [`imap_logout`] over the
//! application's vocabulary, which holds the network requests, the tag
//! request, the random bytes of a SCRAM nonce and what the secret source
//! asks. An APPEND needs no selected mailbox, so the backend never selects
//! one.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};
use core::{error::Error, fmt};

#[cfg(feature = "scram")]
use base64_codec::codec::Base64Codec;
use imap_codec::imap_types::{IntoStatic, flag::Flag, mailbox::Mailbox};
use io_free::{
    io::Io,
    net::{Handle, NetClose},
    random::RandomIo,
    vocab::{Vocab, Yields},
};
use io_pim::{
    error::PimError,
    mail::message_add::{PimMailMessageAddOutput, PimMailMessageAddParams},
    pim_impl,
    secret::PimSecret,
};
use io_sasl::{
    login::SaslLoginCreds, mechanism::Sasl, rfc4505::anonymous::SaslAnonymousCreds,
    rfc4616::plain::SaslPlainCreds, rfc7628::oauthbearer::SaslOauthbearerCreds,
    xoauth2::SaslXoauth2Creds,
};
#[cfg(feature = "scram")]
use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};
use log::debug;

#[cfg(feature = "scram")]
use crate::rfc7677::auth_scram_sha_256::ImapAuthScramSha256Error;
use crate::{
    coroutine::ImapSessionIo,
    rfc3501::{
        append::{ImapMessageAppendOptions, imap_message_append},
        login::ImapLoginError,
        logout::imap_logout,
        noop::imap_noop,
    },
    rfc7628::auth_oauthbearer::ImapAuthOauthbearerError,
    sasl::{
        auth_login::ImapAuthLoginError, auth_plain::ImapAuthPlainError,
        auth_xoauth2::ImapAuthXoauth2Error,
    },
    send::{ImapCommandError, ImapCommandFailure},
    session::{
        ImapSessionOpenError, ImapSessionOpenOptions, ImapSessionTransport, imap_session_connect,
        imap_session_start,
    },
};

/// What the backend asks of the application's vocabulary: opening a
/// session, closing its stream, and the random bytes of a SCRAM nonce.
pub trait ImapPimVocab: ImapSessionIo + Yields<NetClose> + RandomIo {}

impl<V: ImapSessionIo + Yields<NetClose> + RandomIo> ImapPimVocab for V {}

/// An IMAP server as an io-pim backend, over the vocabulary `V`, its
/// credentials resolved through the secret source `S`.
pub struct ImapPimBackend<S, V> {
    /// How to reach and authenticate to the server.
    pub config: ImapPimConfig<S>,
    session: Option<ImapPimSession>,
    io: Io<V>,
}

/// How to reach and authenticate to an IMAP server.
#[derive(Clone, Debug)]
pub struct ImapPimConfig<S> {
    /// Where the server listens.
    pub transport: ImapSessionTransport,
    /// The STARTTLS, SASL-IR, ID and ALPN options of the session.
    pub session: ImapSessionOpenOptions,
    /// How to authenticate, if at all: `None`, a local socket (a proxy
    /// such as sirup) or a server greeting with PREAUTH skips it.
    pub sasl: Option<ImapPimSasl<S>>,
}

/// A SASL mechanism and its credentials, the secret unresolved.
#[derive(Clone, Debug)]
pub enum ImapPimSasl<S> {
    /// ANONYMOUS, with its trace message.
    Anonymous(Option<String>),
    /// The IMAP LOGIN command.
    Login {
        /// The username.
        username: String,
        /// The password.
        password: S,
    },
    /// PLAIN.
    Plain {
        /// The authorization identity, if other than `authcid`.
        authzid: Option<String>,
        /// The authentication identity.
        authcid: String,
        /// The password.
        passwd: S,
    },
    /// OAUTHBEARER, its GS2 header naming the host and port of the
    /// transport.
    Oauthbearer {
        /// The username.
        username: String,
        /// The bearer token.
        token: S,
    },
    /// XOAUTH2.
    Xoauth2 {
        /// The username.
        username: String,
        /// The bearer token.
        token: S,
    },
    /// SCRAM-SHA-256, its client nonce made of 18 random bytes asked of
    /// the host at each session.
    #[cfg(feature = "scram")]
    ScramSha256 {
        /// The username.
        username: String,
        /// The password.
        password: S,
    },
}

/// An open, authenticated IMAP session.
#[derive(Clone, Debug)]
struct ImapPimSession {
    handle: Handle,
    /// Whether the application opened the session and lent it: the
    /// backend then neither checks it with `NOOP` nor ends it.
    lent: bool,
}

impl<S, V: Vocab> ImapPimBackend<S, V> {
    /// A backend opening its session when it first adds a message.
    pub fn new(config: ImapPimConfig<S>) -> Self {
        Self {
            config,
            session: None,
            io: Io::new(),
        }
    }

    /// A backend adding on `handle`, an authenticated session the
    /// application opened on the same host, so a send and its copy need
    /// no second login.
    ///
    /// The application keeps the session alive and ends it: the backend
    /// checks it with no `NOOP` and its [`close`](io_pim::pim::Pim::close)
    /// leaves it open. A lent session failing other than by a refusal is
    /// dropped, not closed, and the next addition opens a session of the
    /// backend's own from `config`.
    pub fn with_session(config: ImapPimConfig<S>, handle: Handle) -> Self {
        Self {
            config,
            session: Some(ImapPimSession { handle, lent: true }),
            io: Io::new(),
        }
    }
}

pim_impl! {
    impl[S, V] for ImapPimBackend<S, V> where [S: PimSecret<V>, V: ImapPimVocab] {
        mail_message_add => imap_pim_message_add,
    }
    close => imap_pim_close
}

/// Adds a message to a mailbox: refuses a mailbox name or a flag IMAP
/// cannot carry before any I/O, then APPENDs the message on the session
/// the backend keeps, or on one it opens.
///
/// The id is the UID the server names through APPENDUID (RFC 4315), none
/// without it. A server refusing the APPEND leaves the session kept; an
/// APPEND failing otherwise closes it, the next addition opening another.
async fn imap_pim_message_add<S: PimSecret<V>, V: ImapPimVocab>(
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
    let session = backend.session().await?;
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

/// Ends the session the backend opened, if any; a lent one stays open.
async fn imap_pim_close<S: PimSecret<V>, V: ImapPimVocab>(backend: &mut ImapPimBackend<S, V>) {
    let Some(session) = backend.session.take().filter(|session| !session.lent) else {
        return;
    };

    debug!("close session");
    let _ = imap_logout(backend.io, session.handle).await;
    let _ = backend.io.close(session.handle).await;
}

impl<S: PimSecret<V>, V: ImapPimVocab> ImapPimBackend<S, V> {
    /// Takes the lent session, or the kept one if it still answers
    /// `NOOP`, else opens one.
    ///
    /// A kept session failing its `NOOP` is closed and reopened: nothing
    /// was handed over on it yet.
    async fn session(&mut self) -> Result<ImapPimSession, PimError> {
        let io = self.io;

        if let Some(session) = self.session.take() {
            if session.lent {
                return Ok(session);
            }

            match imap_noop(io, session.handle).await {
                Ok(_) => return Ok(session),
                Err(_) => {
                    debug!("reopen session failing its noop");
                    let _ = io.close(session.handle).await;
                }
            }
        }

        let config = &self.config;
        let sasl = match (&config.transport, &config.sasl) {
            (ImapSessionTransport::Unix(_), _) | (_, None) => None,
            (_, Some(sasl)) => Some(imap_pim_sasl(io, &config.transport, sasl).await?),
        };

        let handle = imap_session_connect(io, &config.transport, &config.session)
            .await
            .map_err(PimError::failed)?;

        let started =
            imap_session_start(io, handle, &config.transport, sasl, config.session.clone()).await;

        if let Err(err) = started {
            let _ = io.close(handle).await;

            if imap_pim_auth_refused(&err)
                && let Some(sasl) = &config.sasl
            {
                debug!("forget the secret the server refused");
                imap_pim_sasl_forget(sasl);
            }

            return Err(PimError::failed(err));
        }

        Ok(ImapPimSession {
            handle,
            lent: false,
        })
    }
}

/// Resolves the credentials of `sasl`, the OAUTHBEARER header naming the
/// host and port of `transport`, the SCRAM nonce asked of the host.
///
/// A secret that cannot be resolved is a refusal; random bytes the host
/// cannot give are a failure, met before the password is asked.
async fn imap_pim_sasl<S: PimSecret<V>, V: RandomIo>(
    io: Io<V>,
    transport: &ImapSessionTransport,
    sasl: &ImapPimSasl<S>,
) -> Result<Sasl, PimError> {
    Ok(match sasl {
        ImapPimSasl::Anonymous(message) => Sasl::Anonymous(SaslAnonymousCreds {
            message: message.clone(),
        }),
        ImapPimSasl::Login { username, password } => Sasl::Login(SaslLoginCreds {
            username: username.clone(),
            password: password.get(io).await.map_err(PimError::refused)?,
        }),
        ImapPimSasl::Plain {
            authzid,
            authcid,
            passwd,
        } => Sasl::Plain(SaslPlainCreds {
            authzid: authzid.clone(),
            authcid: authcid.clone(),
            passwd: passwd.get(io).await.map_err(PimError::refused)?,
        }),
        ImapPimSasl::Oauthbearer { username, token } => {
            let (host, port) = match transport {
                ImapSessionTransport::Tcp { host, port }
                | ImapSessionTransport::Tls { host, port } => (host.clone(), *port),
                ImapSessionTransport::Unix(path) => (path.clone(), 0),
            };

            Sasl::Oauthbearer(SaslOauthbearerCreds {
                username: username.clone(),
                host,
                port,
                token: token.get(io).await.map_err(PimError::refused)?,
            })
        }
        ImapPimSasl::Xoauth2 { username, token } => Sasl::Xoauth2(SaslXoauth2Creds {
            username: username.clone(),
            token: token.get(io).await.map_err(PimError::refused)?,
        }),
        #[cfg(feature = "scram")]
        ImapPimSasl::ScramSha256 { username, password } => {
            let random = io.random_bytes(18).await.map_err(PimError::failed)?;
            let mut nonce = Vec::with_capacity(24);
            Base64Codec::default().encode_vec(&random, &mut nonce);

            Sasl::ScramSha256(SaslScramCreds {
                username: username.clone(),
                password: password.get(io).await.map_err(PimError::refused)?,
                nonce,
                channel_binding: SaslGs2ChannelBinding::Unsupported,
            })
        }
    })
}

/// Forgets the secret of `sasl`, once the server refused it.
fn imap_pim_sasl_forget<S: PimSecret<V>, V>(sasl: &ImapPimSasl<S>) {
    match sasl {
        ImapPimSasl::Anonymous(_) => {}
        ImapPimSasl::Login { password, .. } => password.forget(),
        ImapPimSasl::Plain { passwd, .. } => passwd.forget(),
        ImapPimSasl::Oauthbearer { token, .. } | ImapPimSasl::Xoauth2 { token, .. } => {
            token.forget()
        }
        #[cfg(feature = "scram")]
        ImapPimSasl::ScramSha256 { password, .. } => password.forget(),
    }
}

/// Whether the server refused the credentials of a session with NO, as
/// opposed to failing to answer.
fn imap_pim_auth_refused(err: &ImapSessionOpenError) -> bool {
    let command = match err {
        ImapSessionOpenError::Login(ImapLoginError::Command(err))
        | ImapSessionOpenError::AuthLogin(ImapAuthLoginError::Command(err))
        | ImapSessionOpenError::AuthPlain(ImapAuthPlainError::Command(err))
        | ImapSessionOpenError::AuthOauthbearer(ImapAuthOauthbearerError::Command(err))
        | ImapSessionOpenError::AuthXoauth2(ImapAuthXoauth2Error::Command(err)) => err,
        #[cfg(feature = "scram")]
        ImapSessionOpenError::AuthScramSha256(ImapAuthScramSha256Error::Command(err)) => err,
        ImapSessionOpenError::AuthOauthbearer(ImapAuthOauthbearerError::NoWithError { .. })
        | ImapSessionOpenError::AuthXoauth2(ImapAuthXoauth2Error::NoWithError { .. }) => {
            return true;
        }
        _ => return false,
    };

    matches!(command.failure, ImapCommandFailure::No(_))
}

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

impl<S, V> fmt::Debug for ImapPimBackend<S, V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImapPimBackend")
            .field("transport", &self.config.transport)
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}
