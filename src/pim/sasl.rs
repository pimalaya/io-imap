//! # SASL
//!
//! The SASL mechanism of the backend, its secret resolved through an io-pim
//! secret source when a session opens, and forgotten once the server refused
//! it.

use alloc::string::String;
#[cfg(feature = "scram")]
use alloc::vec::Vec;

#[cfg(feature = "scram")]
use base64_codec::codec::Base64Codec;
use io_free::io::Io;
use io_pim::{error::PimError, secret::PimSecret};
#[cfg(feature = "scram")]
use io_random::RandomAsk;
use io_random::RandomIo;
use io_sasl::{
    login::SaslLoginCreds, mechanism::Sasl, rfc4505::anonymous::SaslAnonymousCreds,
    rfc4616::plain::SaslPlainCreds, rfc7628::oauthbearer::SaslOauthbearerCreds,
    xoauth2::SaslXoauth2Creds,
};
#[cfg(feature = "scram")]
use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

#[cfg(feature = "scram")]
use crate::rfc7677::auth_scram_sha_256::ImapAuthScramSha256Error;
use crate::{
    rfc3501::login::ImapLoginError,
    rfc7628::auth_oauthbearer::ImapAuthOauthbearerError,
    sasl::{
        auth_login::ImapAuthLoginError, auth_plain::ImapAuthPlainError,
        auth_xoauth2::ImapAuthXoauth2Error,
    },
    send::ImapCommandFailure,
    session::{ImapSessionOpenError, ImapSessionTransport},
};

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

/// Resolves the credentials of `sasl`, the OAUTHBEARER header naming the
/// host and port of `transport`, the SCRAM nonce asked of the host.
///
/// A secret that cannot be resolved is a refusal; random bytes the host
/// cannot give are a failure, met before the password is asked.
pub(crate) async fn imap_pim_sasl<S: PimSecret<V>, V: RandomIo>(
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
pub(crate) fn imap_pim_sasl_forget<S: PimSecret<V>, V>(sasl: &ImapPimSasl<S>) {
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
pub(crate) fn imap_pim_auth_refused(err: &ImapSessionOpenError) -> bool {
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

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use io_free::io::Io;
    use io_pim::secret::raw::PimSecretRaw;
    use io_sasl::mechanism::Sasl;
    use secrecy::SecretString;

    use crate::{coroutine::Imap, pim::sasl::*, session::ImapSessionTransport, tests::Hand};

    const IO: Io<Imap> = Io::new();

    fn transport() -> ImapSessionTransport {
        ImapSessionTransport::Tcp {
            host: String::from("imap.example.org"),
            port: 143,
        }
    }

    fn password() -> PimSecretRaw {
        PimSecretRaw(SecretString::from("s3cret"))
    }

    #[test]
    fn a_plain_addition_asks_no_random_bytes() {
        let sasl = ImapPimSasl::Plain {
            authzid: None,
            authcid: String::from("alice"),
            passwd: password(),
        };
        let mut hand = Hand::new(&[]);
        let resolved = hand.pump(imap_pim_sasl(IO, &transport(), &sasl));

        assert!(matches!(resolved, Ok(Sasl::Plain(_))), "{resolved:?}");
        assert!(hand.asked.is_empty());
    }

    /// The client nonce of a SCRAM exchange is the 18 bytes the host drew,
    /// in base64.
    #[cfg(feature = "scram")]
    #[test]
    fn a_scram_nonce_is_the_random_bytes_of_the_host() {
        let sasl = ImapPimSasl::ScramSha256 {
            username: String::from("alice"),
            password: password(),
        };
        let mut hand = Hand::new(&[]);
        let resolved = hand.pump(imap_pim_sasl(IO, &transport(), &sasl));

        let Ok(Sasl::ScramSha256(creds)) = resolved else {
            panic!("expected SCRAM credentials, got {resolved:?}");
        };
        assert_eq!(b"AAECAwQFBgcICQoLDA0ODxAR".as_slice(), creds.nonce);
        assert_eq!(hand.asked, [18]);
    }

    /// A host without a source of random bytes fails the SCRAM credentials
    /// before the password is asked.
    #[cfg(feature = "scram")]
    #[test]
    fn a_scram_addition_fails_on_a_host_without_random_bytes() {
        use io_pim::error::PimError;
        use io_random::RandomError;

        let sasl = ImapPimSasl::ScramSha256 {
            username: String::from("alice"),
            password: password(),
        };
        let mut hand = Hand::new(&[]);
        hand.unavailable = true;

        let Err(PimError::Failed(err)) = hand.pump(imap_pim_sasl(IO, &transport(), &sasl)) else {
            panic!("expected a failed resolution");
        };
        assert!(matches!(
            err.downcast_ref::<RandomError>(),
            Some(RandomError::Unavailable)
        ));
        assert_eq!(hand.asked, [18]);
    }
}
