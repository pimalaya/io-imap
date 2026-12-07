//! IMAP SASL SCRAM-SHA-256 coroutine; supports both the non-IR and
//! SASL-IR (RFC 4959) flows.
//!
//! The mechanism itself lives in io-sasl: this coroutine holds the IMAP
//! half of the exchange, the `AUTHENTICATE SCRAM-SHA-256` command, the
//! continuation requests, the tagged response and the post-auth
//! follow-ups, and asks [`SaslScramSha256`] what to put in each
//! response. The salted password, the client proof and the
//! verification of the server signature are the mechanism's, and so is
//! the refusal of an exchange that ends before that verification ran.
//!
//! The client nonce travels with the credentials, an I/O-free coroutine
//! having no source of randomness; [`ImapClientStd::connect`] draws one
//! for credentials that carry none.
//!
//! [`ImapClientStd::connect`]: crate::client::ImapClientStd::connect
//!
//! SCRAM: <https://www.rfc-editor.org/rfc/rfc5802>
//! SCRAM-SHA-256: <https://www.rfc-editor.org/rfc/rfc7677>
//! SASL-IR: <https://www.rfc-editor.org/rfc/rfc4959>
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
//!     rfc7677::auth_scram_sha_256::{
//!         ImapAuthScramSha256Options, imap_auth_scram_sha256,
//!     },
//!     types::core::TagGenerator,
//! };
//! use io_sasl::{
//!     rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds,
//! };
//!
//! let mut stream = TcpStream::connect("localhost:143").unwrap();
//! let mut tags = TagGenerator::new();
//!
//! let creds = SaslScramCreds {
//!     username: "alice".into(),
//!     password: "secret".to_string().into(),
//!     nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
//!     channel_binding: SaslGs2ChannelBinding::Unsupported,
//! };
//!
//! let io = Io::<Imap>::new();
//! let coroutine = pin!(imap_auth_scram_sha256(
//!     io,
//!     Handle(0),
//!     creds,
//!     ImapAuthScramSha256Options::default()
//! ));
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
//!                 "the command only asks tags, reads and writes"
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
    core::{IString, NString},
    response::Capability,
};
use io_free::{io::Io, net::Handle};
use io_sasl::{
    coroutine::SaslCoroutine,
    mechanism::SaslMechanism,
    rfc5802::{SaslScramCreds, SaslScramError, SaslScramOptions},
    rfc7677::scram_sha_256::SaslScramSha256,
};

use crate::{
    coroutine::ImapIo,
    rfc3501::capability::ImapCapabilityGetError,
    sasl::exchange::{ImapAuthFailure, ImapAuthPolicy, imap_authenticate},
    send::{ImapCommandError, ImapStatusError},
};

/// Failure causes during the SASL SCRAM-SHA-256 flow.
#[derive(Clone, Debug)]
pub enum ImapAuthScramSha256Error {
    /// The AUTHENTICATE command failed: a NO refuses the credentials,
    /// a BAD the command.
    Command(ImapCommandError),
    /// The credentials carry an empty client nonce.
    EmptyNonce,
    /// The server never sent the expected continuation request.
    ExpectedContinuationRequest,
    /// The server returned OK before the mechanism could complete.
    UnexpectedOk,
    /// The mechanism refused the exchange.
    ///
    /// Every RFC 5802 failure lands here: a malformed server message, a
    /// server nonce that does not extend the client one, an error the
    /// server reported in place of its proof, a signature that does not
    /// match, and an exchange ending before that signature was checked
    /// at all.
    Mechanism(SaslScramError),
    /// The follow-up CAPABILITY command failed.
    Capability(ImapCapabilityGetError),
    /// The follow-up ID command failed.
    ServerId(ImapCommandError),
}

impl fmt::Display for ImapAuthScramSha256Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(err) => fmt::Display::fmt(err, f),
            Self::EmptyNonce => f.write_str("IMAP AUTHENTICATE SCRAM-SHA-256 failed: client nonce is empty"),
            Self::ExpectedContinuationRequest => f.write_str("IMAP AUTHENTICATE SCRAM-SHA-256 failed: server did not send the expected continuation request"),
            Self::UnexpectedOk => f.write_str("IMAP AUTHENTICATE SCRAM-SHA-256 failed: server returned OK before the mechanism could complete"),
            Self::Mechanism(_) => f.write_str("IMAP AUTHENTICATE SCRAM-SHA-256 failed"),
            Self::Capability(err) => fmt::Display::fmt(err, f),
            Self::ServerId(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for ImapAuthScramSha256Error {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Command(err) => err.source(),
            Self::Mechanism(err) => Some(err),
            Self::Capability(err) => err.source(),
            Self::ServerId(err) => err.source(),
            _ => None,
        }
    }
}

impl From<SaslScramError> for ImapAuthScramSha256Error {
    fn from(err: SaslScramError) -> Self {
        Self::Mechanism(err)
    }
}

impl From<ImapCommandError> for ImapAuthScramSha256Error {
    fn from(err: ImapCommandError) -> Self {
        Self::Command(err)
    }
}

impl From<ImapCapabilityGetError> for ImapAuthScramSha256Error {
    fn from(err: ImapCapabilityGetError) -> Self {
        Self::Capability(err)
    }
}

impl ImapAuthScramSha256Error {
    /// The status of the NO or BAD that refused the AUTHENTICATE.
    pub(crate) fn status(&self) -> Option<&ImapStatusError> {
        match self {
            Self::Command(err) => err.status(),
            Self::EmptyNonce
            | Self::ExpectedContinuationRequest
            | Self::UnexpectedOk
            | Self::Mechanism(_)
            | Self::Capability(_)
            | Self::ServerId(_) => None,
        }
    }

    /// Whether the server closed the session with BYE.
    pub(crate) fn is_bye(&self) -> bool {
        match self {
            Self::Command(err) => err.is_bye(),
            Self::EmptyNonce
            | Self::ExpectedContinuationRequest
            | Self::UnexpectedOk
            | Self::Mechanism(_)
            | Self::Capability(_)
            | Self::ServerId(_) => false,
        }
    }
}

impl ImapAuthFailure<SaslScramSha256> for ImapAuthScramSha256Error {
    const COMMAND: &'static str = "AUTHENTICATE SCRAM-SHA-256";

    fn server_id(err: ImapCommandError) -> Self {
        Self::ServerId(err)
    }

    fn expected_continuation() -> Self {
        Self::ExpectedContinuationRequest
    }

    fn unexpected_ok() -> Self {
        Self::UnexpectedOk
    }
}

/// Options for [`imap_auth_scram_sha256`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ImapAuthScramSha256Options {
    /// `true` selects SASL-IR (RFC 4959, inline client-first-message);
    /// `false` selects the non-IR upload-after-challenge flow.
    pub initial_request: bool,
    /// Fetch CAPABILITY after authentication when the tagged response
    /// carries no capability data. Defaults to `false`.
    pub ensure_capabilities: bool,
    /// Chain an RFC 2971 ID round-trip right after authentication, as
    /// required by some providers.
    ///
    /// Defaults to `None` (no ID); an empty list sends ID NIL.
    pub auto_id: Option<Vec<(IString<'static>, NString<'static>)>>,
    /// The bounds on the iteration count the server may announce.
    ///
    /// Defaults to those of io-sasl, 4096 to five million.
    pub scram: SaslScramOptions,
}

/// Authenticates with `creds` through `AUTHENTICATE SCRAM-SHA-256`,
/// returning the capabilities observed.
///
/// The credentials carry the client nonce, which must be printable ASCII
/// without commas and which RFC 5802 wants drawn from at least 18 bytes
/// of cryptographic randomness. It is an input rather than something
/// drawn here, an I/O-free coroutine having no source of randomness, and
/// it makes the exchange deterministically testable. An empty one fails
/// with `EmptyNonce` before anything is written: any server nonce would
/// extend it. One shorter than 18 bytes or outside that alphabet fails
/// with `InvalidNonce`, before anything is written as well.
///
/// They also carry the channel binding, which decides whether the
/// exchange announces `SCRAM-SHA-256` or `SCRAM-SHA-256-PLUS`. This crate
/// never asks a TLS session what it exported, so a caller wanting a bound
/// exchange extracts the material itself.
///
/// Depending on `opts.initial_request`, the client-first-message goes
/// inline with the AUTHENTICATE command (SASL-IR) or is uploaded after
/// the server challenge.
pub async fn imap_auth_scram_sha256<V: ImapIo>(
    io: Io<V>,
    handle: Handle,
    creds: SaslScramCreds,
    opts: ImapAuthScramSha256Options,
) -> Result<Vec<Capability<'static>>, ImapAuthScramSha256Error> {
    if creds.nonce.is_empty() {
        return Err(ImapAuthScramSha256Error::EmptyNonce);
    }

    let mechanism = SaslScramSha256::new(creds, opts.scram);

    let name = match mechanism.mechanism() {
        SaslMechanism::ScramSha256Plus => AuthMechanism::ScramSha256Plus,
        _ => AuthMechanism::ScramSha256,
    };

    let policy = ImapAuthPolicy {
        initial_request: opts.initial_request,
        ensure_capabilities: opts.ensure_capabilities,
        auto_id: opts.auto_id,
    };

    imap_authenticate(io, handle, name, mechanism, policy).await
}

#[cfg(test)]
mod tests {
    use alloc::{
        format,
        string::{String, ToString},
    };

    use base64_codec::codec::Base64Codec;
    use hmac::{Hmac, KeyInit, Mac};
    use io_free::io::Io;
    use io_sasl::rfc5801::{SaslGs2ChannelBinding, SaslGs2ChannelBindingKind};
    use secrecy::SecretString;
    use sha2::{Digest, Sha256};

    use crate::{
        coroutine::{
            Imap,
            script::{HANDLE, Step, Step::*, script},
        },
        rfc7677::auth_scram_sha_256::*,
        send::ImapCommandFailure,
    };

    type HmacSha256 = Hmac<Sha256>;

    const NONCE: &str = "fyko+d2lbbFgONRv9qkxdawL";
    const SALT_B64: &str = "QSXCR+Q6sek8bf92";
    const ITERATIONS: u32 = 4096;

    fn creds() -> SaslScramCreds {
        SaslScramCreds {
            username: "alice".to_string(),
            password: SecretString::from("secret"),
            nonce: NONCE.as_bytes().to_vec(),
            channel_binding: SaslGs2ChannelBinding::Unsupported,
        }
    }

    fn scram(
        creds: SaslScramCreds,
        opts: ImapAuthScramSha256Options,
        steps: &[Step<'_>],
    ) -> Result<Vec<Capability<'static>>, ImapAuthScramSha256Error> {
        script(
            imap_auth_scram_sha256(Io::<Imap>::new(), HANDLE, creds, opts),
            steps,
        )
    }

    fn ir() -> ImapAuthScramSha256Options {
        ImapAuthScramSha256Options {
            initial_request: true,
            ..Default::default()
        }
    }

    fn encode(bytes: impl AsRef<[u8]>) -> String {
        let mut encoded = Vec::new();
        Base64Codec::default().encode_vec(bytes.as_ref(), &mut encoded);
        String::from_utf8(encoded).expect("ascii base64")
    }

    fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
        let mut mac = HmacSha256::new_from_slice(key).unwrap();
        mac.update(data);
        mac.finalize().into_bytes().to_vec()
    }

    /// The messages of an exchange between this client and a server
    /// holding the same password, computed here rather than by the
    /// mechanism under test, so that what verifies the signature is not
    /// what produced it: the client-first-message and the client-final
    /// one in base64, the two server challenges as lines.
    struct Exchange {
        client_first: String,
        server_first: String,
        client_final: String,
        server_final: String,
    }

    fn exchange() -> Exchange {
        let client_first_bare = format!("n=alice,r={NONCE}");
        let server_first = format!("r={NONCE}ServerExtra,s={SALT_B64},i={ITERATIONS}");
        let client_final_without_proof = format!("c=biws,r={NONCE}ServerExtra");
        let auth_message =
            format!("{client_first_bare},{server_first},{client_final_without_proof}");

        let mut salt = Vec::new();
        assert!(Base64Codec::default().decode_vec(SALT_B64.as_bytes(), &mut salt));
        let mut salted_password = [0u8; 32];
        pbkdf2::pbkdf2_hmac::<Sha256>(b"secret", &salt, ITERATIONS, &mut salted_password);

        let client_key = hmac(&salted_password, b"Client Key");
        let stored_key = Sha256::digest(&client_key);
        let client_signature = hmac(&stored_key, auth_message.as_bytes());
        let proof: Vec<u8> = client_key
            .iter()
            .zip(client_signature)
            .map(|(key, signature)| key ^ signature)
            .collect();

        let server_key = hmac(&salted_password, b"Server Key");
        let server_signature = hmac(&server_key, auth_message.as_bytes());

        Exchange {
            client_first: encode(format!("n,,{client_first_bare}")),
            server_first: format!("+ {}\r\n", encode(&server_first)),
            client_final: encode(format!("{client_final_without_proof},p={}", encode(proof))),
            server_final: format!(
                "+ {}\r\n",
                encode(format!("v={}", encode(server_signature)))
            ),
        }
    }

    #[test]
    fn bound_credentials_announce_the_plus_mechanism() {
        let creds = SaslScramCreds {
            channel_binding: SaslGs2ChannelBinding::Bound {
                kind: SaslGs2ChannelBindingKind::TlsExporter,
                data: b"exported".to_vec(),
            },
            ..creds()
        };
        let steps = [
            Write(b"A1 AUTHENTICATE SCRAM-SHA-256-PLUS\r\n"),
            Read(b"A1 NO not today\r\n"),
        ];
        let err = scram(creds, Default::default(), &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapAuthScramSha256Error::Command(ImapCommandError {
                command: "AUTHENTICATE SCRAM-SHA-256",
                failure: ImapCommandFailure::No(_)
            })
        ));
    }

    #[test]
    fn empty_nonce_is_refused() {
        let creds = SaslScramCreds {
            nonce: Vec::new(),
            ..creds()
        };
        let res = scram(creds, Default::default(), &[]);

        assert!(matches!(res, Err(ImapAuthScramSha256Error::EmptyNonce)));
    }

    #[test]
    fn short_nonce_fails_before_writing() {
        let creds = SaslScramCreds {
            nonce: b"fyko+d2lbbFgONRv9".to_vec(),
            ..creds()
        };
        let res = scram(creds, Default::default(), &[]);

        assert!(matches!(
            res,
            Err(ImapAuthScramSha256Error::Mechanism(
                SaslScramError::InvalidNonce
            ))
        ));
    }

    #[test]
    fn ir_success_returns_ok() {
        let Exchange {
            client_first,
            server_first,
            client_final,
            server_final,
        } = exchange();
        let command = format!("A1 AUTHENTICATE SCRAM-SHA-256 {client_first}\r\n");
        let client_final = format!("{client_final}\r\n");
        let steps = [
            Write(command.as_bytes()),
            Read(server_first.as_bytes()),
            Write(client_final.as_bytes()),
            Read(server_final.as_bytes()),
            Write(b"\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        scram(creds(), ir(), &steps).unwrap();
    }

    #[test]
    fn ir_server_error_returns_mechanism_error() {
        let Exchange {
            client_first,
            server_first,
            client_final,
            ..
        } = exchange();
        let command = format!("A1 AUTHENTICATE SCRAM-SHA-256 {client_first}\r\n");
        let client_final = format!("{client_final}\r\n");
        let server_error = format!("+ {}\r\n", encode("e=invalid-proof"));
        let steps = [
            Write(command.as_bytes()),
            Read(server_first.as_bytes()),
            Write(client_final.as_bytes()),
            Read(server_error.as_bytes()),
            Write(b"*\r\n"),
            Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
        ];
        let err = scram(creds(), ir(), &steps).unwrap_err();

        let ImapAuthScramSha256Error::Mechanism(SaslScramError::ServerError(text)) = err else {
            panic!("expected ImapAuthScramSha256Error::Mechanism, got {err:?}");
        };
        assert_eq!(text, "invalid-proof");
    }

    #[test]
    fn ir_tagged_bad_returns_bad_error() {
        let command = format!(
            "A1 AUTHENTICATE SCRAM-SHA-256 {}\r\n",
            exchange().client_first
        );
        let steps = [
            Write(command.as_bytes()),
            Read(b"A1 BAD AUTHENTICATE not enabled\r\n"),
        ];
        let err = scram(creds(), ir(), &steps).unwrap_err();

        let ImapAuthScramSha256Error::Command(ImapCommandError {
            command: "AUTHENTICATE SCRAM-SHA-256",
            failure: ImapCommandFailure::Bad(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "AUTHENTICATE not enabled");
    }

    /// A tagged OK arriving in place of the server-final-message ends the
    /// exchange with the server signature unchecked, which the mechanism
    /// refuses.
    #[test]
    fn ir_tagged_ok_before_the_server_proved_itself_returns_mechanism_error() {
        let Exchange {
            client_first,
            server_first,
            client_final,
            ..
        } = exchange();
        let command = format!("A1 AUTHENTICATE SCRAM-SHA-256 {client_first}\r\n");
        let client_final = format!("{client_final}\r\n");
        let steps = [
            Write(command.as_bytes()),
            Read(server_first.as_bytes()),
            Write(client_final.as_bytes()),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        let err = scram(creds(), ir(), &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapAuthScramSha256Error::Mechanism(SaslScramError::ServerSignatureNotVerified)
        ));
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let Exchange {
            client_first,
            server_first,
            client_final,
            server_final,
        } = exchange();
        let client_first = format!("{client_first}\r\n");
        let client_final = format!("{client_final}\r\n");
        let steps = [
            Write(b"A1 AUTHENTICATE SCRAM-SHA-256\r\n"),
            Read(b"+ \r\n"),
            Write(client_first.as_bytes()),
            Read(server_first.as_bytes()),
            Write(client_final.as_bytes()),
            Read(server_final.as_bytes()),
            Write(b"\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        scram(creds(), Default::default(), &steps).unwrap();
    }

    #[test]
    fn non_ir_server_error_returns_mechanism_error() {
        let Exchange {
            client_first,
            server_first,
            client_final,
            ..
        } = exchange();
        let client_first = format!("{client_first}\r\n");
        let client_final = format!("{client_final}\r\n");
        let server_error = format!("+ {}\r\n", encode("e=invalid-proof"));
        let steps = [
            Write(b"A1 AUTHENTICATE SCRAM-SHA-256\r\n"),
            Read(b"+ \r\n"),
            Write(client_first.as_bytes()),
            Read(server_first.as_bytes()),
            Write(client_final.as_bytes()),
            Read(server_error.as_bytes()),
            Write(b"*\r\n"),
            Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
        ];
        let err = scram(creds(), Default::default(), &steps).unwrap_err();

        let ImapAuthScramSha256Error::Mechanism(SaslScramError::ServerError(text)) = err else {
            panic!("expected ImapAuthScramSha256Error::Mechanism, got {err:?}");
        };
        assert_eq!(text, "invalid-proof");
    }

    #[test]
    fn iteration_count_above_the_ceiling_cancels_without_deriving() {
        let opts = ImapAuthScramSha256Options {
            scram: SaslScramOptions {
                max_iterations: Some(8192),
                ..Default::default()
            },
            ..Default::default()
        };
        let client_first = format!("{}\r\n", exchange().client_first);
        let server_first = format!("r={NONCE}ServerExtra,s={SALT_B64},i=8193");
        let challenge = format!("+ {}\r\n", encode(&server_first));
        let steps = [
            Write(b"A1 AUTHENTICATE SCRAM-SHA-256\r\n"),
            Read(b"+ \r\n"),
            Write(client_first.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"*\r\n"),
            Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
        ];
        let err = scram(creds(), opts, &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapAuthScramSha256Error::Mechanism(SaslScramError::IterationCountTooHigh {
                count: 8193,
                max: 8192,
            })
        ));
    }
}
