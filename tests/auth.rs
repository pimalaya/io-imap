//! # Authentication
//!
//! Each SASL mechanism runs on the scripted host, its exchange checked
//! byte for byte. No network connection is made.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

mod auth_oauthbearer {
    use alloc::{format, vec::Vec};

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc7628::auth_oauthbearer::*,
        send::{ImapCommandError, ImapCommandFailure},
        types::response::Capability,
    };
    use io_sasl::rfc7628::oauthbearer::SaslOauthbearerError;

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn oauthbearer(
        token: &str,
        initial_request: bool,
        steps: &[Step<'_>],
    ) -> Result<Vec<Capability<'static>>, ImapAuthOauthbearerError> {
        let opts = ImapAuthOauthbearerOptions {
            initial_request,
            ..Default::default()
        };
        let user = "user@example.org";
        let auth = imap_auth_oauthbearer(Io::<Imap>::new(), HANDLE, user, HOST, 993, token, opts);
        script(auth, steps)
    }

    /// The server the GS2 header names.
    const HOST: &str = "imap.example.org";

    /// The initial response of `user@example.org` with `oauth-token`.
    const CREDS: &str = "bixhPXVzZXJAZXhhbXBsZS5vcmcsAWhvc3Q9aW1hcC5leGFtcGxlLm9yZwFwb3J0PTk5MwFhdXRoPUJlYXJlciBvYXV0aC10b2tlbgEB";

    /// The initial response of `user@example.org` with `expired-token`.
    const EXPIRED: &str = "bixhPXVzZXJAZXhhbXBsZS5vcmcsAWhvc3Q9aW1hcC5leGFtcGxlLm9yZwFwb3J0PTk5MwFhdXRoPUJlYXJlciBleHBpcmVkLXRva2VuAQE=";

    /// The rejection a server sends in a challenge, base64 and decoded.
    const REJECTION: (&str, &str) = (
        "eyJzdGF0dXMiOiI0MDEiLCJzY2hlbWVzIjoiQmVhcmVyIiwic2NvcGUiOiJodHRwczovL21haWwuZ29vZ2xlLmNvbS8ifQ==",
        "{\"status\":\"401\",\"schemes\":\"Bearer\",\"scope\":\"https://mail.google.com/\"}",
    );

    #[test]
    fn ir_success_returns_ok() {
        let command = format!("A1 AUTHENTICATE OAUTHBEARER {CREDS}\r\n");
        let steps = [
            Write(command.as_bytes()),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        oauthbearer("oauth-token", true, &steps).unwrap();
    }

    #[test]
    fn ir_invalid_token_returns_no_with_error() {
        let command = format!("A1 AUTHENTICATE OAUTHBEARER {EXPIRED}\r\n");
        let challenge = format!("+ {}\r\n", REJECTION.0);
        let steps = [
            Write(command.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"AQ==\r\n"),
            Read(b"A1 NO SASL authentication failed\r\n"),
        ];
        let err = oauthbearer("expired-token", true, &steps).unwrap_err();

        let ImapAuthOauthbearerError::NoWithError { info, err } = err else {
            panic!("expected ImapAuthOauthbearerError::NoWithError, got {err:?}");
        };
        assert_eq!(info, "SASL authentication failed");
        assert_eq!(err, REJECTION.1);
    }

    #[test]
    fn ir_tagged_bad_returns_bad_error() {
        let command = format!("A1 AUTHENTICATE OAUTHBEARER {CREDS}\r\n");
        let steps = [
            Write(command.as_bytes()),
            Read(b"A1 BAD AUTHENTICATE not enabled\r\n"),
        ];
        let err = oauthbearer("oauth-token", true, &steps).unwrap_err();

        let ImapAuthOauthbearerError::Command(ImapCommandError {
            command: "AUTHENTICATE OAUTHBEARER",
            failure: ImapCommandFailure::Bad(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "AUTHENTICATE not enabled");
    }

    /// A server answering the acknowledgement with OK contradicts the
    /// rejection it just sent. The mechanism read that JSON and keeps it,
    /// so the failure is reported with the reason rather than as a
    /// success.
    #[test]
    fn ir_rejected_token_acknowledged_then_ok_returns_mechanism_error() {
        let command = format!("A1 AUTHENTICATE OAUTHBEARER {EXPIRED}\r\n");
        let challenge = format!("+ {}\r\n", REJECTION.0);
        let steps = [
            Write(command.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"AQ==\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        let err = oauthbearer("expired-token", true, &steps).unwrap_err();

        let ImapAuthOauthbearerError::Mechanism(SaslOauthbearerError::Rejected(json)) = err else {
            panic!("expected ImapAuthOauthbearerError::Mechanism, got {err:?}");
        };
        assert_eq!(json, REJECTION.1);
    }

    #[test]
    fn ir_extra_challenge_returns_mechanism_error() {
        let command = format!("A1 AUTHENTICATE OAUTHBEARER {EXPIRED}\r\n");
        let challenge = format!("+ {}\r\n", REJECTION.0);
        let steps = [
            Write(command.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"AQ==\r\n"),
            Read(challenge.as_bytes()),
            Write(b"*\r\n"),
            Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
        ];
        let err = oauthbearer("expired-token", true, &steps).unwrap_err();

        let ImapAuthOauthbearerError::Mechanism(SaslOauthbearerError::UnexpectedChallenge) = err
        else {
            panic!("expected ImapAuthOauthbearerError::Mechanism, got {err:?}");
        };
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let creds = format!("{CREDS}\r\n");
        let steps = [
            Write(b"A1 AUTHENTICATE OAUTHBEARER\r\n"),
            Read(b"+ \r\n"),
            Write(creds.as_bytes()),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        oauthbearer("oauth-token", false, &steps).unwrap();
    }

    #[test]
    fn non_ir_invalid_token_returns_no_with_error() {
        let creds = format!("{EXPIRED}\r\n");
        let challenge = format!("+ {}\r\n", REJECTION.0);
        let steps = [
            Write(b"A1 AUTHENTICATE OAUTHBEARER\r\n"),
            Read(b"+ \r\n"),
            Write(creds.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"AQ==\r\n"),
            Read(b"A1 NO SASL authentication failed\r\n"),
        ];
        let err = oauthbearer("expired-token", false, &steps).unwrap_err();

        let ImapAuthOauthbearerError::NoWithError { info, err } = err else {
            panic!("expected ImapAuthOauthbearerError::NoWithError, got {err:?}");
        };
        assert_eq!(info, "SASL authentication failed");
        assert_eq!(err, REJECTION.1);
    }
}

mod auth_scram_sha_256 {
    use alloc::{
        format,
        string::{String, ToString},
        vec::Vec,
    };

    use base64_codec::codec::Base64Codec;
    use hmac::{Hmac, KeyInit, Mac};
    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        rfc7677::auth_scram_sha_256::*,
        send::{ImapCommandError, ImapCommandFailure},
        types::response::Capability,
    };
    use io_sasl::{
        rfc5801::{SaslGs2ChannelBinding, SaslGs2ChannelBindingKind},
        rfc5802::{SaslScramCreds, SaslScramError, SaslScramOptions},
    };
    use secrecy::SecretString;
    use sha2::{Digest, Sha256};

    use crate::scripted::{HANDLE, Step, Step::*, script};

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

    /// A client nonce left empty is drawn from the host's random bytes
    /// before anything is written: 18 of them in base64, which the
    /// client-first-message carries.
    #[test]
    fn an_empty_nonce_is_drawn_from_the_host() {
        let creds = SaslScramCreds {
            nonce: Vec::new(),
            ..creds()
        };
        let client_first = encode("n,,n=alice,r=AAECAwQFBgcICQoLDA0ODxAR");
        let command = format!("A1 AUTHENTICATE SCRAM-SHA-256 {client_first}\r\n");
        let steps = [Write(command.as_bytes()), Read(b"A1 NO denied\r\n")];
        let err = scram(creds, ir(), &steps).unwrap_err();

        assert!(
            matches!(
                err,
                ImapAuthScramSha256Error::Command(ImapCommandError {
                    failure: ImapCommandFailure::No(_),
                    ..
                })
            ),
            "{err:?}"
        );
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

mod auth_anonymous {
    use alloc::vec::Vec;

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        sasl::auth_anonymous::*,
        send::{ImapCommandError, ImapCommandFailure},
        types::response::Capability,
    };
    use io_sasl::rfc4505::anonymous::SaslAnonymousError;

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn anonymous(
        message: Option<&str>,
        initial_request: bool,
        steps: &[Step<'_>],
    ) -> Result<Vec<Capability<'static>>, ImapAuthAnonymousError> {
        let opts = ImapAuthAnonymousOptions {
            initial_request,
            ..Default::default()
        };
        script(
            imap_auth_anonymous(Io::<Imap>::new(), HANDLE, message, opts),
            steps,
        )
    }

    /// The base64 of `trace@example.org`.
    const TRACE: &[u8] = b"dHJhY2VAZXhhbXBsZS5vcmc=";

    #[test]
    fn ir_success_returns_ok() {
        let steps = [
            Write(&[b"A1 AUTHENTICATE ANONYMOUS ", TRACE, b"\r\n"].concat()),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        anonymous(Some("trace@example.org"), true, &steps).unwrap();
    }

    #[test]
    fn ir_rejected_returns_no_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE ANONYMOUS =\r\n"),
            Read(b"A1 NO anonymous access disabled\r\n"),
        ];
        let err = anonymous(None, true, &steps).unwrap_err();

        let ImapAuthAnonymousError::Command(ImapCommandError {
            command: "AUTHENTICATE ANONYMOUS",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "anonymous access disabled");
    }

    #[test]
    fn ir_tagged_bad_returns_bad_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE ANONYMOUS =\r\n"),
            Read(b"A1 BAD AUTHENTICATE not enabled\r\n"),
        ];
        let err = anonymous(None, true, &steps).unwrap_err();

        let ImapAuthAnonymousError::Command(ImapCommandError {
            command: "AUTHENTICATE ANONYMOUS",
            failure: ImapCommandFailure::Bad(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "AUTHENTICATE not enabled");
    }

    /// A challenge, which ANONYMOUS has nothing left to answer once its
    /// trace token went inline. The refusal is the mechanism's, this
    /// crate having no way to know how many messages a mechanism
    /// exchanges.
    #[test]
    fn ir_extra_challenge_returns_mechanism_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE ANONYMOUS =\r\n"),
            Read(b"+ \r\n"),
            Write(b"*\r\n"),
            Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
        ];
        let err = anonymous(None, true, &steps).unwrap_err();

        let ImapAuthAnonymousError::Mechanism(SaslAnonymousError::UnexpectedChallenge) = err else {
            panic!("expected ImapAuthAnonymousError::Mechanism, got {err:?}");
        };
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let steps = [
            Write(b"A1 AUTHENTICATE ANONYMOUS\r\n"),
            Read(b"+ \r\n"),
            Write(b"\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        anonymous(None, false, &steps).unwrap();
    }

    #[test]
    fn non_ir_rejected_returns_no_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE ANONYMOUS\r\n"),
            Read(b"+ \r\n"),
            Write(&[TRACE, b"\r\n"].concat()),
            Read(b"A1 NO anonymous access disabled\r\n"),
        ];
        let err = anonymous(Some("trace@example.org"), false, &steps).unwrap_err();

        let ImapAuthAnonymousError::Command(ImapCommandError {
            command: "AUTHENTICATE ANONYMOUS",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "anonymous access disabled");
    }
}

mod auth_login {
    use alloc::vec::Vec;

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        sasl::auth_login::*,
        send::{ImapCommandError, ImapCommandFailure},
        types::response::Capability,
    };
    use io_sasl::login::SaslLoginError;

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn login(
        password: &str,
        initial_request: bool,
        steps: &[Step<'_>],
    ) -> Result<Vec<Capability<'static>>, ImapAuthLoginError> {
        let opts = ImapAuthLoginOptions {
            initial_request,
            ..Default::default()
        };
        script(
            imap_auth_login(Io::<Imap>::new(), HANDLE, "alice", password, opts),
            steps,
        )
    }

    /// `Username:` in base64.
    const USERNAME: &[u8] = b"+ VXNlcm5hbWU6\r\n";

    /// `Password:` in base64.
    const PASSWORD: &[u8] = b"+ UGFzc3dvcmQ6\r\n";

    #[test]
    fn ir_success_returns_ok() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN YWxpY2U=\r\n"),
            Read(PASSWORD),
            Write(b"c2VjcmV0\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        login("secret", true, &steps).unwrap();
    }

    #[test]
    fn ir_invalid_password_returns_no_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN YWxpY2U=\r\n"),
            Read(PASSWORD),
            Write(b"d3Jvbmc=\r\n"),
            Read(b"A1 NO authentication failed\r\n"),
        ];
        let err = login("wrong", true, &steps).unwrap_err();

        let ImapAuthLoginError::Command(ImapCommandError {
            command: "AUTHENTICATE LOGIN",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "authentication failed");
    }

    #[test]
    fn ir_tagged_bad_returns_bad_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN YWxpY2U=\r\n"),
            Read(b"A1 BAD AUTHENTICATE not enabled\r\n"),
        ];
        let err = login("secret", true, &steps).unwrap_err();

        let ImapAuthLoginError::Command(ImapCommandError {
            command: "AUTHENTICATE LOGIN",
            failure: ImapCommandFailure::Bad(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "AUTHENTICATE not enabled");
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN\r\n"),
            Read(USERNAME),
            Write(b"YWxpY2U=\r\n"),
            Read(PASSWORD),
            Write(b"c2VjcmV0\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        login("secret", false, &steps).unwrap();
    }

    #[test]
    fn non_ir_invalid_password_returns_no_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN\r\n"),
            Read(USERNAME),
            Write(b"YWxpY2U=\r\n"),
            Read(PASSWORD),
            Write(b"d3Jvbmc=\r\n"),
            Read(b"A1 NO authentication failed\r\n"),
        ];
        let err = login("wrong", false, &steps).unwrap_err();

        let ImapAuthLoginError::Command(ImapCommandError {
            command: "AUTHENTICATE LOGIN",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "authentication failed");
    }

    /// The user name went inline, the password not yet: a server
    /// accepting now never asked for the password it claims to have
    /// checked.
    #[test]
    fn ir_ok_before_password_returns_unexpected_ok_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN YWxpY2U=\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        let err = login("secret", true, &steps).unwrap_err();

        assert!(matches!(err, ImapAuthLoginError::UnexpectedOk));
    }

    /// A third prompt, which LOGIN has nothing left to answer. The
    /// refusal is the mechanism's, this crate having no way to know how
    /// many prompts a mechanism answers.
    #[test]
    fn ir_extra_prompt_returns_mechanism_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE LOGIN YWxpY2U=\r\n"),
            Read(PASSWORD),
            Write(b"c2VjcmV0\r\n"),
            Read(PASSWORD),
            Write(b"*\r\n"),
            Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
        ];
        let err = login("secret", true, &steps).unwrap_err();

        let ImapAuthLoginError::Mechanism(SaslLoginError::UnexpectedChallenge) = err else {
            panic!("expected ImapAuthLoginError::Mechanism, got {err:?}");
        };
    }
}

mod auth_plain {
    use alloc::vec::Vec;

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        sasl::auth_plain::*,
        send::{ImapCommandError, ImapCommandFailure},
        types::response::Capability,
    };
    use io_sasl::rfc4616::plain::SaslPlainError;

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn plain(
        password: &str,
        opts: ImapAuthPlainOptions,
        steps: &[Step<'_>],
    ) -> Result<Vec<Capability<'static>>, ImapAuthPlainError> {
        let auth = imap_auth_plain(Io::<Imap>::new(), HANDLE, None, "alice", password, opts);
        script(auth, steps)
    }

    fn ir() -> ImapAuthPlainOptions {
        ImapAuthPlainOptions {
            initial_request: true,
            ..Default::default()
        }
    }

    /// The base64 of `\0alice\0secret`.
    const IR: &[u8] = b"A1 AUTHENTICATE PLAIN AGFsaWNlAHNlY3JldA==\r\n";

    #[test]
    fn ir_success_returns_ok() {
        let steps = [Write(IR), Read(b"A1 OK AUTHENTICATE completed\r\n")];
        plain("secret", ir(), &steps).unwrap();
    }

    /// The base64 of `\0alice\0secret`, the soft hyphen gone.
    #[test]
    fn ir_password_goes_out_prepared() {
        let steps = [Write(IR), Read(b"A1 OK AUTHENTICATE completed\r\n")];
        plain("sec\u{ad}ret", ir(), &steps).unwrap();
    }

    /// The AUTHENTICATE reply is not read as the tag of the CAPABILITY
    /// command chained after it.
    #[test]
    fn ir_success_without_capability_fetches_capability() {
        let opts = ImapAuthPlainOptions {
            ensure_capabilities: true,
            ..ir()
        };
        let steps = [
            Write(IR),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
            Write(b"A2 CAPABILITY\r\n"),
            Read(b"* CAPABILITY IMAP4REV1\r\nA2 OK done\r\n"),
        ];
        let capability = plain("secret", opts, &steps).unwrap();

        assert_eq!([Capability::Imap4Rev1], *capability);
    }

    #[test]
    fn ir_invalid_credentials_returns_no_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE PLAIN AGFsaWNlAHdyb25n\r\n"),
            Read(b"A1 NO authentication failed\r\n"),
        ];
        let err = plain("wrong", ir(), &steps).unwrap_err();

        let ImapAuthPlainError::Command(ImapCommandError {
            command: "AUTHENTICATE PLAIN",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "authentication failed");
    }

    #[test]
    fn ir_tagged_bad_returns_bad_error() {
        let steps = [Write(IR), Read(b"A1 BAD AUTHENTICATE not enabled\r\n")];
        let err = plain("secret", ir(), &steps).unwrap_err();

        let ImapAuthPlainError::Command(ImapCommandError {
            command: "AUTHENTICATE PLAIN",
            failure: ImapCommandFailure::Bad(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "AUTHENTICATE not enabled");
    }

    /// A challenge, which PLAIN has nothing left to answer once its
    /// credentials went inline. The refusal is the mechanism's, this
    /// crate having no way to know how many messages a mechanism
    /// exchanges.
    #[test]
    fn ir_extra_challenge_returns_mechanism_error() {
        let steps = [
            Write(IR),
            Read(b"+ \r\n"),
            Write(b"*\r\n"),
            Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
        ];
        let err = plain("secret", ir(), &steps).unwrap_err();

        let ImapAuthPlainError::Mechanism(SaslPlainError::UnexpectedChallenge) = err else {
            panic!("expected ImapAuthPlainError::Mechanism, got {err:?}");
        };
    }

    /// The cancellation left unanswered still fails with the error of
    /// the mechanism.
    #[test]
    fn ir_extra_challenge_unanswered_returns_mechanism_error() {
        let steps = [Write(IR), Read(b"+ \r\n"), Write(b"*\r\n"), Read(b"")];
        let err = plain("secret", ir(), &steps).unwrap_err();

        assert!(matches!(
            err,
            ImapAuthPlainError::Mechanism(SaslPlainError::UnexpectedChallenge)
        ));
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let steps = [
            Write(b"A1 AUTHENTICATE PLAIN\r\n"),
            Read(b"+ \r\n"),
            Write(b"AGFsaWNlAHNlY3JldA==\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        plain("secret", Default::default(), &steps).unwrap();
    }

    #[test]
    fn non_ir_invalid_credentials_returns_no_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE PLAIN\r\n"),
            Read(b"+ \r\n"),
            Write(b"AGFsaWNlAHdyb25n\r\n"),
            Read(b"A1 NO authentication failed\r\n"),
        ];
        let err = plain("wrong", Default::default(), &steps).unwrap_err();

        let ImapAuthPlainError::Command(ImapCommandError {
            command: "AUTHENTICATE PLAIN",
            failure: ImapCommandFailure::No(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::No, got {err:?}");
        };
        assert_eq!(text.text, "authentication failed");
    }

    /// Nothing was inlined, so a server finishing here never asked for
    /// what it claims to have authenticated.
    #[test]
    fn non_ir_tagged_ok_before_credentials_returns_unexpected_ok_error() {
        let steps = [
            Write(b"A1 AUTHENTICATE PLAIN\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        let err = plain("secret", Default::default(), &steps).unwrap_err();

        assert!(matches!(err, ImapAuthPlainError::UnexpectedOk));
    }
}

mod auth_xoauth2 {
    use alloc::{format, vec::Vec};

    use io_free::io::Io;
    use io_imap::{
        coroutine::Imap,
        sasl::auth_xoauth2::*,
        send::{ImapCommandError, ImapCommandFailure},
        types::response::Capability,
    };
    use io_sasl::xoauth2::SaslXoauth2Error;

    use crate::scripted::{HANDLE, Step, Step::*, script};

    fn xoauth2(
        token: &str,
        initial_request: bool,
        steps: &[Step<'_>],
    ) -> Result<Vec<Capability<'static>>, ImapAuthXoauth2Error> {
        let opts = ImapAuthXoauth2Options {
            initial_request,
            ..Default::default()
        };
        let user = "user@example.org";
        script(
            imap_auth_xoauth2(Io::<Imap>::new(), HANDLE, user, token, opts),
            steps,
        )
    }

    /// The initial response of `user@example.org` with `oauth-token`.
    const CREDS: &str = "dXNlcj11c2VyQGV4YW1wbGUub3JnAWF1dGg9QmVhcmVyIG9hdXRoLXRva2VuAQE=";

    /// The initial response of `user@example.org` with `expired-token`.
    const EXPIRED: &str = "dXNlcj11c2VyQGV4YW1wbGUub3JnAWF1dGg9QmVhcmVyIGV4cGlyZWQtdG9rZW4BAQ==";

    /// The rejection a server sends in a challenge, base64 and decoded.
    const REJECTION: (&str, &str) = (
        "eyJzdGF0dXMiOiI0MDEiLCJzY2hlbWVzIjoiQmVhcmVyIiwic2NvcGUiOiJodHRwczovL21haWwuZ29vZ2xlLmNvbS8ifQ==",
        "{\"status\":\"401\",\"schemes\":\"Bearer\",\"scope\":\"https://mail.google.com/\"}",
    );

    #[test]
    fn ir_success_returns_ok() {
        let command = format!("A1 AUTHENTICATE XOAUTH2 {CREDS}\r\n");
        let steps = [
            Write(command.as_bytes()),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        xoauth2("oauth-token", true, &steps).unwrap();
    }

    #[test]
    fn ir_invalid_token_returns_no_with_error() {
        let command = format!("A1 AUTHENTICATE XOAUTH2 {EXPIRED}\r\n");
        let challenge = format!("+ {}\r\n", REJECTION.0);
        let steps = [
            Write(command.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"\r\n"),
            Read(b"A1 NO SASL authentication failed\r\n"),
        ];
        let err = xoauth2("expired-token", true, &steps).unwrap_err();

        let ImapAuthXoauth2Error::NoWithError { info, err } = err else {
            panic!("expected ImapAuthXoauth2Error::NoWithError, got {err:?}");
        };
        assert_eq!(info, "SASL authentication failed");
        assert_eq!(err, REJECTION.1);
    }

    #[test]
    fn ir_tagged_bad_returns_bad_error() {
        let command = format!("A1 AUTHENTICATE XOAUTH2 {CREDS}\r\n");
        let steps = [
            Write(command.as_bytes()),
            Read(b"A1 BAD AUTHENTICATE not enabled\r\n"),
        ];
        let err = xoauth2("oauth-token", true, &steps).unwrap_err();

        let ImapAuthXoauth2Error::Command(ImapCommandError {
            command: "AUTHENTICATE XOAUTH2",
            failure: ImapCommandFailure::Bad(text),
        }) = err
        else {
            panic!("expected ImapCommandFailure::Bad, got {err:?}");
        };
        assert_eq!(text.text, "AUTHENTICATE not enabled");
    }

    /// A server answering the acknowledgement with OK contradicts the
    /// rejection it just sent. The mechanism read that JSON and keeps it,
    /// so the failure is reported with the reason rather than as a
    /// success.
    #[test]
    fn ir_rejected_token_acknowledged_then_ok_returns_mechanism_error() {
        let command = format!("A1 AUTHENTICATE XOAUTH2 {EXPIRED}\r\n");
        let challenge = format!("+ {}\r\n", REJECTION.0);
        let steps = [
            Write(command.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"\r\n"),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        let err = xoauth2("expired-token", true, &steps).unwrap_err();

        let ImapAuthXoauth2Error::Mechanism(SaslXoauth2Error::Rejected(json)) = err else {
            panic!("expected ImapAuthXoauth2Error::Mechanism, got {err:?}");
        };
        assert_eq!(json, REJECTION.1);
    }

    #[test]
    fn ir_extra_challenge_returns_mechanism_error() {
        let command = format!("A1 AUTHENTICATE XOAUTH2 {EXPIRED}\r\n");
        let challenge = format!("+ {}\r\n", REJECTION.0);
        let steps = [
            Write(command.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"\r\n"),
            Read(challenge.as_bytes()),
            Write(b"*\r\n"),
            Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
        ];
        let err = xoauth2("expired-token", true, &steps).unwrap_err();

        let ImapAuthXoauth2Error::Mechanism(SaslXoauth2Error::UnexpectedChallenge) = err else {
            panic!("expected ImapAuthXoauth2Error::Mechanism, got {err:?}");
        };
    }

    #[test]
    fn non_ir_success_returns_ok() {
        let creds = format!("{CREDS}\r\n");
        let steps = [
            Write(b"A1 AUTHENTICATE XOAUTH2\r\n"),
            Read(b"+ \r\n"),
            Write(creds.as_bytes()),
            Read(b"A1 OK AUTHENTICATE completed\r\n"),
        ];
        xoauth2("oauth-token", false, &steps).unwrap();
    }

    #[test]
    fn non_ir_invalid_token_returns_no_with_error() {
        let creds = format!("{EXPIRED}\r\n");
        let challenge = format!("+ {}\r\n", REJECTION.0);
        let steps = [
            Write(b"A1 AUTHENTICATE XOAUTH2\r\n"),
            Read(b"+ \r\n"),
            Write(creds.as_bytes()),
            Read(challenge.as_bytes()),
            Write(b"\r\n"),
            Read(b"A1 NO SASL authentication failed\r\n"),
        ];
        let err = xoauth2("expired-token", false, &steps).unwrap_err();

        let ImapAuthXoauth2Error::NoWithError { info, err } = err else {
            panic!("expected ImapAuthXoauth2Error::NoWithError, got {err:?}");
        };
        assert_eq!(info, "SASL authentication failed");
        assert_eq!(err, REJECTION.1);
    }
}
