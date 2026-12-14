//! # Stalwart live test
//!
//! End-to-end tests against a local Stalwart IMAP server; ignored by
//! default, spawned via tests/stalwart.sh. The container is thrown away
//! after the run.

#![cfg(all(feature = "client", feature = "url"))]

mod common;

use io_sasl::{login::SaslLoginCreds, mechanism::Sasl, rfc4616::plain::SaslPlainCreds};

use crate::common::{run_authenticate, run_client, run_imap, run_refused, run_watch_resume};

/// The plain IMAP listener of the container.
const URL: &str = "imap://127.0.0.1:143";

/// The test user tests/stalwart.sh provisions.
const USER: &str = "test@pimalaya.org";

/// Its password.
const PASSWORD: &str = "P!malaya-test-2026";

fn plain(password: &str) -> Sasl {
    Sasl::Plain(SaslPlainCreds {
        authzid: None,
        authcid: String::from(USER),
        passwd: String::from(password).into(),
    })
}

fn login() -> Sasl {
    Sasl::Login(SaslLoginCreds {
        username: String::from(USER),
        password: String::from(PASSWORD).into(),
    })
}

/// End-to-end test against a local Stalwart IMAP server.
///
/// Start a local Stalwart instance and run with:
///
/// ```sh
/// ./tests/stalwart.sh
/// cargo test --features pim --test stalwart -- --ignored
/// ```
///
/// The bootstrap script provisions one domain (`pimalaya.org`) and one
/// user (`test@pimalaya.org`) with a strong password (Stalwart enforces
/// a zxcvbn-style strength check), then reconfigures the default
/// IMAPS listener as plain IMAP and binds it to host port 143.
#[test]
#[ignore = "requires a running Stalwart instance on localhost:143 and --ignored"]
fn stalwart() {
    run_imap("127.0.0.1", 143, USER, PASSWORD);
}

/// End-to-end test of the client layer against a local Stalwart IMAP
/// server, authenticated with SASL `PLAIN`.
#[test]
#[ignore = "requires a running Stalwart instance on localhost:143 and --ignored"]
fn stalwart_client() {
    run_client(URL, plain(PASSWORD));
}

/// The client layer on a session opened with the LOGIN command.
#[test]
#[ignore = "requires a running Stalwart instance on localhost:143 and --ignored"]
fn stalwart_client_logged_in() {
    run_client(URL, login());
}

/// AUTHENTICATE LOGIN and AUTHENTICATE PLAIN, their initial response
/// sent after the server's continuation request, then with the command.
#[test]
#[ignore = "requires a running Stalwart instance on localhost:143 and --ignored"]
fn stalwart_authenticate() {
    for initial_request in [false, true] {
        run_authenticate(URL, login(), initial_request);
        run_authenticate(URL, plain(PASSWORD), initial_request);
    }
}

/// A wrong password is refused with NO, the connection kept.
#[test]
#[ignore = "requires a running Stalwart instance on localhost:143 and --ignored"]
fn stalwart_refused_authentication() {
    run_refused(URL, plain("not-the-password"));
}

/// A watch resumed from its state emits what changed meanwhile.
#[test]
#[ignore = "requires a running Stalwart instance on localhost:143 and --ignored"]
fn stalwart_watch_resume() {
    run_watch_resume(URL, plain(PASSWORD));
}

/// The io-pim backend: two additions on one kept session, each named by
/// its APPENDUID, then a backend with a wrong password failing.
#[cfg(feature = "pim")]
#[test]
#[ignore = "requires a running Stalwart instance on localhost:143 and --ignored"]
fn stalwart_pim_backend() {
    use std::time::{SystemTime, UNIX_EPOCH};

    use io_free::run::Run;
    use io_imap::{
        pim::{ImapPimBackend, ImapPimConfig, sasl::ImapPimSasl},
        session::ImapSessionTransport,
    };
    use io_pim::{
        error::PimError, mail::message_add::PimMailMessageAddParams, pim::Pim,
        secret::raw::PimSecretRaw,
    };
    use secrecy::SecretString;

    use crate::common::{AppVocab, app, view};

    let config = |password: &str| ImapPimConfig {
        transport: ImapSessionTransport::Tcp {
            host: String::from("127.0.0.1"),
            port: 143,
        },
        session: Default::default(),
        sasl: Some(ImapPimSasl::Plain {
            authzid: None,
            authcid: String::from(USER),
            passwd: PimSecretRaw(SecretString::from(password)),
        }),
    };

    let suffix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis();
    let message = format!(
        "Message-ID: <io-imap-pim-{suffix}@pimalaya.org>\r\n\
         Subject: io-imap pim backend\r\n\
         \r\n\
         Hello.\r\n"
    );
    let params = PimMailMessageAddParams {
        collection: String::from("INBOX"),
        message: message.as_bytes(),
        flags: vec![String::from("\\Seen")],
    };

    let view = view();
    let mut host = app(&view);
    let mut backend = ImapPimBackend::<_, AppVocab>::new(config(PASSWORD));

    let first = host.run(|_| backend.mail_message_add(&params));
    let second = host.run(|_| backend.mail_message_add(&params));
    host.run(|_| backend.close());

    let first = first.expect("first addition").id;
    let second = second.expect("second addition").id;
    assert!(first.is_some(), "no APPENDUID");
    assert!(second.is_some(), "no APPENDUID");
    assert_ne!(first, second);

    let mut host = app(&view);
    let mut refused = ImapPimBackend::<_, AppVocab>::new(config("not-the-password"));
    let added = host.run(|_| refused.mail_message_add(&params));
    assert!(matches!(added, Err(PimError::Failed(_))), "{added:?}");
}
