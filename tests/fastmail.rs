//! # Fastmail live test
//!
//! Live end-to-end tests against a real Fastmail account; ignored by
//! default, need credentials in the environment.

#![cfg(all(feature = "client", feature = "url"))]

mod common;

use std::env;

use io_sasl::{mechanism::Sasl, rfc4616::plain::SaslPlainCreds};

use crate::common::{run_client, run_imaps, run_watch_resume};

/// The IMAP service of Fastmail.
const URL: &str = "imaps://imap.fastmail.com:993";

/// The account's address and app password, from the environment.
fn credentials() -> (String, String) {
    let email = env::var("FASTMAIL_EMAIL").expect("FASTMAIL_EMAIL not set");
    let password = env::var("FASTMAIL_APP_PASSWORD").expect("FASTMAIL_APP_PASSWORD not set");
    (email, password)
}

fn plain() -> Sasl {
    let (email, password) = credentials();

    Sasl::Plain(SaslPlainCreds {
        authzid: None,
        authcid: email,
        passwd: password.into(),
    })
}

/// End-to-end test against the Fastmail IMAP service.
///
/// # Example
///
/// ```sh
/// FASTMAIL_EMAIL=test@fastmail.com \
/// FASTMAIL_APP_PASSWORD=xxx \
/// cargo test --test fastmail -- --ignored
/// ```
#[test]
#[ignore = "requires FASTMAIL_{EMAIL,APP_PASSWORD} env vars and --ignored"]
fn fastmail() {
    let (email, password) = credentials();
    run_imaps("imap.fastmail.com", 993, &email, &password);
}

/// The client layer against Fastmail, authenticated with SASL `PLAIN`.
#[test]
#[ignore = "requires FASTMAIL_{EMAIL,APP_PASSWORD} env vars and --ignored"]
fn fastmail_client() {
    run_client(URL, plain());
}

/// A watch resumed from its state emits what changed meanwhile.
#[test]
#[ignore = "requires FASTMAIL_{EMAIL,APP_PASSWORD} env vars and --ignored"]
fn fastmail_watch_resume() {
    run_watch_resume(URL, plain());
}
