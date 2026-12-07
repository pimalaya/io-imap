//! # Full std client
//!
//! Full std client: pass a URL, let [`ImapClientStd::connect`] open
//! TCP, negotiate TLS, read the greeting and the capability list.
//! Requires the `std` feature, and a TLS provider on pimalaya-stream
//! (`rustls-ring`, `rustls-aws` or `native-tls`), which the
//! dev-dependency enables here and an application enables on its own
//! pimalaya-stream dependency.
//!
//! Run with: `URL=imaps://imap.example.org cargo run --example std_client_full`

use std::{env, error::Error};

use io_imap::client::{connect::ImapClientConnectOptions, std::ImapClientStd};
use url::Url;

fn main() -> Result<(), Box<dyn Error>> {
    env_logger::init();

    let url = Url::parse(&env::var("URL")?)?;
    let opts = ImapClientConnectOptions::default();

    let (_client, capabilities) = ImapClientStd::connect(&url, opts)?;

    for capability in capabilities {
        println!("{capability:?}");
    }

    Ok(())
}
