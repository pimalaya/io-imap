//! # Session opening
//!
//! The session coroutine connects, upgrades, greets and authenticates on
//! the scripted host, every scheme of the transport table included.

#![cfg(feature = "client")]

extern crate alloc;

mod scripted;

use alloc::{string::ToString, vec};

use io_free::{buffer::Handle, io::Io};
#[cfg(feature = "scram")]
use io_imap::rfc7677::auth_scram_sha_256::*;
use io_imap::{
    coroutine::Imap,
    sasl::auth_plain::*,
    send::{ImapCommandError, ImapCommandFailure},
    session::*,
    types::response::Capability,
};
use io_net::{
    NetError,
    connect::{NetEndpoint, NetProfile},
};
#[cfg(feature = "scram")]
use io_sasl::rfc5802::SaslScramOptions;
use io_sasl::{mechanism::Sasl, rfc4616::plain::SaslPlainCreds};

use crate::scripted::{HANDLE, Step, Step::*, script};

fn tcp() -> ImapSessionTransport {
    ImapSessionTransport::Tcp {
        host: "localhost".to_string(),
        port: 143,
    }
}

fn tcp_endpoint() -> NetEndpoint {
    NetEndpoint::Tcp {
        host: "localhost".to_string(),
        port: 143,
    }
}

fn open(
    transport: ImapSessionTransport,
    sasl: Option<Sasl>,
    opts: ImapSessionOpenOptions,
    steps: &[Step<'_>],
) -> Result<(Handle, ImapSessionOpenData), ImapSessionOpenError> {
    script(
        imap_session_open(Io::<Imap>::new(), &transport, sasl, opts),
        steps,
    )
}

#[test]
fn tcp_transport_connects_then_reads_the_greeting() {
    let steps = [
        Connect(tcp_endpoint()),
        Read(b"* OK [CAPABILITY IMAP4REV1] server ready\r\n"),
    ];
    let (handle, data) = open(tcp(), None, Default::default(), &steps).unwrap();

    assert_eq!(HANDLE, handle);
    assert!(!data.pre_authenticated);
    assert_eq!(data.capability, vec![Capability::Imap4Rev1]);
}

#[test]
fn tls_transport_offers_the_alpn_protocols() {
    let transport = ImapSessionTransport::Tls {
        host: "localhost".to_string(),
        port: 993,
    };
    let opts = ImapSessionOpenOptions {
        alpn: default_alpn(),
        ..Default::default()
    };
    let endpoint = NetEndpoint::Tls {
        host: "localhost".to_string(),
        port: 993,
        alpn: default_alpn(),
    };
    let steps = [
        Connect(endpoint),
        Read(b"* OK [CAPABILITY IMAP4REV1] server ready\r\n"),
    ];

    open(transport, None, opts, &steps).unwrap();
}

#[test]
fn preauth_greeting_skips_the_sasl_step() {
    let transport = ImapSessionTransport::Unix("/run/sirup.sock".to_string());
    let sasl = SaslPlainCreds {
        authzid: None,
        authcid: "alice".to_string(),
        passwd: "secret".to_string().into(),
    };
    let steps = [
        Connect(NetEndpoint::Unix("/run/sirup.sock".to_string())),
        Read(b"* PREAUTH [CAPABILITY IMAP4REV1] already authenticated\r\n"),
    ];
    let (_, data) = open(transport, Some(sasl.into()), Default::default(), &steps).unwrap();

    assert!(data.pre_authenticated);
}

/// QRESYNC is on only once `ENABLED` names it: iCloud advertises it, answers
/// a bare OK, then reports no change to a SELECT asking them.
#[test]
fn qresync_is_on_once_the_server_names_it_enabled() {
    let transport = || ImapSessionTransport::Unix("/run/sirup.sock".to_string());
    let opts = |qresync| ImapSessionOpenOptions {
        qresync,
        ..Default::default()
    };
    let connect = || Connect(NetEndpoint::Unix("/run/sirup.sock".to_string()));
    let greeting = Read(b"* PREAUTH [CAPABILITY IMAP4REV1 QRESYNC] ready\r\n");
    let enable = Write(b"A1 ENABLE CONDSTORE QRESYNC\r\n");

    for (answer, on) in [
        (&b"* ENABLED CONDSTORE qresync\r\nA1 OK done\r\n"[..], true),
        (b"* ENABLED CONDSTORE\r\nA1 OK done\r\n", false),
        (b"A1 OK done\r\n", false),
    ] {
        let steps = [connect(), greeting.clone(), enable.clone(), Read(answer)];
        let (_, data) = open(transport(), None, opts(true), &steps).unwrap();
        assert_eq!(on, data.qresync);
    }

    let steps = [connect(), greeting.clone()];
    let (_, data) = open(transport(), None, opts(false), &steps).unwrap();
    assert!(!data.qresync, "nothing is asked unless told");

    let bare = Read(b"* PREAUTH [CAPABILITY IMAP4REV1] ready\r\n");
    let (_, data) = open(transport(), None, opts(true), &[connect(), bare]).unwrap();
    assert!(!data.qresync, "nor of a server not advertising it");

    let refused = Read(b"A1 NO not now\r\n");
    let steps = [connect(), greeting, enable, refused];
    let err = open(transport(), None, opts(true), &steps).unwrap_err();
    assert!(matches!(err, ImapSessionOpenError::Enable(_)));
}

/// The connection asks the profile of the options, so the host opens
/// it with the network settings of this session's own configuration.
#[test]
fn the_connect_names_the_profile_of_the_options() {
    let transport = ImapSessionTransport::Unix("/run/sirup.sock".to_string());
    let opts = ImapSessionOpenOptions {
        profile: NetProfile(3),
        ..Default::default()
    };
    let steps = [
        ConnectWith(
            NetEndpoint::Unix("/run/sirup.sock".to_string()),
            NetProfile(3),
        ),
        Read(b"* PREAUTH [CAPABILITY IMAP4REV1] already authenticated\r\n"),
    ];

    open(transport, None, opts, &steps).unwrap();
}

#[test]
fn starttls_over_tls_fails_before_opening_a_socket() {
    let transport = ImapSessionTransport::Tls {
        host: "localhost".to_string(),
        port: 993,
    };
    let opts = ImapSessionOpenOptions {
        starttls: true,
        ..Default::default()
    };
    let err = open(transport, None, opts, &[]).unwrap_err();

    assert!(matches!(err, ImapSessionOpenError::StartTlsOverTls));
}

#[test]
fn starttls_over_unix_fails_before_opening_a_socket() {
    let transport = ImapSessionTransport::Unix("/run/sirup.sock".to_string());
    let opts = ImapSessionOpenOptions {
        starttls: true,
        ..Default::default()
    };
    let err = open(transport, None, opts, &[]).unwrap_err();

    assert!(matches!(err, ImapSessionOpenError::StartTlsOverUnix));
}

/// SCRAM credentials with no client nonce get one drawn from the host's
/// random bytes once the session authenticates, never an empty one on
/// the wire.
#[cfg(feature = "scram")]
#[test]
fn an_empty_scram_nonce_is_drawn_when_the_session_authenticates() {
    use base64_codec::codec::Base64Codec;
    use io_sasl::{rfc5801::SaslGs2ChannelBinding, rfc5802::SaslScramCreds};

    let sasl = Sasl::ScramSha256(SaslScramCreds {
        username: "alice".to_string(),
        password: "secret".to_string().into(),
        nonce: Vec::new(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    });

    let mut client_first = Vec::new();
    let bare = b"n,,n=alice,r=AAECAwQFBgcICQoLDA0ODxAR";
    Base64Codec::default().encode_vec(bare, &mut client_first);
    let mut command = b"A1 AUTHENTICATE SCRAM-SHA-256 ".to_vec();
    command.extend(client_first);
    command.extend(b"\r\n");

    let steps = [
        Connect(tcp_endpoint()),
        Read(b"* OK [CAPABILITY IMAP4rev1 AUTH=SCRAM-SHA-256 SASL-IR] ready\r\n"),
        Write(&command),
        Read(b"A1 NO denied\r\n"),
    ];
    let err = open(tcp(), Some(sasl), Default::default(), &steps).unwrap_err();

    assert!(
        matches!(err, ImapSessionOpenError::AuthScramSha256(_)),
        "{err:?}"
    );
}

/// The STARTTLS coroutine discards the plaintext greeting line, and
/// the capabilities are read again over TLS rather than trusted from
/// before the upgrade.
#[test]
fn starttls_reaches_the_upgrade_then_refetches_capabilities() {
    let opts = ImapSessionOpenOptions {
        starttls: true,
        alpn: default_alpn(),
        ..Default::default()
    };
    let steps = [
        Connect(tcp_endpoint()),
        Read(b"* OK server ready\r\n"),
        Write(b"A1 STARTTLS\r\n"),
        Read(b"A1 OK begin TLS negotiation\r\n"),
        TlsUpgrade("localhost", &["imap"]),
        Write(b"A2 CAPABILITY\r\n"),
        Read(b"* CAPABILITY IMAP4REV1 IDLE\r\nA2 OK done\r\n"),
    ];
    let (_, data) = open(tcp(), None, opts, &steps).unwrap();

    assert_eq!(2, data.capability.len());
}

/// The injected NOOP rides in the same TCP segment as the tagged OK,
/// so the server would replay it inside the TLS session.
#[test]
fn starttls_trailing_bytes_refuse_the_upgrade() {
    let opts = ImapSessionOpenOptions {
        starttls: true,
        ..Default::default()
    };
    let steps = [
        Connect(tcp_endpoint()),
        Read(b"* OK server ready\r\n"),
        Write(b"A1 STARTTLS\r\n"),
        Read(b"A1 OK begin TLS negotiation\r\na1 NOOP\r\n"),
    ];
    let err = open(tcp(), None, opts, &steps).unwrap_err();

    assert!(matches!(err, ImapSessionOpenError::StartTlsInjection));
}

/// The advertised SASL-IR inlines the credentials, and the
/// capabilities missing from the completion are fetched.
#[test]
fn plain_follows_the_advertised_sasl_ir() {
    let sasl = SaslPlainCreds {
        authzid: None,
        authcid: "alice".to_string(),
        passwd: "secret".to_string().into(),
    };
    let steps = [
        Connect(tcp_endpoint()),
        Read(b"* OK [CAPABILITY IMAP4REV1 SASL-IR AUTH=PLAIN] ready\r\n"),
        Write(b"A1 AUTHENTICATE PLAIN AGFsaWNlAHNlY3JldA==\r\n"),
        Read(b"A1 OK done\r\n"),
        Write(b"A2 CAPABILITY\r\n"),
        Read(b"* CAPABILITY IMAP4REV1 IDLE\r\nA2 OK done\r\n"),
    ];
    let (_, data) = open(tcp(), Some(sasl.into()), Default::default(), &steps).unwrap();

    assert_eq!(2, data.capability.len());
}

/// A refusal while opening reports the kind, the code and the text
/// of the completion.
#[test]
fn a_refused_authentication_reports_its_status() {
    let sasl = SaslPlainCreds {
        authzid: None,
        authcid: "alice".to_string(),
        passwd: "secret".to_string().into(),
    };
    let opts = ImapSessionOpenOptions {
        sasl_ir: Some(true),
        ..Default::default()
    };
    let steps = [
        Connect(tcp_endpoint()),
        Read(b"* OK [CAPABILITY IMAP4REV1] ready\r\n"),
        Write(b"A1 AUTHENTICATE PLAIN AGFsaWNlAHNlY3JldA==\r\n"),
        Read(b"A1 NO [ALERT] account disabled\r\n"),
    ];
    let err = open(tcp(), Some(sasl.into()), opts, &steps).unwrap_err();

    let ImapSessionOpenError::AuthPlain(ImapAuthPlainError::Command(ImapCommandError {
        command: "AUTHENTICATE PLAIN",
        failure: ImapCommandFailure::No(status),
    })) = err
    else {
        panic!("expected ImapCommandFailure::No, got {err:?}");
    };
    assert_eq!(status.text, "account disabled");
}

#[test]
fn a_failed_connect_returns_the_host_error() {
    let steps = [Fail(NetError::Interrupted)];
    let err = open(tcp(), None, Default::default(), &steps).unwrap_err();

    assert!(matches!(
        err,
        ImapSessionOpenError::Net(NetError::Interrupted)
    ));
}

#[cfg(feature = "scram")]
#[test]
fn scram_iteration_ceiling_reaches_the_mechanism() {
    use base64_codec::codec::Base64Codec;
    use io_sasl::{
        rfc5801::SaslGs2ChannelBinding,
        rfc5802::{SaslScramCreds, SaslScramError},
    };

    let sasl = Sasl::ScramSha256(SaslScramCreds {
        username: "alice".to_string(),
        password: "secret".to_string().into(),
        nonce: b"fyko+d2lbbFgONRv9qkxdawL".to_vec(),
        channel_binding: SaslGs2ChannelBinding::Unsupported,
    });

    let opts = ImapSessionOpenOptions {
        sasl_ir: Some(true),
        scram: SaslScramOptions {
            max_iterations: Some(8192),
            ..Default::default()
        },
        ..Default::default()
    };

    let server_first = b"r=fyko+d2lbbFgONRv9qkxdawLServerExtra,s=QSXCR+Q6sek8bf92,i=8193";
    let mut challenge = b"+ ".to_vec();
    Base64Codec::default().encode_vec(server_first, &mut challenge);
    challenge.extend_from_slice(b"\r\n");

    let steps = [
        Connect(tcp_endpoint()),
        Read(b"* OK [CAPABILITY IMAP4REV1 AUTH=SCRAM-SHA-256] server ready\r\n"),
        Write(b"A1 AUTHENTICATE SCRAM-SHA-256 biwsbj1hbGljZSxyPWZ5a28rZDJsYmJGZ09OUnY5cWt4ZGF3TA==\r\n"),
        Read(&challenge),
        Write(b"*\r\n"),
        Read(b"A1 BAD AUTHENTICATE cancelled\r\n"),
    ];
    let err = open(tcp(), Some(sasl), opts, &steps).unwrap_err();

    assert!(matches!(
        err,
        ImapSessionOpenError::AuthScramSha256(ImapAuthScramSha256Error::Mechanism(
            SaslScramError::IterationCountTooHigh {
                count: 8193,
                max: 8192,
            },
        ))
    ));
}
