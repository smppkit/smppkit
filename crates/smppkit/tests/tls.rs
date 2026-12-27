//! TLS between the client and `MockSmsc`, with certificates generated here.

use std::sync::Arc;
use std::time::Duration;

use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair, KeyUsagePurpose,
    date_time_ymd,
};
use smppkit::client::{Client, ClientError, Session, TlsConfig, TlsError};
use smppkit::codec::SubmitSm;
use smppkit::testkit::{MockEvent, MockEvents, MockSmsc};
use smppkit::tokio_rustls::rustls::crypto::aws_lc_rs;
use smppkit::tokio_rustls::rustls::pki_types::pem::PemObject;
use smppkit::tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use smppkit::tokio_rustls::rustls::server::WebPkiClientVerifier;
use smppkit::tokio_rustls::rustls::version::{TLS12, TLS13};
use smppkit::tokio_rustls::rustls::{
    ClientConfig, RootCertStore, ServerConfig, SupportedProtocolVersion,
};

const BOTH: &[&SupportedProtocolVersion] = &[&TLS12, &TLS13];

// ── certificates ──────────────────────────────────────────────────────────────

struct Ca(CertifiedIssuer<'static, KeyPair>);

/// A certificate and its key, in PEM.
struct Identity {
    cert: String,
    key: String,
}

impl Ca {
    /// Two CAs need two names: rustls looks them up by name first.
    fn new(name: &str) -> Self {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        Self(CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap())
    }

    fn pem(&self) -> String {
        self.0.pem()
    }

    fn issue(&self, name: &str) -> Identity {
        self.sign(CertificateParams::new([name.to_owned()]).unwrap())
    }

    fn issue_expired(&self, name: &str) -> Identity {
        let mut params = CertificateParams::new([name.to_owned()]).unwrap();
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2021, 1, 1);
        self.sign(params)
    }

    fn sign(&self, params: CertificateParams) -> Identity {
        let key = KeyPair::generate().unwrap();
        Identity {
            cert: params.signed_by(&key, &self.0).unwrap().pem(),
            key: key.serialize_pem(),
        }
    }

    fn roots(&self) -> Arc<RootCertStore> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(self.pem().as_bytes()).unwrap())
            .unwrap();
        Arc::new(roots)
    }
}

// ── helpers ───────────────────────────────────────────────────────────────────

/// Starts a mock with this certificate. With `client_ca`, clients need one too.
async fn start_mock(
    identity: &Identity,
    client_ca: Option<&Ca>,
    versions: &[&'static SupportedProtocolVersion],
) -> MockSmsc {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .unwrap();
    let builder = match client_ca {
        Some(ca) => builder.with_client_cert_verifier(
            WebPkiClientVerifier::builder_with_provider(ca.roots(), provider)
                .build()
                .unwrap(),
        ),
        None => builder.with_no_client_auth(),
    };
    let config = builder
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(identity.cert.as_bytes()).unwrap()],
            PrivateKeyDer::from_pem_slice(identity.key.as_bytes()).unwrap(),
        )
        .unwrap();
    MockSmsc::start_tls_on("127.0.0.1:0", Arc::new(config))
        .await
        .unwrap()
}

async fn bind(
    smsc: &MockSmsc,
    server_name: &str,
    config: Arc<ClientConfig>,
) -> Result<Session, ClientError> {
    Client::connect_tls(smsc.addr(), server_name, config)
        .await?
        .bind_transceiver("esme", "secret")
        .await
}

/// Submits a message and gets its receipt.
async fn exchange(smsc: &MockSmsc, session: Session) {
    let delivers = session.delivers();
    let message = SubmitSm::new("12345", "33600000000", b"over TLS");
    let id = session.submit(message).await.unwrap().message_id;
    assert_eq!(smsc.submitted()[0].short_message, b"over TLS");
    smsc.deliver_receipt(&id).await.unwrap();
    let receipt = delivers.recv().await.unwrap().delivery_receipt().unwrap();
    assert_eq!(receipt.message_id, id);
    session.unbind().await.unwrap();
}

/// The message of the I/O error that a failed handshake gives.
fn io_error(result: Result<Session, ClientError>) -> String {
    match result {
        Err(ClientError::Io(e)) => e.to_string(),
        Err(e) => panic!("not an I/O error: {e}"),
        Ok(_) => panic!("the bind must fail"),
    }
}

/// Checks that the mock refused the handshake and never saw a PDU.
async fn assert_handshake_failed(events: &mut MockEvents) {
    assert!(matches!(
        events.recv().await,
        Some(MockEvent::Connected { .. })
    ));
    assert!(matches!(
        events.recv().await,
        Some(MockEvent::TlsFailed { .. })
    ));
    assert!(matches!(
        events.recv().await,
        Some(MockEvent::Disconnected { .. })
    ));
}

// ── server certificate ────────────────────────────────────────────────────────

#[tokio::test]
async fn private_ca() {
    let ca = Ca::new("CA");
    for versions in [&[&TLS12][..], &[&TLS13][..]] {
        let smsc = start_mock(&ca.issue("smsc.test"), None, versions).await;
        let config = TlsConfig::new().ca_pem(ca.pem()).build().unwrap();
        let session = bind(&smsc, "smsc.test", config).await.unwrap();
        exchange(&smsc, session).await;
    }
}

#[tokio::test]
async fn ip_address_as_server_name() {
    let ca = Ca::new("CA");
    let smsc = start_mock(&ca.issue("127.0.0.1"), None, BOTH).await;
    let config = TlsConfig::new().ca_pem(ca.pem()).build().unwrap();
    let session = bind(&smsc, "127.0.0.1", config).await.unwrap();
    exchange(&smsc, session).await;
}

#[tokio::test]
async fn several_cas() {
    let (ca, other) = (Ca::new("CA"), Ca::new("Other CA"));
    let smsc = start_mock(&ca.issue("smsc.test"), None, BOTH).await;

    // In one file, then in two.
    let bundle = TlsConfig::new().ca_pem(other.pem() + &ca.pem());
    let files = TlsConfig::new().ca_pem(ca.pem()).ca_pem(other.pem());
    for config in [bundle, files] {
        let config = config.build().unwrap();
        bind(&smsc, "smsc.test", config).await.unwrap();
    }
}

#[tokio::test]
async fn ready_made_rustls_config() {
    let ca = Ca::new("CA");
    let smsc = start_mock(&ca.issue("smsc.test"), None, BOTH).await;
    let config = ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(ca.roots())
        .with_no_client_auth();
    let session = bind(&smsc, "smsc.test", Arc::new(config)).await.unwrap();
    exchange(&smsc, session).await;
}

#[tokio::test]
async fn unknown_ca_is_refused() {
    let ca = Ca::new("CA");
    let smsc = start_mock(&ca.issue("smsc.test"), None, BOTH).await;
    // Another private CA, then the CAs of the system.
    for config in [
        TlsConfig::new().ca_pem(Ca::new("Other CA").pem()),
        TlsConfig::new(),
    ] {
        let mut events = smsc.events();
        let error = io_error(bind(&smsc, "smsc.test", config.build().unwrap()).await);
        assert!(error.contains("UnknownIssuer"), "{error}");
        assert_handshake_failed(&mut events).await;
    }
}

#[tokio::test]
async fn wrong_host_name_is_refused() {
    let ca = Ca::new("CA");
    let smsc = start_mock(&ca.issue("smsc.test"), None, BOTH).await;
    let mut events = smsc.events();
    let config = TlsConfig::new().ca_pem(ca.pem()).build().unwrap();
    let error = io_error(bind(&smsc, "other.test", config).await);
    assert!(error.contains("not valid for name"), "{error}");
    assert_handshake_failed(&mut events).await;
}

#[tokio::test]
async fn expired_certificate_is_refused() {
    let ca = Ca::new("CA");
    let smsc = start_mock(&ca.issue_expired("smsc.test"), None, BOTH).await;
    let mut events = smsc.events();
    let config = TlsConfig::new().ca_pem(ca.pem()).build().unwrap();
    let error = io_error(bind(&smsc, "smsc.test", config).await);
    assert!(error.contains("expired"), "{error}");
    assert_handshake_failed(&mut events).await;
}

// ── client certificate ────────────────────────────────────────────────────────

#[tokio::test]
async fn client_certificate() {
    let ca = Ca::new("CA");
    let client = ca.issue("esme");
    for versions in [&[&TLS12][..], &[&TLS13][..]] {
        let smsc = start_mock(&ca.issue("smsc.test"), Some(&ca), versions).await;
        let config = TlsConfig::new()
            .ca_pem(ca.pem())
            .client_cert_pem(client.cert.as_str(), client.key.as_str())
            .build()
            .unwrap();
        let session = bind(&smsc, "smsc.test", config).await.unwrap();
        exchange(&smsc, session).await;
    }
}

#[tokio::test]
async fn missing_or_untrusted_client_certificate_is_refused() {
    let ca = Ca::new("CA");
    let untrusted = Ca::new("Other CA").issue("esme");
    for versions in [&[&TLS12][..], &[&TLS13][..]] {
        let smsc = start_mock(&ca.issue("smsc.test"), Some(&ca), versions).await;
        let missing = TlsConfig::new().ca_pem(ca.pem());
        let untrusted = TlsConfig::new()
            .ca_pem(ca.pem())
            .client_cert_pem(untrusted.cert.as_str(), untrusted.key.as_str());
        for config in [missing, untrusted] {
            let mut events = smsc.events();
            // The text is not checked: the connection can be reset before the
            // client reads the TLS alert.
            io_error(bind(&smsc, "smsc.test", config.build().unwrap()).await);
            assert_handshake_failed(&mut events).await;
        }
    }
}

// ── other failures ────────────────────────────────────────────────────────────

#[tokio::test]
async fn plain_client_on_tls_port() {
    let ca = Ca::new("CA");
    let smsc = start_mock(&ca.issue("smsc.test"), None, BOTH).await;
    let mut events = smsc.events();
    let client = Client::connect(smsc.addr()).await.unwrap();
    assert!(client.bind_transceiver("esme", "secret").await.is_err());
    assert_handshake_failed(&mut events).await;
}

#[tokio::test]
async fn tls_client_on_plain_port() {
    let smsc = MockSmsc::start().await;
    let config = TlsConfig::new()
        .ca_pem(Ca::new("CA").pem())
        .build()
        .unwrap();
    io_error(bind(&smsc, "smsc.test", config).await);
}

/// A server that accepts the connection but never answers.
#[tokio::test(start_paused = true)]
async fn silent_server_times_out() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let config = TlsConfig::new()
        .ca_pem(Ca::new("CA").pem())
        .build()
        .unwrap();
    let start = tokio::time::Instant::now();
    let result = Client::connect_tls(addr, "smsc.test", config).await;
    assert!(matches!(result, Err(ClientError::Timeout)));
    assert!(start.elapsed() >= Duration::from_secs(30));
}

#[tokio::test]
async fn invalid_server_name() {
    let config = TlsConfig::new()
        .ca_pem(Ca::new("CA").pem())
        .build()
        .unwrap();
    // With a port, which is a likely mistake.
    let result = Client::connect_tls("127.0.0.1:1", "smsc.test:3550", config).await;
    assert!(
        matches!(result, Err(ClientError::Io(e)) if e.kind() == std::io::ErrorKind::InvalidInput)
    );
}

#[test]
fn invalid_settings_name_the_culprit() {
    let ca = Ca::new("CA");
    let (a, b) = (ca.issue("a"), ca.issue("b"));
    let build = |config: TlsConfig| config.build().map(|_| ()).unwrap_err();
    let with_cert =
        |cert: &str, key: &str| build(TlsConfig::new().ca_pem(ca.pem()).client_cert_pem(cert, key));

    assert!(matches!(
        build(TlsConfig::new().ca_pem("not PEM")),
        TlsError::Ca(_)
    ));
    assert!(matches!(
        build(TlsConfig::new().ca_pem("")),
        TlsError::Ca(_)
    ));
    assert!(matches!(with_cert("", &a.key), TlsError::ClientCert(_)));
    assert!(matches!(with_cert(&a.cert, ""), TlsError::ClientKey(_)));
    // The key of another certificate.
    assert!(matches!(with_cert(&a.cert, &b.key), TlsError::ClientKey(_)));
}
