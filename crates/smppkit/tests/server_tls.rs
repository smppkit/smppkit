//! The server over TLS, with certificates generated here.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use smppkit::client::{Client, ClientError, Session, TlsConfig};
use smppkit::codec::{CommandStatus, SubmitSm};
use smppkit::server::{self, BindRequest, Handler, Limits, Server, ServerHandle};
use smppkit::tokio_rustls::rustls::ServerConfig;
use smppkit::tokio_rustls::rustls::pki_types::CertificateDer;
use smppkit::tokio_rustls::rustls::pki_types::pem::PemObject;
use smppkit::tokio_rustls::rustls::version::{TLS12, TLS13};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use certs::{BOTH, Ca, Identity, server_config};

mod certs;

/// Far above what a test needs, far below the default timeouts of the server.
const SOON: Duration = Duration::from_secs(10);

// ── helpers ───────────────────────────────────────────────────────────────────

/// Accepts every bind, and keeps the certificates it sees.
#[derive(Clone, Default)]
struct TestSmsc {
    certificates: Arc<Mutex<Vec<Option<CertificateDer<'static>>>>>,
}

impl TestSmsc {
    fn certificates(&self) -> Vec<Option<CertificateDer<'static>>> {
        self.certificates.lock().unwrap().clone()
    }
}

impl Handler for TestSmsc {
    async fn bind(&self, request: &BindRequest) -> Result<Limits, CommandStatus> {
        let certificate = request.client_certificate.clone();
        self.certificates.lock().unwrap().push(certificate);
        Ok(Limits::new())
    }

    async fn submit(
        &self,
        _: &server::Session,
        message: SubmitSm,
    ) -> Result<String, CommandStatus> {
        Ok(String::from_utf8(message.short_message).unwrap())
    }
}

async fn start(server: Server<TestSmsc>, config: Arc<ServerConfig>) -> ServerHandle {
    server.start_tls("127.0.0.1:0", config).await.unwrap()
}

/// A server that does not ask for a certificate.
async fn start_simple(server: Server<TestSmsc>, ca: &Ca) -> ServerHandle {
    start(server, server_config(&ca.issue("smsc.test"), None, BOTH)).await
}

async fn bind(
    server: &ServerHandle,
    ca: &Ca,
    identity: Option<&Identity>,
) -> Result<Session, ClientError> {
    let mut config = TlsConfig::new().ca_pem(ca.pem());
    if let Some(identity) = identity {
        config = config.client_cert_pem(identity.cert.as_str(), identity.key.as_str());
    }
    Client::connect_tls(server.addr(), "smsc.test", config.build().unwrap())
        .await?
        .bind_transceiver("esme", "secret")
        .await
}

/// One message in each direction.
async fn exchange(server: &ServerHandle, session: &Session) {
    let delivers = session.delivers();
    let message = SubmitSm::new("12345", "33600000000", b"over TLS");
    let id = session.submit(message).await.unwrap().message_id;
    assert_eq!(id, "over TLS");
    let incoming = SubmitSm::new("33600000000", "12345", b"hello");
    server.deliver("esme", incoming).await.unwrap();
    assert_eq!(delivers.recv().await.unwrap().content(), b"hello");
}

/// Waits for the server to close this connection.
async fn assert_closed(stream: &mut TcpStream) {
    let mut unread = Vec::new();
    // An alert can come first, and the end can be a reset.
    let _ = timeout(SOON, stream.read_to_end(&mut unread))
        .await
        .expect("still open");
}

// ── messages and certificates ─────────────────────────────────────────────────

#[tokio::test]
async fn messages_in_both_directions() {
    let ca = Ca::new("CA");
    for versions in [&[&TLS12][..], &[&TLS13][..]] {
        let smsc = TestSmsc::default();
        let config = server_config(&ca.issue("smsc.test"), None, versions);
        let server = start(Server::new(smsc.clone()), config).await;
        let session = bind(&server, &ca, None).await.unwrap();
        exchange(&server, &session).await;
        session.unbind().await.unwrap();
        assert_eq!(smsc.certificates(), [None]);
    }
}

#[tokio::test]
async fn the_handler_gets_the_client_certificate() {
    let ca = Ca::new("CA");
    let client = ca.issue("esme");
    for versions in [&[&TLS12][..], &[&TLS13][..]] {
        let smsc = TestSmsc::default();
        let config = server_config(&ca.issue("smsc.test"), Some(&ca), versions);
        let server = start(Server::new(smsc.clone()), config).await;
        let session = bind(&server, &ca, Some(&client)).await.unwrap();
        exchange(&server, &session).await;
        let expected = CertificateDer::from_pem_slice(client.cert.as_bytes()).unwrap();
        assert_eq!(smsc.certificates(), [Some(expected)]);
    }
}

#[tokio::test]
async fn invalid_client_certificates_never_reach_the_handler() {
    let ca = Ca::new("CA");
    let untrusted = Ca::new("Other CA").issue("esme");
    let expired = ca.issue_expired("esme");
    for versions in [&[&TLS12][..], &[&TLS13][..]] {
        let smsc = TestSmsc::default();
        let config = server_config(&ca.issue("smsc.test"), Some(&ca), versions);
        let server = start(Server::new(smsc.clone()), config).await;
        for identity in [None, Some(&untrusted), Some(&expired)] {
            assert!(bind(&server, &ca, identity).await.is_err());
        }
        assert_eq!(smsc.certificates(), []);
        // The server still works.
        bind(&server, &ca, Some(&ca.issue("esme"))).await.unwrap();
    }
}

// ── handshakes that fail or never end ─────────────────────────────────────────

#[tokio::test]
async fn a_client_without_tls_is_disconnected() {
    let ca = Ca::new("CA");
    let server = start_simple(Server::new(TestSmsc::default()), &ca).await;
    let mut stream = TcpStream::connect(server.addr()).await.unwrap();
    // An enquire_link: length 16, command_id 0x15, status 0, sequence_number 1.
    let pdu = [0, 0, 0, 16, 0, 0, 0, 0x15, 0, 0, 0, 0, 0, 0, 0, 1];
    stream.write_all(&pdu).await.unwrap();
    assert_closed(&mut stream).await;
    bind(&server, &ca, None).await.unwrap();
}

#[tokio::test]
async fn a_slow_handshake_does_not_block_the_others() {
    let ca = Ca::new("CA");
    let server = start_simple(Server::new(TestSmsc::default()), &ca).await;
    let _silent = TcpStream::connect(server.addr()).await.unwrap();
    let session = timeout(SOON, bind(&server, &ca, None)).await.unwrap();
    exchange(&server, &session.unwrap()).await;
}

#[tokio::test]
async fn a_slow_handshake_ends_with_the_bind_timeout() {
    let ca = Ca::new("CA");
    let server = Server::new(TestSmsc::default()).bind_timeout(Duration::from_millis(200));
    let server = start_simple(server, &ca).await;
    let started = Instant::now();
    let mut silent = TcpStream::connect(server.addr()).await.unwrap();
    assert_closed(&mut silent).await;
    assert!(started.elapsed() >= Duration::from_millis(200));
}

#[tokio::test]
async fn a_handshake_counts_in_max_connections() {
    let ca = Ca::new("CA");
    let server = Server::new(TestSmsc::default()).max_connections(1);
    let server = start_simple(server, &ca).await;
    let _silent = TcpStream::connect(server.addr()).await.unwrap();
    assert!(bind(&server, &ca, None).await.is_err());
}

// ── shutdown ──────────────────────────────────────────────────────────────────

#[tokio::test]
async fn shutdown_ends_sessions_and_handshakes() {
    let ca = Ca::new("CA");
    let server = start_simple(Server::new(TestSmsc::default()), &ca).await;
    let mut silent = TcpStream::connect(server.addr()).await.unwrap();
    // Accepted after the silent one, which is then in its handshake.
    let session = bind(&server, &ca, None).await.unwrap();
    let cut = timeout(SOON, server.shutdown(SOON * 2)).await.unwrap();
    assert_eq!(cut, 0);
    assert_closed(&mut silent).await;
    let message = SubmitSm::new("12345", "33600000000", b"too late");
    assert!(session.submit(message).await.is_err());
}
