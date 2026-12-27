//! TLS options of `smppkit mock` and `smppkit send`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::time::timeout;

use smppkit::client::TlsConfig;
use smppkit::tokio_rustls::TlsConnector;
use smppkit::tokio_rustls::client::TlsStream;
use smppkit::tokio_rustls::rustls::crypto::aws_lc_rs;
use smppkit::tokio_rustls::rustls::pki_types::pem::PemObject;
use smppkit::tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use smppkit::tokio_rustls::rustls::server::WebPkiClientVerifier;
use smppkit::tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};

type Error = Box<dyn std::error::Error>;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

/// Settings of `smppkit send`.
pub fn client_config(
    ca: Option<&Path>,
    client_cert: Option<(PathBuf, PathBuf)>,
) -> Result<Arc<ClientConfig>, Error> {
    let mut config = TlsConfig::new();
    if let Some(ca) = ca {
        config = config.ca_pem(read(ca)?);
    }
    if let Some((cert, key)) = client_cert {
        config = config.client_cert_pem(read(&cert)?, read(&key)?);
    }
    Ok(config.build()?)
}

/// Settings of `smppkit mock`. With a CA, clients need a certificate.
pub fn server_config(
    cert: &Path,
    key: &Path,
    client_ca: Option<&Path>,
) -> Result<Arc<ServerConfig>, Error> {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()?;
    let builder = match client_ca {
        Some(ca) => {
            let mut roots = RootCertStore::empty();
            for cert in certificates(ca)? {
                roots.add(cert)?;
            }
            let verifier =
                WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider).build()?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let key_der = PrivateKeyDer::from_pem_slice(&read(key)?)
        .map_err(|e| format!("{}: {e}", key.display()))?;
    Ok(Arc::new(
        builder.with_single_cert(certificates(cert)?, key_der)?,
    ))
}

/// Starts TLS on a connection to `host`.
pub async fn handshake(
    stream: TcpStream,
    host: String,
    config: Arc<ClientConfig>,
) -> Result<TlsStream<TcpStream>, Error> {
    let connect = TlsConnector::from(config).connect(ServerName::try_from(host)?, stream);
    let stream = timeout(HANDSHAKE_TIMEOUT, connect)
        .await
        .map_err(|_| "timeout: no answer to the TLS handshake")?
        .map_err(|e| format!("TLS handshake failed: {e}"))?;
    Ok(stream)
}

fn certificates(path: &Path) -> Result<Vec<CertificateDer<'static>>, Error> {
    CertificateDer::pem_slice_iter(&read(path)?)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", path.display()).into())
}

fn read(path: &Path) -> Result<Vec<u8>, Error> {
    std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()).into())
}
