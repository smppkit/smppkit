//! TLS for the client, enabled by the `tls` feature.

use std::fmt;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpStream, ToSocketAddrs};
use tokio::time;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::crypto::{CryptoProvider, aws_lc_rs};
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore};

use super::{Client, ClientError};

/// How long to wait for the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);

impl Client<TlsStream<TcpStream>> {
    /// Open a TLS connection to `addr`. Does not send any SMPP PDUs yet.
    ///
    /// The certificate of the SMSC must be valid for `server_name`: a host
    /// name or an IP address, without the port. Build `config` with
    /// [`TlsConfig`], or pass your own [`ClientConfig`]. Clone the `Arc` to use
    /// it for several connections.
    ///
    /// A failed handshake is a [`ClientError::Io`] that says why. It must end
    /// within 30 seconds, or this returns [`ClientError::Timeout`]. With TLS
    /// 1.3, an SMSC that refuses the client certificate is only noticed at bind
    /// time.
    ///
    /// ```no_run
    /// use smppkit::client::{Client, TlsConfig};
    ///
    /// # #[tokio::main] async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = TlsConfig::new().build()?;
    /// let session = Client::connect_tls("smsc.example.com:3550", "smsc.example.com", config)
    ///     .await?
    ///     .bind_transceiver("esme", "secret")
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    pub async fn connect_tls<A: ToSocketAddrs>(
        addr: A,
        server_name: &str,
        config: Arc<ClientConfig>,
    ) -> Result<Self, ClientError> {
        let server_name = ServerName::try_from(server_name.to_owned())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        let stream = TcpStream::connect(addr).await?;
        let handshake = TlsConnector::from(config).connect(server_name, stream);
        let stream = time::timeout(HANDSHAKE_TIMEOUT, handshake)
            .await
            .map_err(|_| ClientError::Timeout)??;
        Ok(Self::new(stream))
    }
}

/// TLS settings for [`Client::connect_tls`].
///
/// By default, the SMSC needs a certificate issued by a CA that the system
/// trusts. The certificate and the host name are always verified: there is no
/// setting to skip it.
///
/// ```no_run
/// use smppkit::client::TlsConfig;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// // SMSC with a private CA, which also asks for a client certificate (mTLS).
/// let config = TlsConfig::new()
///     .ca_pem(std::fs::read("ca.pem")?)
///     .client_cert_pem(std::fs::read("client.pem")?, std::fs::read("client.key")?)
///     .build()?;
/// # Ok(())
/// # }
/// ```
///
/// For anything else, build a rustls [`ClientConfig`] yourself.
#[derive(Default)]
pub struct TlsConfig {
    /// PEM files; empty for the system CAs.
    cas: Vec<Vec<u8>>,
    /// PEM certificate chain and private key.
    client_cert: Option<(Vec<u8>, Vec<u8>)>,
}

impl TlsConfig {
    /// Default settings: system CAs, no client certificate.
    pub fn new() -> Self {
        Self::default()
    }

    /// Trust the CA certificates of this PEM file **instead of** the system
    /// ones. Call it several times to trust several files.
    pub fn ca_pem(mut self, pem: impl Into<Vec<u8>>) -> Self {
        self.cas.push(pem.into());
        self
    }

    /// Set the client certificate, for an SMSC that asks for one (mTLS). Both
    /// are PEM files. The chain starts with the client certificate, followed by
    /// the intermediate ones if any. The key must not be encrypted.
    pub fn client_cert_pem(mut self, chain: impl Into<Vec<u8>>, key: impl Into<Vec<u8>>) -> Self {
        self.client_cert = Some((chain.into(), key.into()));
        self
    }

    /// Check the settings and build the rustls configuration, for TLS 1.2 and
    /// 1.3. Reads the system CAs from disk if they are needed.
    ///
    /// Uses the default [`CryptoProvider`] of the process if there is one, or
    /// else aws-lc-rs.
    pub fn build(self) -> Result<Arc<ClientConfig>, TlsError> {
        let mut roots = RootCertStore::empty();
        if self.cas.is_empty() {
            roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
            if roots.is_empty() {
                return Err(TlsError::NoSystemCa);
            }
        }
        for pem in &self.cas {
            for cert in certificates(pem).map_err(TlsError::Ca)? {
                roots.add(cert).map_err(|e| TlsError::Ca(e.to_string()))?;
            }
        }

        let provider = CryptoProvider::get_default()
            .cloned()
            .unwrap_or_else(|| Arc::new(aws_lc_rs::default_provider()));
        let builder = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(TlsError::Rustls)?
            .with_root_certificates(roots);
        let config = match self.client_cert {
            Some((chain, key)) => {
                let chain = certificates(&chain).map_err(TlsError::ClientCert)?;
                let key = PrivateKeyDer::from_pem_slice(&key)
                    .map_err(|e| TlsError::ClientKey(e.to_string()))?;
                builder
                    .with_client_auth_cert(chain, key)
                    .map_err(|e| TlsError::ClientKey(e.to_string()))?
            }
            None => builder.with_no_client_auth(),
        };
        Ok(Arc::new(config))
    }
}

/// Reads all the certificates of a PEM file. Having none is an error.
fn certificates(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, String> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if certs.is_empty() {
        return Err("no PEM certificate found".to_owned());
    }
    Ok(certs)
}

/// Errors returned by [`TlsConfig::build`].
#[derive(Debug)]
#[non_exhaustive]
pub enum TlsError {
    /// No CA certificate was found on the system. Set one with
    /// [`TlsConfig::ca_pem`].
    NoSystemCa,
    /// The file given to [`TlsConfig::ca_pem`] is not valid.
    Ca(String),
    /// The certificate chain given to [`TlsConfig::client_cert_pem`] is not
    /// valid.
    ClientCert(String),
    /// The private key given to [`TlsConfig::client_cert_pem`] is not valid, or
    /// does not match the certificate.
    ClientKey(String),
    /// rustls refused the configuration.
    Rustls(rustls::Error),
}

impl fmt::Display for TlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSystemCa => write!(f, "no CA certificate found on this system"),
            Self::Ca(e) => write!(f, "invalid CA certificate: {e}"),
            Self::ClientCert(e) => write!(f, "invalid client certificate: {e}"),
            Self::ClientKey(e) => write!(f, "invalid client private key: {e}"),
            Self::Rustls(e) => write!(f, "TLS configuration error: {e}"),
        }
    }
}

impl std::error::Error for TlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rustls(e) => Some(e),
            _ => None,
        }
    }
}
