//! Async ESME client (§2.2–§2.4), enabled by the `client` feature.
//!
//! [`Client`] connects and binds, which gives a [`Session`]. Send with
//! [`Session::submit`], receive with [`Session::delivers`]. Settings such as the
//! window or the timeouts are methods of [`Client`]. For TLS, turn on the `tls`
//! feature and use `Client::connect_tls`.
//!
//! # Quick start
//!
//! ```no_run
//! use smppkit::client::Client;
//! use smppkit::codec::SubmitSm;
//!
//! # #[tokio::main] async fn main() -> Result<(), smppkit::client::ClientError> {
//! let session = Client::connect("127.0.0.1:2775")
//!     .await?
//!     .bind_transceiver("system", "secret")
//!     .await?;
//!
//! let delivers = session.delivers();
//!
//! let message = SubmitSm::new("12345", "447700900000", b"Hello").registered_delivery(1);
//! let resp = session.submit(message).await?;
//! println!("message_id: {}", resp.message_id);
//!
//! if let Some(sm) = delivers.recv().await {
//!     println!("receipt: {:?}", sm.delivery_receipt());
//! }
//!
//! session.unbind().await?;
//! # Ok(())
//! # }
//! ```

#[cfg(feature = "tls")]
mod tls;

#[cfg(feature = "tls")]
pub use tls::{TlsConfig, TlsError};

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time;

use crate::codec::{
    BindBody, CommandId, CommandStatus, DEFAULT_MAX_PDU_LEN, DataSm, DataSmResp, DecodeError,
    DeliverSmResp, DisplayTag, EncodeError, HEADER_LEN, Header, HeaderOnlyBody, MAX_PDU_LEN, Pdu,
    SmppVersion, SubmitSm, SubmitSmResp, Tlv,
};

// ── constants ─────────────────────────────────────────────────────────────────

/// How many `deliver_sm` and `data_sm` wait for the application before the client
/// tells the SMSC to retry later.
const DELIVER_QUEUE: usize = 64;
/// Highest `sequence_number` (§3.2).
const MAX_SEQUENCE: u32 = 0x7FFF_FFFF;

// ── error ─────────────────────────────────────────────────────────────────────

/// Errors returned by [`Client`] and [`Session`] operations.
#[derive(Debug)]
pub enum ClientError {
    /// TCP or I/O error. Over TLS, also a failed handshake: an untrusted
    /// certificate, or a client certificate that the SMSC refuses.
    Io(std::io::Error),
    /// PDU encoding failed (bad field value).
    Encode(EncodeError),
    /// PDU decoding failed (malformed peer data).
    Decode(DecodeError),
    /// The SMSC rejected the bind with a non-OK `command_status`.
    BindFailed(CommandStatus),
    /// The SMSC rejected the request with a non-OK `command_status`, or with a
    /// `generic_nack`.
    Rejected(CommandStatus),
    /// The SMSC answered with a PDU of the wrong type.
    UnexpectedResponse,
    /// No response received in time, see [`Client::request_timeout`] and
    /// [`Client::bind_timeout`]. Also a TLS handshake that takes too long.
    Timeout,
    /// The connection was closed before a response arrived.
    Closed,
    /// The message has a TLV, but the session does not support them. Nothing
    /// was sent. See [`Session::version`] and [`Client::assume_smsc_version`].
    TlvNotSupported {
        /// Tag of the first TLV in the message.
        tag: u16,
    },
    /// `bind_transceiver` does not exist in SMPP 3.3. Use one transmitter and
    /// one receiver session.
    TransceiverNotSupported,
}

impl fmt::Display for ClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::Decode(e) => write!(f, "decode error: {e}"),
            Self::BindFailed(s) => write!(f, "bind failed: command_status={s}"),
            Self::Rejected(s) => write!(f, "request rejected: command_status={s}"),
            Self::UnexpectedResponse => write!(f, "response of the wrong type"),
            Self::Timeout => write!(f, "request timed out"),
            Self::Closed => write!(f, "connection closed"),
            Self::TlvNotSupported { tag } => write!(
                f,
                "TLV {} cannot be sent: the SMSC did not announce SMPP 3.4",
                DisplayTag(*tag)
            ),
            Self::TransceiverNotSupported => {
                write!(f, "bind_transceiver does not exist in SMPP 3.3")
            }
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ClientError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

// ── shared inner state ────────────────────────────────────────────────────────

/// A response and its `command_status`.
type Response = (Pdu, CommandStatus);

/// Session settings, set with the methods of [`Client`].
struct Config {
    version: SmppVersion,
    /// Version of an SMSC that does not announce one.
    assumed_smsc_version: SmppVersion,
    system_type: String,
    addr_ton: u8,
    addr_npi: u8,
    address_range: String,
    window: usize,
    max_pdu_len: u32,
    enquire_link_interval: Option<Duration>,
    request_timeout: Duration,
    bind_timeout: Duration,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: SmppVersion::default(),
            assumed_smsc_version: SmppVersion::V3_3,
            system_type: String::new(),
            addr_ton: 0,
            addr_npi: 0,
            address_range: String::new(),
            window: 10,
            max_pdu_len: DEFAULT_MAX_PDU_LEN,
            enquire_link_interval: Some(Duration::from_secs(30)),
            request_timeout: Duration::from_secs(30),
            bind_timeout: Duration::from_secs(30),
        }
    }
}

struct Inner {
    link: Mutex<Link>,
    max_pdu_len: u32,
    request_timeout: Duration,
    /// Limits the number of concurrent in-flight requests. Closed with the
    /// session.
    window: Semaphore,
}

/// Everything that changes when the session closes, under one lock: a request
/// is either registered before the close, and woken by it, or refused.
struct Link {
    /// Channel to the writer task; `None` once the session is closed.
    write_tx: Option<mpsc::UnboundedSender<Vec<u8>>>,
    /// Correlates in-flight requests (by sequence number) to their waiters.
    pending: HashMap<u32, oneshot::Sender<Response>>,
    /// Sequence number of the next request.
    next_seq: u32,
}

impl Inner {
    fn link(&self) -> MutexGuard<'_, Link> {
        self.link.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Sends a request and waits for its response, whatever its type.
    async fn request(&self, pdu: &Pdu) -> Result<Response, ClientError> {
        let (tx, rx) = oneshot::channel();
        let seq = {
            let mut link = self.link();
            let seq = link.next_seq;
            let frame = encode_pdu(pdu, seq, CommandStatus::ESME_ROK, self.max_pdu_len)?;
            let write_tx = link.write_tx.as_ref().ok_or(ClientError::Closed)?;
            write_tx.send(frame).map_err(|_| ClientError::Closed)?;
            link.pending.insert(seq, tx);
            link.next_seq = next_sequence(seq);
            seq
        };
        // Forgets the request on timeout, or if the caller stops waiting.
        let _guard = PendingGuard { inner: self, seq };
        match time::timeout(self.request_timeout, rx).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_)) => Err(ClientError::Closed),
            Err(_) => Err(ClientError::Timeout),
        }
    }

    /// Answers the request `seq` of the SMSC.
    fn respond(&self, pdu: &Pdu, seq: u32, status: CommandStatus) {
        let frame = encode_pdu(pdu, seq, status, self.max_pdu_len);
        if let (Ok(frame), Some(tx)) = (frame, &self.link().write_tx) {
            let _ = tx.send(frame);
        }
    }

    /// Closes the session: waiting requests fail with [`ClientError::Closed`],
    /// and so do new ones. The writer task flushes what is queued, then closes
    /// the connection.
    fn close(&self) {
        let mut link = self.link();
        link.write_tx = None;
        link.pending.clear();
        self.window.close();
    }
}

struct PendingGuard<'a> {
    inner: &'a Inner,
    seq: u32,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.inner.link().pending.remove(&self.seq);
    }
}

/// Sequence numbers go from 1 to [`MAX_SEQUENCE`], then start again.
fn next_sequence(seq: u32) -> u32 {
    if seq >= MAX_SEQUENCE { 1 } else { seq + 1 }
}

// ── Client ────────────────────────────────────────────────────────────────────

/// Pre-bound SMPP connection. Call one of the `bind_*` methods to get a
/// [`Session`].
///
/// Generic over any `AsyncRead + AsyncWrite` stream, such as a TLS stream or an
/// in-process pipe. For TLS, use `Client::connect_tls` (feature `tls`).
///
/// # Settings
///
/// The defaults suit most SMSCs. Change them before the bind:
///
/// ```no_run
/// # use std::time::Duration;
/// # use smppkit::client::{Client, ClientError};
/// # async fn example() -> Result<(), ClientError> {
/// let session = Client::connect("127.0.0.1:2775")
///     .await?
///     .system_type("VMA")
///     .window(50)
///     .request_timeout(Duration::from_secs(10))
///     .bind_transceiver("esme", "secret")
///     .await?;
/// # Ok(())
/// # }
/// ```
pub struct Client<T> {
    stream: T,
    config: Config,
}

impl Client<TcpStream> {
    /// Open a TCP connection to `addr`. Does not send any SMPP PDUs yet.
    ///
    /// `addr` is a host name, an IPv4 or an IPv6 address, with a port:
    /// `smsc.example.com:2775`, `192.0.2.1:2775` or `[2001:db8::1]:2775`.
    pub async fn connect<A: tokio::net::ToSocketAddrs>(addr: A) -> Result<Self, ClientError> {
        Ok(Self::new(TcpStream::connect(addr).await?))
    }
}

impl<T: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static> Client<T> {
    /// Wrap an existing stream. Useful for testing with in-memory transports.
    pub fn new(stream: T) -> Self {
        Self {
            stream,
            config: Config::default(),
        }
    }

    /// Choose the SMPP version to announce in the bind request. Default:
    /// [`SmppVersion::V3_4`].
    ///
    /// Only needed for an SMSC that refuses 3.4 binds: a 3.3 SMSC that accepts
    /// them is detected from its response, see [`Session::version`].
    pub fn version(mut self, version: SmppVersion) -> Self {
        self.config.version = version;
        self
    }

    /// Set the SMPP version to assume when the SMSC does not announce one in its
    /// bind response. Default: [`SmppVersion::V3_3`], as the spec asks (§3.4),
    /// so TLVs are refused.
    ///
    /// Some 3.4 SMSCs do not announce their version. If yours accepts TLVs, set
    /// [`SmppVersion::V3_4`] to send them. A version that the SMSC announces
    /// always wins over this setting.
    pub fn assume_smsc_version(mut self, version: SmppVersion) -> Self {
        self.config.assumed_smsc_version = version;
        self
    }

    /// Set `system_type` (§5.2.3), which some SMSCs require. Default: empty.
    /// Max 12 characters, checked at bind time.
    pub fn system_type(mut self, system_type: impl Into<String>) -> Self {
        self.config.system_type = system_type.into();
        self
    }

    /// Set the addresses served by this ESME: `addr_ton`, `addr_npi` and
    /// `address_range` (§5.2.5 to §5.2.7). Default: 0, 0 and empty, which lets
    /// the SMSC decide. The range has max 40 characters, checked at bind time.
    pub fn address_range(mut self, ton: u8, npi: u8, range: impl Into<String>) -> Self {
        self.config.addr_ton = ton;
        self.config.addr_npi = npi;
        self.config.address_range = range.into();
        self
    }

    /// Set how many [`Session::submit`] and [`Session::submit_data`] can wait for
    /// their response at the same time. Default: 10. The SMSC operator usually
    /// gives a maximum. 0 counts as 1.
    pub fn window(mut self, window: usize) -> Self {
        self.config.window = window;
        self
    }

    /// Set the largest PDU to send or accept, in bytes, header included.
    /// Default: [`DEFAULT_MAX_PDU_LEN`], 4096 bytes, far above the size of an
    /// SMS. A value above [`MAX_PDU_LEN`] counts as [`MAX_PDU_LEN`].
    ///
    /// Raise it to exchange large `message_payload` TLVs. A session can hold 64
    /// unread messages of this size, see [`Session::delivers`].
    ///
    /// [`Session::submit`] refuses a longer message with
    /// [`EncodeError::PduTooLong`]. A longer request from the SMSC is skipped
    /// and answered with a `generic_nack` and `ESME_RINVCMDLEN` (§4.3), and the
    /// session stays open. Above [`MAX_PDU_LEN`], the session closes.
    pub fn max_pdu_len(mut self, max: u32) -> Self {
        self.config.max_pdu_len = max.min(MAX_PDU_LEN);
        self
    }

    /// Set how often to check the connection with `enquire_link` (§4.11), or
    /// `None` to never do it. Default: 30 seconds.
    ///
    /// Without this check, a connection that dies silently is only noticed when
    /// a request times out.
    pub fn enquire_link_interval(mut self, interval: impl Into<Option<Duration>>) -> Self {
        self.config.enquire_link_interval = interval.into();
        self
    }

    /// Set how long to wait for the response to `submit_sm`, `data_sm`, `enquire_link` and
    /// `unbind`. Default: 30 seconds.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.config.request_timeout = timeout;
        self
    }

    /// Set how long to wait for the response to the bind. Default: 30 seconds.
    pub fn bind_timeout(mut self, timeout: Duration) -> Self {
        self.config.bind_timeout = timeout;
        self
    }

    /// Bind as a transceiver (TX+RX, §4.1.5). Most applications should use
    /// this.
    ///
    /// Returns [`ClientError::TransceiverNotSupported`] with
    /// [`SmppVersion::V3_3`].
    pub async fn bind_transceiver(
        self,
        system_id: &str,
        password: &str,
    ) -> Result<Session, ClientError> {
        if !self.config.version.supports_transceiver() {
            return Err(ClientError::TransceiverNotSupported);
        }
        bind(self, CommandId::BindTransceiver, system_id, password).await
    }

    /// Bind as a transmitter (TX only, §4.1.1).
    pub async fn bind_transmitter(
        self,
        system_id: &str,
        password: &str,
    ) -> Result<Session, ClientError> {
        bind(self, CommandId::BindTransmitter, system_id, password).await
    }

    /// Bind as a receiver (RX only, §4.1.2).
    pub async fn bind_receiver(
        self,
        system_id: &str,
        password: &str,
    ) -> Result<Session, ClientError> {
        bind(self, CommandId::BindReceiver, system_id, password).await
    }
}

// ── Session ───────────────────────────────────────────────────────────────────

/// A bound SMPP session. Obtained from [`Client::bind_transceiver`] (or the
/// other `bind_*` variants).
///
/// Background tasks read PDUs, answer the SMSC (`deliver_sm`, `data_sm`, `enquire_link`,
/// `unbind`), and send an `enquire_link` at regular intervals.
///
/// The session closes when the SMSC unbinds or disconnects, when it stops
/// answering `enquire_link`, or when this value is dropped. From then on,
/// requests return [`ClientError::Closed`] at once, and
/// [`DeliverReceiver::recv`] returns `None` after the messages already received.
/// Prefer [`Session::unbind`] to a drop: it tells the SMSC first.
pub struct Session {
    inner: Arc<Inner>,
    version: SmppVersion,
    deliver_rx: DeliverReceiver,
    task: JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.inner.close();
        self.task.abort();
    }
}

impl Session {
    /// SMPP version of this session: the lower of the one announced in the bind
    /// request and the one announced by the SMSC.
    ///
    /// An SMSC that does not send `sc_interface_version` is assumed not to
    /// support TLVs, so the session is [`SmppVersion::V3_3`] (§3.4), unless
    /// [`Client::assume_smsc_version`] says otherwise. On a 3.3 session,
    /// [`Session::submit`] and [`Session::submit_data`] refuse messages with
    /// TLVs. TLVs received anyway do not cause an error: they stay readable in
    /// the message.
    pub fn version(&self) -> SmppVersion {
        self.version
    }

    /// Submit a message and wait for `submit_sm_resp`.
    ///
    /// The number of concurrent requests is limited by [`Client::window`]; this
    /// call waits until a slot is available. Returns [`ClientError::Rejected`] if
    /// the SMSC refuses the message, [`ClientError::Timeout`] if it does not
    /// answer within [`Client::request_timeout`], and [`ClientError::Closed`] at once when the session is closed.
    ///
    /// After `Timeout` or `Closed`, the SMSC may still have accepted the
    /// message: submitting it again can deliver it twice.
    pub async fn submit(&self, sm: SubmitSm) -> Result<SubmitSmResp, ClientError> {
        self.check_tlvs(&sm.tlvs)?;
        match self.request_in_window(&Pdu::SubmitSm(sm)).await? {
            (Pdu::SubmitSmResp(r), CommandStatus::ESME_ROK) => Ok(r),
            (Pdu::SubmitSmResp(_) | Pdu::GenericNack(_), status) => {
                Err(ClientError::Rejected(status))
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Submit a message as a `data_sm` (§4.7) and wait for `data_sm_resp`.
    ///
    /// Same behaviour and same errors as [`Session::submit`], which suits most
    /// SMSCs better. The content of a `data_sm` is a TLV, so a session that does
    /// not support them refuses it: see [`Client::assume_smsc_version`].
    ///
    /// Set `registered_delivery` to 1 to ask for a receipt. It comes from
    /// [`Session::delivers`], whether the SMSC sends it as a `data_sm` or as a
    /// `deliver_sm`.
    ///
    /// ```no_run
    /// # use smppkit::client::{ClientError, Session};
    /// use smppkit::codec::DataSm;
    ///
    /// # async fn example(session: Session) -> Result<(), ClientError> {
    /// let message = DataSm {
    ///     registered_delivery: 1,
    ///     ..DataSm::new("12345", "33600000000", b"Hello")
    /// };
    /// let resp = session.submit_data(message).await?;
    /// println!("message_id: {}", resp.message_id);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn submit_data(&self, data: DataSm) -> Result<DataSmResp, ClientError> {
        self.check_tlvs(&data.tlvs)?;
        match self.request_in_window(&Pdu::DataSm(data)).await? {
            (Pdu::DataSmResp(r), CommandStatus::ESME_ROK) => Ok(r),
            (Pdu::DataSmResp(_) | Pdu::GenericNack(_), status) => {
                Err(ClientError::Rejected(status))
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Refuses the TLVs of a message if the session does not support them.
    fn check_tlvs(&self, tlvs: &[Tlv]) -> Result<(), ClientError> {
        match tlvs.first() {
            Some(tlv) if !self.version.supports_tlvs() => {
                Err(ClientError::TlvNotSupported { tag: tlv.tag })
            }
            _ => Ok(()),
        }
    }

    /// Sends a request once the window has room, and waits for its response.
    async fn request_in_window(&self, pdu: &Pdu) -> Result<Response, ClientError> {
        let _permit = self
            .inner
            .window
            .acquire()
            .await
            .map_err(|_| ClientError::Closed)?;
        self.inner.request(pdu).await
    }

    /// Return a [`DeliverReceiver`] for incoming `deliver_sm` and `data_sm`
    /// PDUs (receipts and mobile-originating messages).
    ///
    /// Can be called several times: all receivers share one queue, and each
    /// message goes to one of them.
    ///
    /// The session acknowledges a message once it is in that queue. The queue
    /// holds 64 messages: when it is full, the SMSC gets `ESME_RMSGQFUL`, so
    /// that it sends the message again later. An application that expects
    /// receipts or messages must therefore keep reading.
    pub fn delivers(&self) -> DeliverReceiver {
        self.deliver_rx.clone()
    }

    /// Send `unbind`, wait for `unbind_resp`, then shut down the session.
    ///
    /// An SMSC that closes the connection instead of answering is not an error.
    pub async fn unbind(self) -> Result<(), ClientError> {
        match self.inner.request(&Pdu::Unbind(HeaderOnlyBody)).await {
            Ok((Pdu::UnbindResp(_), CommandStatus::ESME_ROK)) | Err(ClientError::Closed) => Ok(()),
            Ok((Pdu::UnbindResp(_) | Pdu::GenericNack(_), status)) => {
                Err(ClientError::Rejected(status))
            }
            Ok(_) => Err(ClientError::UnexpectedResponse),
            Err(e) => Err(e),
        }
    }
}

// ── DeliverReceiver ───────────────────────────────────────────────────────────

/// Receiver for incoming `deliver_sm` and `data_sm` PDUs (delivery receipts, MO
/// messages).
///
/// Obtained from [`Session::delivers`]. Clones share the same queue.
#[derive(Clone)]
pub struct DeliverReceiver {
    rx: Arc<tokio::sync::Mutex<mpsc::Receiver<SubmitSm>>>,
}

impl DeliverReceiver {
    /// Wait for the next incoming `deliver_sm` or `data_sm`. Returns `None` when
    /// the session is closed and the queue is empty.
    ///
    /// A `data_sm` is converted to a [`SubmitSm`]. Read the text with
    /// [`SubmitSm::content`]: `short_message` is empty in that case.
    ///
    /// No message is lost if the returned future is dropped, for example in
    /// `tokio::select!`.
    ///
    /// Use [`SubmitSm::delivery_receipt`] to tell a receipt from an incoming
    /// message. A long message arrives in several parts: join them with a
    /// [`Reassembler`](crate::reassembly::Reassembler).
    pub async fn recv(&self) -> Option<SubmitSm> {
        self.rx.lock().await.recv().await
    }
}

// ── bind helper ───────────────────────────────────────────────────────────────

async fn bind<T: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static>(
    client: Client<T>,
    cmd: CommandId,
    system_id: &str,
    password: &str,
) -> Result<Session, ClientError> {
    let Client { stream, config } = client;
    let (mut reader, mut writer) = tokio::io::split(stream);

    // ── send bind request (sequence_number = 1) ───────────────────────────────
    let body = BindBody {
        system_id: system_id.to_owned(),
        password: password.to_owned(),
        system_type: config.system_type,
        interface_version: config.version.interface_version(),
        addr_ton: config.addr_ton,
        addr_npi: config.addr_npi,
        address_range: config.address_range,
    };
    let bind_pdu = match cmd {
        CommandId::BindTransceiver => Pdu::BindTransceiver(body),
        CommandId::BindTransmitter => Pdu::BindTransmitter(body),
        CommandId::BindReceiver => Pdu::BindReceiver(body),
        _ => unreachable!(),
    };
    let frame = encode_pdu(&bind_pdu, 1, CommandStatus::ESME_ROK, config.max_pdu_len)?;

    // ── exchange with the SMSC ────────────────────────────────────────────────
    let exchange = async {
        writer.write_all(&frame).await?;
        // A TLS or buffered stream may still hold the bytes.
        writer.flush().await?;
        match read_pdu(&mut reader, config.max_pdu_len).await? {
            Incoming::Pdu(pdu, _seq, status) => Ok((pdu, status)),
            Incoming::TooLong(header) => Err(ClientError::Decode(DecodeError::InvalidLength(
                header.command_length,
            ))),
        }
    };
    let (pdu, status) = time::timeout(config.bind_timeout, exchange)
        .await
        .map_err(|_| ClientError::Timeout)??;
    let resp = match (cmd, pdu) {
        (CommandId::BindTransmitter, Pdu::BindTransmitterResp(r))
        | (CommandId::BindReceiver, Pdu::BindReceiverResp(r))
        | (CommandId::BindTransceiver, Pdu::BindTransceiverResp(r)) => r,
        (_, Pdu::GenericNack(_)) => return Err(ClientError::BindFailed(status)),
        _ => return Err(ClientError::UnexpectedResponse),
    };
    if !status.is_ok() {
        return Err(ClientError::BindFailed(status));
    }

    // ── start background tasks ────────────────────────────────────────────────
    let (write_tx, write_rx) = mpsc::unbounded_channel();
    let (deliver_tx, deliver_rx) = mpsc::channel(DELIVER_QUEUE);

    let inner = Arc::new(Inner {
        link: Mutex::new(Link {
            write_tx: Some(write_tx),
            pending: HashMap::new(),
            next_seq: 2, // 1 was used for bind
        }),
        max_pdu_len: config.max_pdu_len,
        request_timeout: config.request_timeout,
        window: Semaphore::new(config.window.clamp(1, Semaphore::MAX_PERMITS)),
    });

    let writer = tokio::spawn(writer_loop(writer, write_rx, config.request_timeout));
    let task = tokio::spawn({
        let inner = Arc::clone(&inner);
        async move {
            // The first loop to end ends the session.
            tokio::select! {
                () = read_loop(reader, &inner, deliver_tx) => {}
                () = link_loop(&inner, config.enquire_link_interval) => {}
                _ = writer => {}
            }
            inner.close();
        }
    });

    Ok(Session {
        inner,
        version: config.version.min(
            resp.announced_version()
                .unwrap_or(config.assumed_smsc_version),
        ),
        deliver_rx: DeliverReceiver {
            rx: Arc::new(tokio::sync::Mutex::new(deliver_rx)),
        },
        task,
    })
}

// ── background tasks ──────────────────────────────────────────────────────────

/// Writes frames to the stream until the session closes, then closes the
/// stream. Ends early if the connection is broken or stuck.
async fn writer_loop<W: AsyncWriteExt + Unpin>(
    mut writer: W,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
    timeout: Duration,
) {
    while let Some(frame) = rx.recv().await {
        let write = async {
            writer.write_all(&frame).await?;
            writer.flush().await
        };
        match time::timeout(timeout, write).await {
            Ok(Ok(())) => {}
            _ => return,
        }
    }
    let _ = time::timeout(timeout, writer.shutdown()).await;
}

/// Reads PDUs from the stream and routes them. A response carries the
/// `sequence_number` of its request (§3.2).
async fn read_loop<R: AsyncReadExt + Unpin>(
    mut reader: R,
    inner: &Inner,
    deliver_tx: mpsc::Sender<SubmitSm>,
) {
    let ok = CommandStatus::ESME_ROK;
    while let Ok(incoming) = read_pdu(&mut reader, inner.max_pdu_len).await {
        let (pdu, seq, status) = match incoming {
            Incoming::Pdu(pdu, seq, status) => (pdu, seq, status),
            Incoming::TooLong(header) => {
                if !header.command_id.is_response() {
                    inner.respond(
                        &Pdu::GenericNack(HeaderOnlyBody),
                        header.sequence_number,
                        CommandStatus::ESME_RINVCMDLEN,
                    );
                }
                continue;
            }
        };
        match pdu {
            Pdu::DeliverSm(sm) => {
                let resp = DeliverSmResp {
                    message_id: String::new(),
                };
                inner.respond(&Pdu::DeliverSmResp(resp), seq, enqueue(&deliver_tx, sm));
            }
            Pdu::DataSm(data) => {
                let status = enqueue(&deliver_tx, data.into());
                inner.respond(&Pdu::DataSmResp(DataSmResp::default()), seq, status);
            }
            Pdu::EnquireLink(_) => inner.respond(&Pdu::EnquireLinkResp(HeaderOnlyBody), seq, ok),
            Pdu::Unbind(_) => {
                // SMSC-initiated unbind: reply and close.
                inner.respond(&Pdu::UnbindResp(HeaderOnlyBody), seq, ok);
                return;
            }
            Pdu::SubmitSmResp(_)
            | Pdu::UnbindResp(_)
            | Pdu::EnquireLinkResp(_)
            | Pdu::GenericNack(_)
            | Pdu::DeliverSmResp(_)
            | Pdu::DataSmResp(_)
            | Pdu::QuerySmResp(_)
            | Pdu::CancelSmResp(_)
            | Pdu::ReplaceSmResp(_)
            | Pdu::SubmitMultiResp(_)
            | Pdu::BindTransmitterResp(_)
            | Pdu::BindReceiverResp(_)
            | Pdu::BindTransceiverResp(_) => {
                // Wake the waiter, if it still waits.
                if let Some(tx) = inner.link().pending.remove(&seq) {
                    let _ = tx.send((pdu, status));
                }
            }
            // Response to a request this client never sends.
            Pdu::Unknown { header, .. } if header.command_id.is_response() => {}
            // These have no response (§4.1.7, §4.12).
            Pdu::Outbind(_) | Pdu::AlertNotification(_) => {}
            // Request that this client does not handle (§4.3).
            Pdu::Unknown { .. }
            | Pdu::SubmitSm(_)
            | Pdu::QuerySm(_)
            | Pdu::CancelSm(_)
            | Pdu::ReplaceSm(_)
            | Pdu::SubmitMulti(_)
            | Pdu::BindTransmitter(_)
            | Pdu::BindReceiver(_)
            | Pdu::BindTransceiver(_) => inner.respond(
                &Pdu::GenericNack(HeaderOnlyBody),
                seq,
                CommandStatus::ESME_RINVCMDID,
            ),
        }
    }
}

/// Hands a message to the application, and returns the status to answer.
///
/// A message is acknowledged only once the application can read it. Waiting for
/// room here would also block the responses to `submit`.
fn enqueue(deliver_tx: &mpsc::Sender<SubmitSm>, sm: SubmitSm) -> CommandStatus {
    match deliver_tx.try_send(sm) {
        Ok(()) => CommandStatus::ESME_ROK,
        Err(_) => CommandStatus::ESME_RMSGQFUL,
    }
}

/// Sends `enquire_link` at each interval to keep the connection alive (§4.11).
/// Ends when the SMSC does not answer: any response at all counts. Never ends
/// without an interval.
async fn link_loop(inner: &Inner, interval: Option<Duration>) {
    let Some(interval) = interval else {
        return std::future::pending().await;
    };
    loop {
        time::sleep(interval).await;
        if inner
            .request(&Pdu::EnquireLink(HeaderOnlyBody))
            .await
            .is_err()
        {
            return;
        }
    }
}

// ── framing helpers ───────────────────────────────────────────────────────────

/// What [`read_pdu`] found on the stream.
enum Incoming {
    /// A PDU, its `sequence_number` and its `command_status`.
    Pdu(Pdu, u32, CommandStatus),
    /// A PDU over the limit of the session. Its body was skipped.
    TooLong(Header),
}

async fn read_pdu<R: AsyncReadExt + Unpin>(
    reader: &mut R,
    max_pdu_len: u32,
) -> Result<Incoming, ClientError> {
    let mut hdr_buf = [0u8; HEADER_LEN];
    reader.read_exact(&mut hdr_buf).await?;
    let header = Header::decode(&hdr_buf).map_err(ClientError::Decode)?;
    let len = usize::try_from(header.command_length)
        .map_err(|_| ClientError::Decode(DecodeError::InvalidLength(header.command_length)))?;

    if header.command_length > max_pdu_len {
        skip(reader, len - HEADER_LEN).await?;
        return Ok(Incoming::TooLong(header));
    }

    let mut full = vec![0u8; len];
    full[..HEADER_LEN].copy_from_slice(&hdr_buf);
    reader.read_exact(&mut full[HEADER_LEN..]).await?;

    let (pdu, seq, status) = Pdu::decode(&full).map_err(ClientError::Decode)?;
    Ok(Incoming::Pdu(pdu, seq, status))
}

/// Reads `len` bytes and drops them, without holding them all in memory.
async fn skip<R: AsyncReadExt + Unpin>(reader: &mut R, mut len: usize) -> std::io::Result<()> {
    let mut chunk = [0u8; 512];
    while len > 0 {
        let n = len.min(chunk.len());
        reader.read_exact(&mut chunk[..n]).await?;
        len -= n;
    }
    Ok(())
}

fn encode_pdu(
    pdu: &Pdu,
    seq: u32,
    status: CommandStatus,
    max: u32,
) -> Result<Vec<u8>, ClientError> {
    let mut buf = Vec::new();
    pdu.encode(seq, status, &mut buf)
        .map_err(ClientError::Encode)?;
    let actual = buf.len();
    if u32::try_from(actual).is_ok_and(|n| n <= max) {
        Ok(buf)
    } else {
        Err(ClientError::Encode(EncodeError::PduTooLong { max, actual }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sequence_numbers_wrap() {
        assert_eq!(next_sequence(1), 2);
        assert_eq!(next_sequence(0x7FFF_FFFE), 0x7FFF_FFFF);
        assert_eq!(next_sequence(0x7FFF_FFFF), 1);
    }
}
