//! Async ESME client (§2.2–§2.4), enabled by the `client` feature.
//!
//! # Quick start
//!
//! ```no_run
//! use smppkit::client::Client;
//! use smppkit::codec::SubmitSm;
//!
//! # #[tokio::main] async fn main() -> Result<(), smppkit::client::ClientError> {
//! let mut session = Client::connect("127.0.0.1:2775")
//!     .await?
//!     .bind_transceiver("system", "secret")
//!     .await?;
//!
//! let mut delivers = session.delivers();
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

use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time;

use crate::codec::{
    BindBody, CommandId, CommandStatus, DecodeError, DeliverSmResp, EncodeError, HEADER_LEN,
    HeaderOnlyBody, MAX_PDU_LEN, Pdu, SmppVersion, SubmitSm, SubmitSmResp,
};

// ── constants ─────────────────────────────────────────────────────────────────

/// Maximum number of in-flight requests at once.
const DEFAULT_WINDOW: usize = 10;
/// How often to send `enquire_link` to keep the connection alive (§4.11).
const ENQUIRE_LINK_INTERVAL: Duration = Duration::from_secs(30);
/// Per-request timeout: submit, unbind, enquire_link.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

// ── error ─────────────────────────────────────────────────────────────────────

/// Errors returned by [`Client`] and [`Session`] operations.
#[derive(Debug)]
pub enum ClientError {
    /// TCP or I/O error.
    Io(std::io::Error),
    /// PDU encoding failed (bad field value).
    Encode(EncodeError),
    /// PDU decoding failed (malformed peer data).
    Decode(DecodeError),
    /// The SMSC rejected the bind with a non-OK `command_status`.
    BindFailed(CommandStatus),
    /// The SMSC rejected `submit_sm` with a non-OK `command_status`.
    Rejected(CommandStatus),
    /// No response received within the request timeout (30 s).
    Timeout,
    /// The connection was closed before a response arrived.
    Closed,
    /// The message has a TLV, but the session does not support them. Nothing
    /// was sent. See [`Session::version`].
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
            Self::BindFailed(s) => write!(f, "bind failed: command_status=0x{:08x}", s.0),
            Self::Rejected(s) => write!(f, "submit rejected: command_status=0x{:08x}", s.0),
            Self::Timeout => write!(f, "request timed out"),
            Self::Closed => write!(f, "connection closed"),
            Self::TlvNotSupported { tag } => write!(
                f,
                "TLV 0x{tag:04X} cannot be sent: the SMSC did not announce SMPP 3.4"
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

type PendingMap = Mutex<HashMap<u32, oneshot::Sender<(Pdu, CommandStatus)>>>;

struct Inner {
    /// Channel to the writer task; send an encoded frame to put it on the wire.
    write_tx: mpsc::UnboundedSender<Vec<u8>>,
    /// Correlates in-flight requests (by sequence number) to their waiters.
    pending: PendingMap,
    /// Monotonically-increasing sequence number counter.
    next_seq: AtomicU32,
    /// Limits the number of concurrent in-flight requests.
    window: Arc<Semaphore>,
}

// ── Client ────────────────────────────────────────────────────────────────────

/// Pre-bound SMPP connection. Call one of the `bind_*` methods to get a
/// [`Session`].
///
/// Generic over any `AsyncRead + AsyncWrite` stream so TLS (or in-process
/// pipes) work without extra wiring.
pub struct Client<T> {
    stream: T,
    version: SmppVersion,
}

impl Client<TcpStream> {
    /// Open a TCP connection to `addr`. Does not send any SMPP PDUs yet.
    pub async fn connect<A: tokio::net::ToSocketAddrs>(addr: A) -> Result<Self, ClientError> {
        Ok(Self::new(TcpStream::connect(addr).await?))
    }
}

impl<T: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static> Client<T> {
    /// Wrap an existing stream. Useful for testing with in-memory transports.
    pub fn new(stream: T) -> Self {
        Self {
            stream,
            version: SmppVersion::default(),
        }
    }

    /// Choose the SMPP version to announce in the bind request. Default:
    /// [`SmppVersion::V3_4`].
    ///
    /// Only needed for an SMSC that refuses 3.4 binds: a 3.3 SMSC that accepts
    /// them is detected from its response, see [`Session::version`].
    pub fn version(mut self, version: SmppVersion) -> Self {
        self.version = version;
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
        if !self.version.supports_transceiver() {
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
/// The session runs two background tasks:
/// - an **IO task** that reads PDUs, routes responses to their waiters, and
///   auto-replies to `deliver_sm`, `enquire_link`, and `unbind`.
/// - an **enquire_link task** that sends a keepalive every 30 seconds.
pub struct Session {
    inner: Arc<Inner>,
    version: SmppVersion,
    /// `Some` until [`Session::delivers`] is called.
    deliver_rx: Option<mpsc::Receiver<SubmitSm>>,
    _io_task: JoinHandle<()>,
    _link_task: JoinHandle<()>,
}

impl Session {
    /// SMPP version of this session: the lower of the one announced in the bind
    /// request and the one announced by the SMSC.
    ///
    /// An SMSC that does not send `sc_interface_version` is assumed not to
    /// support TLVs, so the session is [`SmppVersion::V3_3`] (§3.4). On such a
    /// session, [`Session::submit`] refuses messages with TLVs. TLVs received
    /// anyway do not cause an error: they stay readable in the message.
    pub fn version(&self) -> SmppVersion {
        self.version
    }

    /// Submit a message and wait for `submit_sm_resp`.
    ///
    /// At most 10 requests run concurrently; this call
    /// blocks until a slot is available. Returns an error if the SMSC rejects
    /// the message or the per-request timeout fires.
    pub async fn submit(&self, sm: SubmitSm) -> Result<SubmitSmResp, ClientError> {
        if let Some(tlv) = sm.tlvs.first() {
            if !self.version.supports_tlvs() {
                return Err(ClientError::TlvNotSupported { tag: tlv.tag });
            }
        }

        let permit = Arc::clone(&self.inner.window)
            .acquire_owned()
            .await
            .map_err(|_| ClientError::Closed)?;

        let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.inner.pending.lock().unwrap().insert(seq, tx);

        let mut buf = Vec::new();
        Pdu::SubmitSm(sm)
            .encode(seq, CommandStatus::ESME_ROK, &mut buf)
            .map_err(ClientError::Encode)?;
        self.inner
            .write_tx
            .send(buf)
            .map_err(|_| ClientError::Closed)?;

        let result = time::timeout(REQUEST_TIMEOUT, rx).await;
        drop(permit);

        match result {
            Ok(Ok((Pdu::SubmitSmResp(r), status))) => {
                if status.is_ok() {
                    Ok(r)
                } else {
                    Err(ClientError::Rejected(status))
                }
            }
            Ok(Ok(_)) => Err(ClientError::Closed),
            Ok(Err(_)) => Err(ClientError::Closed),
            Err(_) => {
                self.inner.pending.lock().unwrap().remove(&seq);
                Err(ClientError::Timeout)
            }
        }
    }

    /// Return a [`DeliverReceiver`] for incoming `deliver_sm` PDUs (receipts
    /// and mobile-originating messages). Can only be called once; panics on a
    /// second call.
    ///
    /// Auto-`deliver_sm_resp` is sent by the IO task before forwarding the PDU
    /// here, so the application never needs to reply manually.
    pub fn delivers(&mut self) -> DeliverReceiver {
        DeliverReceiver {
            rx: self
                .deliver_rx
                .take()
                .expect("Session::delivers() called more than once"),
        }
    }

    /// Send `unbind`, wait for `unbind_resp`, then shut down the session.
    pub async fn unbind(self) -> Result<(), ClientError> {
        let seq = self.inner.next_seq.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        self.inner.pending.lock().unwrap().insert(seq, tx);

        let mut buf = Vec::new();
        Pdu::Unbind(HeaderOnlyBody)
            .encode(seq, CommandStatus::ESME_ROK, &mut buf)
            .map_err(ClientError::Encode)?;
        self.inner
            .write_tx
            .send(buf)
            .map_err(|_| ClientError::Closed)?;

        let _ = time::timeout(REQUEST_TIMEOUT, rx).await;
        self._io_task.abort();
        self._link_task.abort();
        Ok(())
    }
}

// ── DeliverReceiver ───────────────────────────────────────────────────────────

/// Receiver for incoming `deliver_sm` PDUs (delivery receipts, MO messages).
///
/// Obtained from [`Session::delivers`]. Returns `None` when the session closes.
pub struct DeliverReceiver {
    rx: mpsc::Receiver<SubmitSm>,
}

impl DeliverReceiver {
    /// Wait for the next incoming `deliver_sm`. Returns `None` when the
    /// session is closed.
    ///
    /// Use [`SubmitSm::delivery_receipt`] to tell a receipt from an incoming
    /// message.
    pub async fn recv(&mut self) -> Option<SubmitSm> {
        self.rx.recv().await
    }
}

// ── bind helper ───────────────────────────────────────────────────────────────

async fn bind<T: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static>(
    client: Client<T>,
    cmd: CommandId,
    system_id: &str,
    password: &str,
) -> Result<Session, ClientError> {
    let (mut reader, mut writer) = tokio::io::split(client.stream);

    // ── send bind request (sequence_number = 1) ───────────────────────────────
    let body = BindBody {
        system_id: system_id.to_owned(),
        password: password.to_owned(),
        system_type: String::new(),
        interface_version: client.version.interface_version(),
        addr_ton: 0,
        addr_npi: 0,
        address_range: String::new(),
    };
    let bind_pdu = match cmd {
        CommandId::BindTransceiver => Pdu::BindTransceiver(body),
        CommandId::BindTransmitter => Pdu::BindTransmitter(body),
        CommandId::BindReceiver => Pdu::BindReceiver(body),
        _ => unreachable!(),
    };
    let mut buf = Vec::new();
    bind_pdu
        .encode(1, CommandStatus::ESME_ROK, &mut buf)
        .map_err(ClientError::Encode)?;
    writer.write_all(&buf).await?;

    // ── read bind response ────────────────────────────────────────────────────
    let (pdu, _seq, status) = read_pdu(&mut reader).await?;
    if !status.is_ok() {
        return Err(ClientError::BindFailed(status));
    }
    let smsc_version = match &pdu {
        Pdu::BindTransmitterResp(r) | Pdu::BindReceiverResp(r) | Pdu::BindTransceiverResp(r) => {
            r.version()
        }
        _ => SmppVersion::V3_3,
    };

    // ── start background tasks ────────────────────────────────────────────────
    let (write_tx, write_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (deliver_tx, deliver_rx) = mpsc::channel::<SubmitSm>(64);

    let inner = Arc::new(Inner {
        write_tx,
        // sequence counter starts at 2 (1 was used for bind)
        next_seq: AtomicU32::new(2),
        pending: Mutex::new(HashMap::new()),
        window: Arc::new(Semaphore::new(DEFAULT_WINDOW)),
    });

    let io_task = tokio::spawn(io_loop(reader, Arc::clone(&inner), deliver_tx));
    let link_task = tokio::spawn(link_loop(Arc::clone(&inner)));
    tokio::spawn(writer_loop(writer, write_rx));

    Ok(Session {
        inner,
        version: client.version.min(smsc_version),
        deliver_rx: Some(deliver_rx),
        _io_task: io_task,
        _link_task: link_task,
    })
}

// ── background tasks ──────────────────────────────────────────────────────────

/// Writer task: drains the channel and writes frames to the TCP stream.
async fn writer_loop<W: AsyncWriteExt + Unpin>(
    mut writer: W,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
) {
    while let Some(frame) = rx.recv().await {
        if writer.write_all(&frame).await.is_err() {
            break;
        }
    }
}

/// IO task: reads PDUs from the stream and routes them.
async fn io_loop<R: AsyncReadExt + Unpin>(
    mut reader: R,
    inner: Arc<Inner>,
    deliver_tx: mpsc::Sender<SubmitSm>,
) {
    loop {
        let (pdu, seq, status) = match read_pdu(&mut reader).await {
            Ok(x) => x,
            Err(_) => break,
        };
        match pdu {
            Pdu::DeliverSm(ref sm) => {
                // Auto-reply with deliver_sm_resp before forwarding.
                let resp_seq = inner.next_seq.fetch_add(1, Ordering::Relaxed);
                if let Ok(frame) = encode_pdu(
                    &Pdu::DeliverSmResp(DeliverSmResp {
                        message_id: String::new(),
                    }),
                    resp_seq,
                    CommandStatus::ESME_ROK,
                ) {
                    let _ = inner.write_tx.send(frame);
                }
                // Forward; ignore error when receiver is dropped.
                let _ = deliver_tx.try_send(sm.clone());
            }
            Pdu::EnquireLink(_) => {
                let resp_seq = inner.next_seq.fetch_add(1, Ordering::Relaxed);
                if let Ok(frame) = encode_pdu(
                    &Pdu::EnquireLinkResp(HeaderOnlyBody),
                    resp_seq,
                    CommandStatus::ESME_ROK,
                ) {
                    let _ = inner.write_tx.send(frame);
                }
            }
            Pdu::Unbind(_) => {
                // SMSC-initiated unbind: reply and close.
                let resp_seq = inner.next_seq.fetch_add(1, Ordering::Relaxed);
                if let Ok(frame) = encode_pdu(
                    &Pdu::UnbindResp(HeaderOnlyBody),
                    resp_seq,
                    CommandStatus::ESME_ROK,
                ) {
                    let _ = inner.write_tx.send(frame);
                }
                break;
            }
            Pdu::Unknown { .. } => {
                // Unknown request: send generic_nack with ESME_RINVCMDID (§4.3).
                let resp_seq = inner.next_seq.fetch_add(1, Ordering::Relaxed);
                if let Ok(frame) = encode_pdu(
                    &Pdu::GenericNack(HeaderOnlyBody),
                    resp_seq,
                    CommandStatus::ESME_RINVCMDID,
                ) {
                    let _ = inner.write_tx.send(frame);
                }
            }
            other => {
                // Response PDU: wake the waiter.
                if let Some(tx) = inner.pending.lock().unwrap().remove(&seq) {
                    let _ = tx.send((other, status));
                }
            }
        }
    }
    // Drop all pending waiters so they see `Closed`.
    inner.pending.lock().unwrap().clear();
}

/// Enquire-link task: pings the SMSC every 30 s to keep the connection alive.
async fn link_loop(inner: Arc<Inner>) {
    let mut interval = time::interval(ENQUIRE_LINK_INTERVAL);
    // Skip missed ticks (e.g. after a slow submit).
    interval.set_missed_tick_behavior(time::MissedTickBehavior::Skip);
    // Skip the initial immediate tick.
    interval.tick().await;
    loop {
        interval.tick().await;

        let seq = inner.next_seq.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        inner.pending.lock().unwrap().insert(seq, tx);

        let frame = match encode_pdu(
            &Pdu::EnquireLink(HeaderOnlyBody),
            seq,
            CommandStatus::ESME_ROK,
        ) {
            Ok(f) => f,
            Err(_) => break,
        };
        if inner.write_tx.send(frame).is_err() {
            break;
        }

        match time::timeout(REQUEST_TIMEOUT, rx).await {
            Ok(Ok(_)) => {}
            _ => {
                inner.pending.lock().unwrap().remove(&seq);
                break;
            }
        }
    }
}

// ── framing helpers ───────────────────────────────────────────────────────────

async fn read_pdu<R: AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<(Pdu, u32, CommandStatus), ClientError> {
    let mut hdr_buf = [0u8; HEADER_LEN];
    reader.read_exact(&mut hdr_buf).await?;

    let command_length = u32::from_be_bytes([hdr_buf[0], hdr_buf[1], hdr_buf[2], hdr_buf[3]]);
    let len = usize::try_from(command_length)
        .ok()
        .filter(|&n| n >= HEADER_LEN && n <= MAX_PDU_LEN as usize)
        .ok_or(ClientError::Decode(
            crate::codec::DecodeError::InvalidLength(command_length),
        ))?;

    let mut full = vec![0u8; len];
    full[..HEADER_LEN].copy_from_slice(&hdr_buf);
    reader.read_exact(&mut full[HEADER_LEN..]).await?;

    Pdu::decode(&full).map_err(ClientError::Decode)
}

fn encode_pdu(pdu: &Pdu, seq: u32, status: CommandStatus) -> Result<Vec<u8>, ClientError> {
    let mut buf = Vec::new();
    pdu.encode(seq, status, &mut buf)
        .map_err(ClientError::Encode)?;
    Ok(buf)
}
