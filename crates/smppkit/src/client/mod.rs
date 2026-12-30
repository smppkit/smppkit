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
//! use smppkit::codec::{RegisteredDelivery, SubmitSm};
//!
//! # #[tokio::main] async fn main() -> Result<(), smppkit::client::ClientError> {
//! let session = Client::connect("127.0.0.1:2775")
//!     .await?
//!     .bind_transceiver("system", "secret")
//!     .await?;
//!
//! let delivers = session.delivers();
//!
//! let message = SubmitSm::new("12345", "447700900000", b"Hello")
//!     .registered_delivery(RegisteredDelivery::RECEIPT);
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
//!
//! # Reconnection
//!
//! A session from [`Client::connect`] ends with its connection. For one that
//! connects and binds again by itself, use [`Client::reconnecting`].
//!
//! The session never sends a message a second time: only the application knows
//! whether a duplicate SMS is worse than a lost one. The error says what
//! happened to the message:
//!
//! | Error | Has the SMSC accepted the message? |
//! |---|---|
//! | [`NotConnected`](ClientError::NotConnected) | No, nothing was sent. |
//! | [`Rejected`](ClientError::Rejected) | No. After `ESME_RTHROTTLED`, send it again: the session waits first, see [`Client::throttle_pause`]. |
//! | [`Closed`](ClientError::Closed), [`Timeout`](ClientError::Timeout) | Maybe. Sending it again can deliver it twice. |
//!
//! ```no_run
//! use smppkit::client::{Client, ClientError, Session};
//! use smppkit::codec::{CommandStatus, SubmitSm};
//!
//! /// Returns the `message_id`.
//! async fn send(session: &Session, message: SubmitSm) -> Result<String, ClientError> {
//!     loop {
//!         match session.submit(message.clone()).await {
//!             Ok(resp) => return Ok(resp.message_id),
//!             Err(ClientError::NotConnected) => session.wait_connected().await?,
//!             Err(ClientError::Rejected(CommandStatus::ESME_RTHROTTLED)) => {}
//!             Err(e) => return Err(e),
//!         }
//!     }
//! }
//!
//! # #[tokio::main] async fn main() -> Result<(), ClientError> {
//! let session = Client::reconnecting(|| Client::connect("smsc.example.com:2775"))
//!     .await?
//!     .messages_per_second(50)
//!     .bind_transceiver("system", "secret")
//!     .await?;
//! send(&session, SubmitSm::new("12345", "447700900000", b"Hello")).await?;
//! # Ok(())
//! # }
//! ```

mod pace;
mod state;
#[cfg(feature = "tls")]
mod tls;

pub use state::{ConnectionState, StateReceiver};
#[cfg(feature = "tls")]
pub use tls::{TlsConfig, TlsError};

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf, WriteHalf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{self, Instant};

use self::pace::Pacer;
use self::state::Backoff;

use crate::codec::{
    BindBody, BroadcastSm, BroadcastSmResp, CancelBroadcastSm, CancelSm, CommandId, CommandStatus,
    DEFAULT_MAX_PDU_LEN, DataSm, DataSmResp, DecodeError, DeliverSmResp, DisplayTag, EncodeError,
    HeaderOnlyBody, MAX_PDU_LEN, Pdu, QueryBroadcastSm, QueryBroadcastSmResp, QuerySm, QuerySmResp,
    ReplaceSm, SmppVersion, SubmitMulti, SubmitMultiResp, SubmitSm, SubmitSmResp,
};
use crate::session::{
    Incoming, Link, LinkSettings, RequestError, Response, WriteQueue, encode_pdu, read_pdu,
};

// ── constants ─────────────────────────────────────────────────────────────────

/// How many `deliver_sm` and `data_sm` wait for the application before the client
/// tells the SMSC to retry later.
const DELIVER_QUEUE: usize = 64;

// ── error ─────────────────────────────────────────────────────────────────────

/// Errors returned by [`Client`] and [`Session`] operations.
#[derive(Debug)]
#[non_exhaustive]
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
    /// The connection was closed before a response arrived. The SMSC may have
    /// accepted the message. Without [`Client::reconnecting`], also a request on
    /// a session that is already closed.
    Closed,
    /// The session is reconnecting, see [`Client::reconnecting`]. Nothing was
    /// sent: submit the message again after [`Session::wait_connected`].
    NotConnected,
    /// The message has a TLV that the session does not support: any of them in 3.3,
    /// those of SMPP 5.0 in 3.4. Nothing was sent. See [`Session::version`] and
    /// [`Client::assume_smsc_version`].
    TlvNotSupported {
        /// Tag of the first TLV that is not supported.
        tag: u16,
    },
    /// `bind_transceiver` does not exist in SMPP 3.3. Use one transmitter and
    /// one receiver session.
    TransceiverNotSupported,
    /// The broadcast requests need an SMPP 5.0 session, see [`Client::version`].
    /// Nothing was sent.
    BroadcastNotSupported,
    /// The [`ReplaceSm`] has a TLV, such as `message_payload`: this needs an SMPP 5.0
    /// session, see [`Client::version`]. Nothing was sent.
    ReplaceTlvNotSupported,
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
            Self::NotConnected => write!(f, "not connected, nothing was sent"),
            Self::TlvNotSupported { tag } => write!(
                f,
                "TLV {} cannot be sent: the session is not in SMPP {} or later",
                DisplayTag(*tag),
                SmppVersion::required_by(*tag)
            ),
            Self::TransceiverNotSupported => {
                write!(f, "bind_transceiver does not exist in SMPP 3.3")
            }
            Self::BroadcastNotSupported => {
                write!(f, "a broadcast needs a session in SMPP 5.0")
            }
            Self::ReplaceTlvNotSupported => {
                write!(f, "a TLV in replace_sm needs a session in SMPP 5.0")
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

// ── settings ──────────────────────────────────────────────────────────────────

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
    messages_per_second: Option<u32>,
    throttle_pause: Duration,
    /// Shortest and longest delay before a reconnection.
    reconnect_delay: (Duration, Duration),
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
            messages_per_second: None,
            throttle_pause: Duration::from_secs(1),
            reconnect_delay: (Duration::from_secs(1), Duration::from_secs(60)),
        }
    }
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
    connector: Option<Connector<T>>,
}

/// Opens a new connection, see [`Client::reconnecting`].
type Connector<T> = Box<dyn FnMut() -> Connecting<T> + Send>;
type Connecting<T> = Pin<Box<dyn Future<Output = Result<Client<T>, ClientError>> + Send>>;

impl Client<TcpStream> {
    /// Open a TCP connection to `addr`. Does not send any SMPP PDUs yet.
    ///
    /// `addr` is a host name, an IPv4 or an IPv6 address, with a port:
    /// `smsc.example.com:2775`, `192.0.2.1:2775` or `[2001:db8::1]:2775`.
    ///
    /// The session ends with the connection. To reconnect automatically, see
    /// [`Client::reconnecting`].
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
            connector: None,
        }
    }

    /// Open a connection with `connect`, and call it again each time the
    /// connection is lost, to connect and bind again.
    ///
    /// ```no_run
    /// # use smppkit::client::{Client, ClientError};
    /// # async fn example() -> Result<(), ClientError> {
    /// let session = Client::reconnecting(|| Client::connect("smsc.example.com:2775"))
    ///     .await?
    ///     .window(50)
    ///     .bind_transceiver("esme", "secret")
    ///     .await?;
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// `connect` can open any kind of connection, for example over TLS with
    /// `Client::connect_tls`, or change its address to try another SMSC. The
    /// settings of the first connection are used for all of them.
    ///
    /// Only a lost connection is retried, whether it broke or the SMSC sent
    /// `unbind`. If the first connection or the first bind fails, the error is
    /// returned at once. Later, the session tries again until it succeeds or is
    /// dropped, whatever the error: an SMSC may well refuse a bind for a while
    /// because it has not noticed that the previous connection is dead. See
    /// [`Session::state`] for the last error, and [`Client::reconnect_delay`].
    ///
    /// Requests in flight when the connection is lost return
    /// [`ClientError::Closed`]: they are **not** sent again, see the
    /// [module documentation](self#reconnection). Requests made while the session
    /// reconnects return [`ClientError::NotConnected`]. The receivers from
    /// [`Session::delivers`] keep working on the new connection.
    pub async fn reconnecting<F, Fut>(mut connect: F) -> Result<Self, ClientError>
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: Future<Output = Result<Self, ClientError>> + Send + 'static,
    {
        let mut client = connect().await?;
        client.connector = Some(Box::new(move || Box::pin(connect())));
        Ok(client)
    }

    /// Set the delay before a reconnection, with [`Client::reconnecting`].
    /// Default: from 1 to 60 seconds.
    ///
    /// The first attempt comes `min` after the connection is lost. The delay
    /// doubles after each failure, up to `max`. It starts again from `min` once a
    /// session has lasted for `max`. Each delay is shortened at random, by up to
    /// a half, so that all the clients of an SMSC do not come back together.
    pub fn reconnect_delay(mut self, min: Duration, max: Duration) -> Self {
        self.config.reconnect_delay = (min, max);
        self
    }

    /// Limit how many messages [`Session::submit`], [`Session::submit_data`] and the
    /// broadcast requests send per second, together. [`Session::query`],
    /// [`Session::cancel`] and [`Session::replace`] count too, and
    /// [`Session::submit_multi`] counts once per destination. Default: no limit. 0 counts
    /// as 1.
    ///
    /// Messages are spread evenly: with 50, one every 20 ms, and never a burst.
    /// Those above the limit wait for their turn. The limit is for this session
    /// alone: an SMSC often counts all the sessions of an account together, so
    /// divide its limit between them.
    pub fn messages_per_second(mut self, rate: u32) -> Self {
        self.config.messages_per_second = Some(rate);
        self
    }

    /// Set how long to stop sending messages after the SMSC refuses one with
    /// `ESME_RTHROTTLED`. Default: 1 second. [`Duration::ZERO`] to never stop.
    ///
    /// The refused message returns [`ClientError::Rejected`] and is not sent
    /// again. The next ones wait for the end of the pause.
    ///
    /// In SMPP 5.0, the SMSC can also give its load, see
    /// [`Session::congestion_state`]. Above 90, each response makes the next
    /// messages wait too: a tenth of this pause at 91, up to the whole pause at 100.
    pub fn throttle_pause(mut self, pause: Duration) -> Self {
        self.config.throttle_pause = pause;
        self
    }

    /// Choose the SMPP version to announce in the bind request. Default:
    /// [`SmppVersion::V3_4`].
    ///
    /// Set [`SmppVersion::V5_0`] to use the features of SMPP 5.0: an older SMSC that
    /// accepts the bind gives a 3.4 or 3.3 session, see [`Session::version`].
    /// [`SmppVersion::V3_3`] is only needed for an SMSC that refuses 3.4 binds.
    pub fn version(mut self, version: SmppVersion) -> Self {
        self.config.version = version;
        self
    }

    /// Set the SMPP version to assume when the SMSC does not announce one in its
    /// bind response. Default: [`SmppVersion::V3_3`], as the spec asks (§3.4),
    /// so TLVs are refused.
    ///
    /// Some SMSCs do not announce their version. If yours accepts TLVs, set
    /// [`SmppVersion::V3_4`] to send them, or [`SmppVersion::V5_0`]. A version that
    /// the SMSC announces always wins over this setting.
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

    /// Set how many requests, such as [`Session::submit`], can wait for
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

    /// Set how long to wait for the response to any request after the bind. Default: 30
    /// seconds.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.config.request_timeout = timeout;
        self
    }

    /// Set how long to wait for the response to the bind. Default: 30 seconds.
    /// When a session reconnects, this includes the time to open the connection.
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
///
/// With [`Client::reconnecting`], the session connects again instead of closing,
/// until this value is dropped.
pub struct Session {
    shared: Arc<Shared>,
    deliver_rx: DeliverReceiver,
    task: JoinHandle<()>,
}

/// What a session shares with its background task.
struct Shared {
    /// The current connection, or the last one while there is none.
    link: Mutex<Arc<Link>>,
    state: watch::Sender<ConnectionState>,
    pacer: Pacer,
    /// Last `congestion_state` of the SMSC on this connection.
    congestion: Mutex<Option<u8>>,
    /// Whether the session reconnects.
    reconnects: bool,
    /// The application is ending the session: do not reconnect.
    unbinding: AtomicBool,
}

impl Shared {
    fn link(&self) -> Arc<Link> {
        Arc::clone(&self.link.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn set_link(&self, link: Arc<Link>) {
        *self.link.lock().unwrap_or_else(PoisonError::into_inner) = link;
    }

    /// [`ConnectionState::Closed`] is final.
    fn set_state(&self, new: ConnectionState) {
        self.state.send_if_modified(|state| {
            let open = !matches!(state, ConnectionState::Closed);
            if open {
                *state = new;
            }
            open
        });
    }

    fn set_congestion(&self, state: Option<u8>) {
        *self
            .congestion
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = state;
    }

    fn error(&self, error: RequestError) -> ClientError {
        match error {
            RequestError::Encode(e) => ClientError::Encode(e),
            RequestError::Timeout => ClientError::Timeout,
            RequestError::NotSent if self.reconnects => ClientError::NotConnected,
            RequestError::Closed | RequestError::NotSent => ClientError::Closed,
            RequestError::TlvNotSupported { tag } => ClientError::TlvNotSupported { tag },
        }
    }

    /// Sends a message when the window and the rate limit allow it.
    async fn send_message(&self, pdu: &Pdu) -> Result<Response, ClientError> {
        let link = self.link();
        // On this link: the next connection can be in another version.
        if pdu.command_id().is_broadcast_request() && !link.version().supports_broadcast() {
            return Err(ClientError::BroadcastNotSupported);
        }
        // `replace_sm` has no TLV at all before 5.0 (SMPP 5.0 §4.5.3.3).
        if matches!(pdu, Pdu::ReplaceSm(r) if !r.tlvs.is_empty())
            && link.version() < SmppVersion::V5_0
        {
            return Err(ClientError::ReplaceTlvNotSupported);
        }
        self.send_on(&link, pdu).await.map_err(|e| self.error(e))
    }

    async fn send_on(&self, link: &Link, pdu: &Pdu) -> Result<Response, RequestError> {
        if let Pdu::SubmitSm(SubmitSm { tlvs, .. })
        | Pdu::DataSm(DataSm { tlvs, .. })
        | Pdu::SubmitMulti(SubmitMulti { tlvs, .. }) = pdu
        {
            link.check_tlvs(tlvs)?;
        }
        let messages = match pdu {
            // Too many of them: refused by the encoder, before anything is sent.
            Pdu::SubmitMulti(m) => u8::try_from(m.destinations.len()).map_or(1, u32::from),
            _ => 1,
        };
        // The window first: a message that waits for it must not leave late, right
        // behind the next one.
        let _place = link.enter_window().await?;
        tokio::select! {
            biased;
            () = link.closed() => return Err(RequestError::NotSent),
            () = self.pacer.wait(messages) => {}
        }
        let response = link.request(pdu).await?;
        if response.1 == CommandStatus::ESME_RTHROTTLED {
            self.pacer.throttled();
        }
        if link.version() >= SmppVersion::V5_0 {
            if let Some(state) = response.0.congestion_state() {
                self.set_congestion(Some(state));
                self.pacer.congestion(state);
            }
        }
        Ok(response)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.shared.set_state(ConnectionState::Closed);
        self.shared.link().close();
        self.task.abort();
    }
}

impl Session {
    /// SMPP version of the current connection, or of the last one: the lower of the
    /// one announced in the bind request and the one announced by the SMSC.
    ///
    /// An SMSC that does not send `sc_interface_version` is assumed not to
    /// support TLVs, so the session is [`SmppVersion::V3_3`] (§3.4), unless
    /// [`Client::assume_smsc_version`] says otherwise. On a 3.3 session,
    /// [`Session::submit`] and [`Session::submit_data`] refuse messages with
    /// TLVs, and on a 3.4 session, those with a TLV of SMPP 5.0. TLVs received
    /// anyway do not cause an error: they stay readable in the message.
    pub fn version(&self) -> SmppVersion {
        self.shared.link().version()
    }

    /// State of the connection now. See [`Session::states`] to follow it.
    pub fn state(&self) -> ConnectionState {
        self.shared.state.borrow().clone()
    }

    /// Follow the state of the connection, for example to log it or to raise an
    /// alarm.
    ///
    /// ```no_run
    /// # use smppkit::client::{ConnectionState, Session};
    /// # fn example(session: &Session) {
    /// let mut states = session.states();
    /// tokio::spawn(async move {
    ///     while let Some(state) = states.recv().await {
    ///         match state {
    ///             ConnectionState::Reconnecting { last_error: Some(e), .. } => {
    ///                 eprintln!("still disconnected: {e}");
    ///             }
    ///             state => eprintln!("{state:?}"),
    ///         }
    ///     }
    /// });
    /// # }
    /// ```
    pub fn states(&self) -> StateReceiver {
        StateReceiver::new(self.shared.state.subscribe())
    }

    /// Wait until the session is connected. Returns at once if it already is, and
    /// [`ClientError::Closed`] if it is closed for good.
    pub async fn wait_connected(&self) -> Result<(), ClientError> {
        let mut states = self.shared.state.subscribe();
        let state = states
            .wait_for(|state| !matches!(state, ConnectionState::Reconnecting { .. }))
            .await;
        match state.as_deref() {
            Ok(ConnectionState::Connected) => Ok(()),
            _ => Err(ClientError::Closed),
        }
    }

    /// Submit a message and wait for `submit_sm_resp`.
    ///
    /// The number of concurrent requests is limited by [`Client::window`]; this
    /// call waits until a slot is available. Returns [`ClientError::Rejected`] if
    /// the SMSC refuses the message, [`ClientError::Timeout`] if it does not
    /// answer within [`Client::request_timeout`], and [`ClientError::Closed`] at once when the session is closed.
    ///
    /// It also waits for its turn with [`Client::messages_per_second`], and after
    /// an `ESME_RTHROTTLED`, see [`Client::throttle_pause`]. While the session
    /// reconnects, it returns [`ClientError::NotConnected`] at once.
    ///
    /// After `Timeout` or `Closed`, the SMSC may still have accepted the
    /// message: submitting it again can deliver it twice.
    pub async fn submit(&self, sm: SubmitSm) -> Result<SubmitSmResp, ClientError> {
        match self.send_message(Pdu::SubmitSm(sm)).await? {
            (Pdu::SubmitSmResp(r), CommandStatus::ESME_ROK) => Ok(r),
            (Pdu::SubmitSmResp(_) | Pdu::GenericNack(_), status) => {
                Err(ClientError::Rejected(status))
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    async fn send_message(&self, pdu: Pdu) -> Result<Response, ClientError> {
        self.shared.send_message(&pdu).await
    }

    /// Submit a message as a `data_sm` (§4.7) and wait for `data_sm_resp`.
    ///
    /// Same behaviour and same errors as [`Session::submit`], which suits most
    /// SMSCs better. The content of a `data_sm` is a TLV, so a session that does
    /// not support them refuses it: see [`Client::assume_smsc_version`].
    ///
    /// Set `registered_delivery` to ask for a receipt. It comes from
    /// [`Session::delivers`], whether the SMSC sends it as a `data_sm` or as a
    /// `deliver_sm`.
    ///
    /// ```no_run
    /// # use smppkit::client::{ClientError, Session};
    /// use smppkit::codec::{DataSm, RegisteredDelivery};
    ///
    /// # async fn example(session: Session) -> Result<(), ClientError> {
    /// let message = DataSm {
    ///     registered_delivery: RegisteredDelivery::RECEIPT,
    ///     ..DataSm::new("12345", "33600000000", b"Hello")
    /// };
    /// let resp = session.submit_data(message).await?;
    /// println!("message_id: {}", resp.message_id);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn submit_data(&self, data: DataSm) -> Result<DataSmResp, ClientError> {
        match self.send_message(Pdu::DataSm(data)).await? {
            (Pdu::DataSmResp(r), CommandStatus::ESME_ROK) => Ok(r),
            (Pdu::DataSmResp(_) | Pdu::GenericNack(_), status) => {
                Err(ClientError::Rejected(status))
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Submit one message for several destinations (`submit_multi`, §4.5) and wait for
    /// the response.
    ///
    /// **`Ok` does not mean that every destination was accepted**: check
    /// [`SubmitMultiResp::unsuccessful`]. The others share one `message_id`.
    ///
    /// Same behaviour and same errors as [`Session::submit`]. It takes one place in the
    /// window, but counts once per destination in [`Client::messages_per_second`]. Many
    /// operators refuse this request: [`Session::submit`] works everywhere.
    ///
    /// The response can be longer than the request. With more than 148 destinations, raise
    /// [`Client::max_pdu_len`], or a response that refuses them all may be lost.
    ///
    /// ```no_run
    /// # use smppkit::client::{ClientError, Session};
    /// use smppkit::codec::{SubmitMulti, SubmitSm};
    ///
    /// # async fn example(session: Session) -> Result<(), ClientError> {
    /// let message = SubmitSm::new("12345", "", b"Hello").dest_ton_npi(1, 1);
    /// let multi = SubmitMulti::from_message(message, ["33600000000", "33600000001"]);
    /// let resp = session.submit_multi(multi).await?;
    /// for refused in &resp.unsuccessful {
    ///     eprintln!("{}: {}", refused.destination_addr, refused.error_status_code);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn submit_multi(&self, message: SubmitMulti) -> Result<SubmitMultiResp, ClientError> {
        match self.send_message(Pdu::SubmitMulti(message)).await? {
            (Pdu::SubmitMultiResp(r), CommandStatus::ESME_ROK) => Ok(r),
            (Pdu::SubmitMultiResp(_) | Pdu::GenericNack(_), status) => {
                Err(ClientError::Rejected(status))
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Ask for the state of a message (`query_sm`, §4.8). See [`QuerySmResp::state`].
    ///
    /// Same behaviour and same errors as [`Session::submit`]. Many operators refuse this
    /// request: prefer receipts, see [`Session::delivers`].
    ///
    /// ```no_run
    /// # use smppkit::client::{ClientError, Session};
    /// use smppkit::codec::{CancelSm, QuerySm, ReplaceSm, SubmitSm};
    /// use smppkit::receipt::MessageState;
    ///
    /// # async fn example(session: Session) -> Result<(), ClientError> {
    /// let message = SubmitSm::new("12345", "33600000000", b"See you at 8");
    /// let id = session.submit(message.clone()).await?.message_id;
    ///
    /// let status = session.query(QuerySm::for_message(&id, &message)).await?;
    /// if status.state() == MessageState::Enroute {
    ///     // Not delivered yet: change its text, or cancel it.
    ///     session.replace(ReplaceSm::for_message(&id, &message, b"See you at 9")).await?;
    ///     session.cancel(CancelSm::for_message(&id, &message)).await?;
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn query(&self, query: QuerySm) -> Result<QuerySmResp, ClientError> {
        match self.send_message(Pdu::QuerySm(query)).await? {
            (Pdu::QuerySmResp(r), CommandStatus::ESME_ROK) => Ok(r),
            (Pdu::QuerySmResp(_) | Pdu::GenericNack(_), status) => {
                Err(ClientError::Rejected(status))
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Cancel a message that is not delivered yet (`cancel_sm`, §4.9), or a group of
    /// them, see [`CancelSm`].
    ///
    /// Same behaviour and same errors as [`Session::submit`]. An SMSC usually answers
    /// `ESME_RCANCELFAIL` when it is too late.
    pub async fn cancel(&self, cancel: CancelSm) -> Result<(), ClientError> {
        match self.send_message(Pdu::CancelSm(cancel)).await? {
            (Pdu::CancelSmResp(_), CommandStatus::ESME_ROK) => Ok(()),
            (Pdu::CancelSmResp(_) | Pdu::GenericNack(_), status) => {
                Err(ClientError::Rejected(status))
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Replace the text of a message that is not delivered yet (`replace_sm`, §4.10).
    /// The message keeps its `message_id`.
    ///
    /// Same behaviour and same errors as [`Session::submit`]. An SMSC usually answers
    /// `ESME_RREPLACEFAIL` when it is too late. A text in a `message_payload` TLV needs an
    /// SMPP 5.0 session: otherwise, returns [`ClientError::ReplaceTlvNotSupported`].
    pub async fn replace(&self, replace: ReplaceSm) -> Result<(), ClientError> {
        match self.send_message(Pdu::ReplaceSm(replace)).await? {
            (Pdu::ReplaceSmResp(_), CommandStatus::ESME_ROK) => Ok(()),
            (Pdu::ReplaceSmResp(_) | Pdu::GenericNack(_), status) => {
                Err(ClientError::Rejected(status))
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Send a message to all the phones of an area (`broadcast_sm`, SMPP 5.0
    /// §4.4.1) and wait for the response.
    ///
    /// Same behaviour and same errors as [`Session::submit`]. Needs an SMPP 5.0
    /// session: otherwise, returns [`ClientError::BroadcastNotSupported`].
    ///
    /// ```no_run
    /// use smppkit::client::{Client, ClientError};
    /// use smppkit::codec::{
    ///     BroadcastArea, BroadcastContentType, BroadcastInterval, BroadcastSm, SmppVersion,
    /// };
    ///
    /// # async fn example() -> Result<(), ClientError> {
    /// let session = Client::connect("127.0.0.1:2775")
    ///     .await?
    ///     .version(SmppVersion::V5_0)
    ///     .bind_transceiver("esme", "secret")
    ///     .await?;
    /// let area = BroadcastArea::name("Paris");
    /// let message = BroadcastSm::new("12345", area, BroadcastContentType::WEATHER, "")
    ///     .text("Storm tonight")
    ///     .repeat(6, BroadcastInterval::minutes(10));
    /// let resp = session.broadcast(message).await?;
    /// println!("message_id: {}", resp.message_id);
    /// # Ok(())
    /// # }
    /// ```
    pub async fn broadcast(&self, message: BroadcastSm) -> Result<BroadcastSmResp, ClientError> {
        match self.send_message(Pdu::BroadcastSm(message)).await? {
            (Pdu::BroadcastSmResp(r), CommandStatus::ESME_ROK) => Ok(r),
            (Pdu::BroadcastSmResp(_) | Pdu::GenericNack(_), status) => {
                Err(ClientError::Rejected(status))
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Ask for the state of a broadcast (`query_broadcast_sm`, SMPP 5.0 §4.6.1).
    /// See [`QueryBroadcastSmResp::state`] and [`QueryBroadcastSmResp::areas`].
    ///
    /// `source_addr`, its TON and its NPI must be those of the broadcast.
    pub async fn query_broadcast(
        &self,
        query: QueryBroadcastSm,
    ) -> Result<QueryBroadcastSmResp, ClientError> {
        match self.send_message(Pdu::QueryBroadcastSm(query)).await? {
            (Pdu::QueryBroadcastSmResp(r), CommandStatus::ESME_ROK) => Ok(r),
            (Pdu::QueryBroadcastSmResp(_) | Pdu::GenericNack(_), status) => {
                Err(ClientError::Rejected(status))
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Stop a broadcast (`cancel_broadcast_sm`, SMPP 5.0 §4.6.2).
    ///
    /// `source_addr`, its TON and its NPI must be those of the broadcast.
    pub async fn cancel_broadcast(&self, cancel: CancelBroadcastSm) -> Result<(), ClientError> {
        match self.send_message(Pdu::CancelBroadcastSm(cancel)).await? {
            (Pdu::CancelBroadcastSmResp(_), CommandStatus::ESME_ROK) => Ok(()),
            (Pdu::CancelBroadcastSmResp(_) | Pdu::GenericNack(_), status) => {
                Err(ClientError::Rejected(status))
            }
            _ => Err(ClientError::UnexpectedResponse),
        }
    }

    /// Load of the SMSC in its last response to a message, from 0 (idle) to 100
    /// (congested). `None` if it does not give it: only an SMPP 5.0 SMSC can.
    ///
    /// The session already slows down when the SMSC is nearly congested, see
    /// [`Client::throttle_pause`]. For the highest rate, the spec advises to stay
    /// between 80 and 90 (SMPP 5.0 §2.9).
    pub fn congestion_state(&self) -> Option<u8> {
        *self
            .shared
            .congestion
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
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
    ///
    /// The queue outlives a reconnection. An SMSC that lost the acknowledgement
    /// of a message with the connection sends that message again.
    pub fn delivers(&self) -> DeliverReceiver {
        self.deliver_rx.clone()
    }

    /// Send `unbind`, wait for `unbind_resp`, then shut down the session.
    ///
    /// An SMSC that closes the connection instead of answering is not an error.
    /// Neither is a session that is closed or reconnecting: it just stops.
    pub async fn unbind(self) -> Result<(), ClientError> {
        self.shared.unbinding.store(true, Ordering::Release);
        match self
            .shared
            .link()
            .request(&Pdu::Unbind(HeaderOnlyBody))
            .await
        {
            Ok((Pdu::UnbindResp(_), CommandStatus::ESME_ROK))
            | Err(RequestError::Closed | RequestError::NotSent) => Ok(()),
            Ok((Pdu::UnbindResp(_) | Pdu::GenericNack(_), status)) => {
                Err(ClientError::Rejected(status))
            }
            Ok(_) => Err(ClientError::UnexpectedResponse),
            Err(e) => Err(self.shared.error(e)),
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

// ── bind ──────────────────────────────────────────────────────────────────────

/// What to bind with, the same for each connection.
struct Bind {
    command: CommandId,
    system_id: String,
    password: String,
    config: Config,
}

/// A bound connection, not running yet.
struct Bound<T> {
    link: Arc<Link>,
    queue: WriteQueue,
    reader: ReadHalf<T>,
    writer: WriteHalf<T>,
}

impl Bind {
    /// Binds on a new connection.
    async fn bind<T>(&self, stream: T) -> Result<Bound<T>, ClientError>
    where
        T: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static,
    {
        let config = &self.config;
        let (mut reader, mut writer) = tokio::io::split(stream);

        // ── send bind request (sequence_number = 1) ───────────────────────────
        let body = BindBody {
            system_id: self.system_id.clone(),
            password: self.password.clone(),
            system_type: config.system_type.clone(),
            interface_version: config.version.interface_version(),
            addr_ton: config.addr_ton,
            addr_npi: config.addr_npi,
            address_range: config.address_range.clone(),
        };
        let bind_pdu = match self.command {
            CommandId::BindTransceiver => Pdu::BindTransceiver(body),
            CommandId::BindTransmitter => Pdu::BindTransmitter(body),
            CommandId::BindReceiver => Pdu::BindReceiver(body),
            _ => unreachable!(),
        };
        let frame = encode_pdu(&bind_pdu, 1, CommandStatus::ESME_ROK, config.max_pdu_len)
            .map_err(ClientError::Encode)?;

        // ── exchange with the SMSC ────────────────────────────────────────────
        let exchange = async {
            writer.write_all(&frame).await?;
            // A TLS or buffered stream may still hold the bytes.
            writer.flush().await?;
            match read_pdu(&mut reader, config.max_pdu_len).await? {
                Incoming::Pdu(pdu, _seq, status) => Ok((pdu, status)),
                Incoming::TooLong(header) => Err(ClientError::Decode(DecodeError::InvalidLength(
                    header.command_length,
                ))),
                Incoming::Invalid(e) | Incoming::InvalidBody(_, e) => Err(ClientError::Decode(e)),
            }
        };
        let (pdu, status) = time::timeout(config.bind_timeout, exchange)
            .await
            .map_err(|_| ClientError::Timeout)??;
        let resp = match (self.command, pdu) {
            (CommandId::BindTransmitter, Pdu::BindTransmitterResp(r))
            | (CommandId::BindReceiver, Pdu::BindReceiverResp(r))
            | (CommandId::BindTransceiver, Pdu::BindTransceiverResp(r)) => r,
            (_, Pdu::GenericNack(_)) => return Err(ClientError::BindFailed(status)),
            _ => return Err(ClientError::UnexpectedResponse),
        };
        if !status.is_ok() {
            return Err(ClientError::BindFailed(status));
        }

        let (link, queue) = Link::new(LinkSettings {
            version: config.version.min(
                resp.sc_interface_version()
                    .unwrap_or(config.assumed_smsc_version),
            ),
            max_pdu_len: config.max_pdu_len,
            request_timeout: config.request_timeout,
            window: config.window,
            next_seq: 2, // 1 was used for bind
        });
        Ok(Bound {
            link: Arc::new(link),
            queue,
            reader,
            writer,
        })
    }

    /// Opens a connection and binds on it.
    async fn connect<T>(&self, connector: &mut Connector<T>) -> Result<Bound<T>, ClientError>
    where
        T: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static,
    {
        let attempt = async { self.bind(connector().await?.stream).await };
        time::timeout(self.config.bind_timeout, attempt)
            .await
            .map_err(|_| ClientError::Timeout)?
    }
}

/// Binds, and starts the background task of the session.
async fn bind<T: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static>(
    client: Client<T>,
    command: CommandId,
    system_id: &str,
    password: &str,
) -> Result<Session, ClientError> {
    let bind = Bind {
        command,
        system_id: system_id.to_owned(),
        password: password.to_owned(),
        config: client.config,
    };
    let bound = bind.bind(client.stream).await?;
    let shared = Arc::new(Shared {
        link: Mutex::new(Arc::clone(&bound.link)),
        state: watch::channel(ConnectionState::Connected).0,
        pacer: Pacer::new(bind.config.messages_per_second, bind.config.throttle_pause),
        congestion: Mutex::new(None),
        reconnects: client.connector.is_some(),
        unbinding: AtomicBool::new(false),
    });
    let (deliver_tx, deliver_rx) = mpsc::channel(DELIVER_QUEUE);
    let task = tokio::spawn(run(
        Arc::clone(&shared),
        bind,
        bound,
        client.connector,
        deliver_tx,
    ));
    Ok(Session {
        shared,
        deliver_rx: DeliverReceiver {
            rx: Arc::new(tokio::sync::Mutex::new(deliver_rx)),
        },
        task,
    })
}

// ── background tasks ──────────────────────────────────────────────────────────

/// Runs the session: one connection after the other if it can reconnect, or only
/// the first one.
async fn run<T: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static>(
    shared: Arc<Shared>,
    bind: Bind,
    mut bound: Bound<T>,
    mut connector: Option<Connector<T>>,
    deliver_tx: mpsc::Sender<SubmitSm>,
) {
    let (min, max) = bind.config.reconnect_delay;
    let mut backoff = Backoff::new(min, max);
    loop {
        let start = Instant::now();
        let link = Arc::clone(&bound.link);
        run_connection(bound, &bind.config, &deliver_tx).await;

        let unbinding = shared.unbinding.load(Ordering::Acquire);
        let Some(connector) = connector.as_mut().filter(|_| !unbinding) else {
            shared.set_state(ConnectionState::Closed);
            link.close();
            return;
        };
        // The state first: the requests that the close wakes up may read it.
        shared.set_state(ConnectionState::Reconnecting {
            failed_attempts: 0,
            last_error: None,
        });
        link.close();

        backoff.session_lasted(start.elapsed());
        let mut failed_attempts: u32 = 0;
        bound = loop {
            time::sleep(backoff.next_delay()).await;
            match bind.connect(connector).await {
                Ok(bound) => break bound,
                Err(e) => {
                    failed_attempts = failed_attempts.saturating_add(1);
                    shared.set_state(ConnectionState::Reconnecting {
                        failed_attempts,
                        last_error: Some(Arc::new(e)),
                    });
                }
            }
        };
        shared.set_congestion(None);
        shared.set_link(Arc::clone(&bound.link));
        shared.set_state(ConnectionState::Connected);
    }
}

/// Runs a connection until it ends.
async fn run_connection<T: AsyncReadExt + AsyncWriteExt + Unpin + Send + 'static>(
    bound: Bound<T>,
    config: &Config,
    deliver_tx: &mpsc::Sender<SubmitSm>,
) {
    let link = &bound.link;
    // Several responses in one read.
    let reader = BufReader::new(bound.reader);
    let writer = tokio::spawn(bound.queue.write_to(bound.writer, config.request_timeout));
    // The first one to end ends the connection.
    tokio::select! {
        () = read_loop(reader, link, config.max_pdu_len, deliver_tx) => {}
        () = link.keep_alive(config.enquire_link_interval) => {}
        _ = writer => {}
    }
}

/// Reads PDUs from the stream and routes them. A response carries the
/// `sequence_number` of its request (§3.2).
async fn read_loop<R: AsyncReadExt + Unpin>(
    mut reader: R,
    link: &Link,
    max_pdu_len: u32,
    deliver_tx: &mpsc::Sender<SubmitSm>,
) {
    let ok = CommandStatus::ESME_ROK;
    while let Ok(incoming) = read_pdu(&mut reader, max_pdu_len).await {
        let (pdu, seq, status) = match incoming {
            Incoming::Pdu(pdu, seq, status) => (pdu, seq, status),
            Incoming::TooLong(header) => {
                if !header.command_id.is_response() {
                    link.respond(
                        &Pdu::GenericNack(HeaderOnlyBody),
                        header.sequence_number,
                        CommandStatus::ESME_RINVCMDLEN,
                    );
                }
                continue;
            }
            Incoming::Invalid(_) | Incoming::InvalidBody(..) => return,
        };
        match pdu {
            Pdu::DeliverSm(sm) => {
                let status = enqueue(deliver_tx, sm);
                link.respond(&Pdu::DeliverSmResp(DeliverSmResp::default()), seq, status);
            }
            Pdu::DataSm(data) => {
                let status = enqueue(deliver_tx, data.into());
                link.respond(&Pdu::DataSmResp(DataSmResp::default()), seq, status);
            }
            Pdu::EnquireLink(_) => link.respond(&Pdu::EnquireLinkResp(HeaderOnlyBody), seq, ok),
            Pdu::Unbind(_) => {
                // SMSC-initiated unbind: reply and close.
                link.respond(&Pdu::UnbindResp(HeaderOnlyBody), seq, ok);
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
            | Pdu::BroadcastSmResp(_)
            | Pdu::QueryBroadcastSmResp(_)
            | Pdu::CancelBroadcastSmResp(_)
            | Pdu::BindTransmitterResp(_)
            | Pdu::BindReceiverResp(_)
            | Pdu::BindTransceiverResp(_) => link.complete(seq, (pdu, status)),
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
            | Pdu::BroadcastSm(_)
            | Pdu::QueryBroadcastSm(_)
            | Pdu::CancelBroadcastSm(_)
            | Pdu::BindTransmitter(_)
            | Pdu::BindReceiver(_)
            | Pdu::BindTransceiver(_) => link.respond(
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
