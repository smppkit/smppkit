//! Async SMSC server, enabled by the `server` feature.
//!
//! Implement [`Handler`] to say who can bind and what to do with each message,
//! then give it to a [`Server`]. The server does the rest: sessions, window,
//! `enquire_link`, errors.
//!
//! With the `tls` feature, `Server::start_tls` accepts connections over TLS.
//!
//! To test an ESME, use the mock SMSC of the `testkit` feature instead.
//!
//! # Example
//!
//! ```no_run
//! use smppkit::codec::{CommandStatus, SubmitSm};
//! use smppkit::server::{BindRequest, Handler, Limits, Server, Session};
//!
//! struct MySmsc;
//!
//! impl Handler for MySmsc {
//!     async fn bind(&self, request: &BindRequest) -> Result<Limits, CommandStatus> {
//!         match (request.system_id.as_str(), request.password.as_str()) {
//!             ("esme", "secret") => Ok(Limits::new().max_sessions(2)),
//!             _ => Err(CommandStatus::ESME_RBINDFAIL),
//!         }
//!     }
//!
//!     async fn submit(
//!         &self,
//!         session: &Session,
//!         message: SubmitSm,
//!     ) -> Result<String, CommandStatus> {
//!         println!("{} -> {}", session.system_id(), message.destination_addr);
//!         Ok("1".to_owned()) // a unique message_id
//!     }
//! }
//!
//! # #[tokio::main] async fn main() -> std::io::Result<()> {
//! let server = Server::new(MySmsc).window(50).start("0.0.0.0:2775").await?;
//! println!("listening on {}", server.addr());
//! # std::future::pending::<()>().await;
//! # Ok(())
//! # }
//! ```
//!
//! # How many times a bind can connect
//!
//! [`Limits::max_sessions`] limits the sessions of the same bind: same type, same
//! `system_id`, same password. To identify a bind in another way, give your own key
//! to [`Limits::count_by`]: the sessions of a `system_id` with the same key count
//! together. There is nothing else to write.
//!
//! The key is any value that implements [`Hash`], or a tuple of them:
//!
//! | Sessions that count together | Key |
//! |---|---|
//! | Same type and password (default) | no `count_by` |
//! | All those of the `system_id` | `()` |
//! | Same IP address | `request.peer_addr.ip()` |
//! | Same type, IP address and SMPP version | `(request.bind_type, request.peer_addr.ip(), request.version)` |
//! | Your own rule, such as a customer or a site | your value |
//!
//! ```
//! use smppkit::codec::{CommandStatus, SubmitSm};
//! use smppkit::server::{BindRequest, Handler, Limits, Session, WhenFull};
//!
//! struct MySmsc;
//!
//! impl Handler for MySmsc {
//!     async fn bind(&self, request: &BindRequest) -> Result<Limits, CommandStatus> {
//!         if request.password != "secret" {
//!             return Err(CommandStatus::ESME_RBINDFAIL);
//!         }
//!         // Each IP address can connect 4 times with each type of bind. The 5th
//!         // time, the oldest of these sessions is closed.
//!         let key = (request.bind_type, request.peer_addr.ip());
//!         Ok(Limits::new()
//!             .max_sessions(4)
//!             .count_by(key)
//!             .when_full(WhenFull::CloseOldest))
//!     }
//!
//!     async fn submit(&self, _: &Session, _: SubmitSm) -> Result<String, CommandStatus> {
//!         Ok("1".to_owned())
//!     }
//! }
//! ```
//!
//! # Receipts and incoming messages
//!
//! [`ServerHandle::deliver`] sends a message to an account, on one of its sessions
//! that can receive. Build a receipt with
//! [`DeliveryReceipt::to_deliver_sm`](crate::receipt::DeliveryReceipt::to_deliver_sm).
//!
//! The server stores nothing: when the account is not connected, your application
//! keeps the message. To lose none:
//!
//! 1. Store the message, then call [`ServerHandle::deliver`].
//! 2. Remove it once this returns `Ok`.
//! 3. In [`Handler::bound`], send what is still stored.
//!
//! As with any SMSC, an ESME can get the same message twice, if the connection
//! closes before its response.
//!
//! To send a receipt from [`Handler::submit`], let another task do it after a
//! moment. Otherwise it can reach the ESME before the `message_id` does.

//!
//! # Stop
//!
//! [`ServerHandle::shutdown`] ends the messages in progress and sends an `unbind` to
//! each ESME. Dropping the handle closes the connections without a word.

mod connection;
mod sessions;

use std::fmt;
use std::future::Future;
use std::hash::{DefaultHasher, Hash, Hasher};
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, ToSocketAddrs};
use tokio::sync::watch;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{self, Instant};
#[cfg(feature = "tls")]
use tokio_rustls::{
    TlsAcceptor,
    rustls::{ServerConfig, pki_types::CertificateDer},
};

use crate::codec::{
    BindBody, BindResp, BroadcastSm, CancelBroadcastSm, CancelSm, CommandStatus,
    DEFAULT_MAX_PDU_LEN, DataSm, DisplayTag, EncodeError, MAX_PDU_LEN, Pdu, QueryBroadcastSm,
    QueryBroadcastSmResp, QuerySm, QuerySmResp, ReplaceSm, SmppVersion, SubmitMulti,
    SubmitMultiResp, SubmitSm, Tlv,
};
use crate::session::{Link, RequestError};

use sessions::Sessions;

/// Largest [`Server::window`].
const MAX_WINDOW: usize = 65_535;

/// How long to wait after a failed `accept`, for example when the process has too
/// many open files. Trying again at once would only burn CPU.
const ACCEPT_RETRY: Duration = Duration::from_millis(100);

// ── Handler ───────────────────────────────────────────────────────────────────

/// What your application decides: who can bind, and what to do with a message.
///
/// The methods can be written as `async fn`. They run at the same time for all
/// sessions, and for the requests of one session up to [`Server::window`].
///
/// An error is a [`CommandStatus`], sent to the ESME as is. A panic is answered
/// with `ESME_RSYSERR`. A status that only exists in SMPP 5.0 is sent to an older ESME
/// as the general error of the request, such as `ESME_RSUBMITFAIL` or `ESME_RBINDFAIL`.
pub trait Handler: Send + Sync + 'static {
    /// Accepts or refuses an ESME that binds, and sets the limits of its account:
    /// `Ok(Limits::new())` for none.
    ///
    /// Usual errors: `ESME_RINVSYSID`, `ESME_RINVPASWD`, or `ESME_RBINDFAIL` to
    /// not tell which one is wrong, or for a type of bind that the account does not
    /// have. The connection is closed after an error, and
    /// also if this takes longer than [`Server::bind_timeout`].
    fn bind(
        &self,
        request: &BindRequest,
    ) -> impl Future<Output = Result<Limits, CommandStatus>> + Send;

    /// Accepts or refuses a message. Returns its `message_id`, unique, at most 64
    /// characters (8 for an SMPP 3.3 ESME, see [`Session::version`]).
    ///
    /// Return once the message is stored: from then on, the ESME counts on you.
    /// This always runs to its end, even if the ESME disconnects. The ESME does
    /// not get the response in that case, and may send the message again.
    ///
    /// Read the text with [`SubmitSm::content`], which also finds it in a
    /// `message_payload` TLV.
    fn submit(
        &self,
        session: &Session,
        message: SubmitSm,
    ) -> impl Future<Output = Result<String, CommandStatus>> + Send;

    /// Same for a message sent as a `data_sm` (§4.7). By default, converts it and
    /// calls [`Handler::submit`].
    fn submit_data(
        &self,
        session: &Session,
        message: DataSm,
    ) -> impl Future<Output = Result<String, CommandStatus>> + Send {
        self.submit(session, message.into())
    }

    /// Accepts or refuses one message for several destinations (`submit_multi`, §4.5). By
    /// default, refuses with `ESME_RINVCMDID`.
    ///
    /// Returns one `message_id` for all, as [`Handler::submit`] does, and the destinations
    /// that you refuse in [`SubmitMultiResp::unsuccessful`]. If you refuse them all, return
    /// an error instead. To handle the destinations one by one, see
    /// [`SubmitMulti::to_message`].
    ///
    /// The response must fit in [`Server::max_pdu_len`]: otherwise, the ESME gets
    /// `ESME_RSYSERR`. 148 refused destinations always fit in the default one, but 254 may
    /// not. Before SMPP 5.0, the TLVs of the response are left out.
    ///
    /// ```
    /// use smppkit::codec::{CommandStatus, SubmitMulti, SubmitMultiResp};
    ///
    /// fn accept(message: &SubmitMulti) -> SubmitMultiResp {
    ///     let mut resp = SubmitMultiResp {
    ///         message_id: "42".to_owned(),
    ///         ..Default::default()
    ///     };
    ///     for destination in &message.destinations {
    ///         let sm = message.to_message(destination);
    ///         if sm.destination_addr.is_empty() {
    ///             resp.unsuccessful
    ///                 .extend(destination.refused(CommandStatus::ESME_RINVDSTADR));
    ///         }
    ///     }
    ///     resp
    /// }
    /// ```
    fn submit_multi(
        &self,
        session: &Session,
        message: SubmitMulti,
    ) -> impl Future<Output = Result<SubmitMultiResp, CommandStatus>> + Send {
        let _ = (session, message);
        async { Err(CommandStatus::ESME_RINVCMDID) }
    }

    /// Gives the state of a message (`query_sm`, §4.8), see [`QuerySmResp::new`]. By
    /// default, refuses with `ESME_RINVCMDID`.
    ///
    /// Usual error: `ESME_RQUERYFAIL`. Any account can send any `message_id`: check that
    /// the message is from this one, with the same source address.
    ///
    /// Before SMPP 5.0, the ESME gets [`MessageState::Scheduled`] as `Enroute`, and
    /// [`MessageState::Skipped`] as `Rejected`.
    ///
    /// [`MessageState::Scheduled`]: crate::receipt::MessageState::Scheduled
    /// [`MessageState::Skipped`]: crate::receipt::MessageState::Skipped
    fn query(
        &self,
        session: &Session,
        query: QuerySm,
    ) -> impl Future<Output = Result<QuerySmResp, CommandStatus>> + Send {
        let _ = (session, query);
        async { Err(CommandStatus::ESME_RINVCMDID) }
    }

    /// Cancels a message that is not delivered yet (`cancel_sm`, §4.9). By default,
    /// refuses with `ESME_RINVCMDID`.
    ///
    /// Without a `message_id`, it is for all the messages of the account with these
    /// addresses, see [`CancelSm`].
    ///
    /// Usual error: `ESME_RCANCELFAIL`. Any account can send any `message_id`: check that
    /// the message is from this one, with the same source address.
    fn cancel(
        &self,
        session: &Session,
        cancel: CancelSm,
    ) -> impl Future<Output = Result<(), CommandStatus>> + Send {
        let _ = (session, cancel);
        async { Err(CommandStatus::ESME_RINVCMDID) }
    }

    /// Replaces the text of a message that is not delivered yet (`replace_sm`, §4.10).
    /// By default, refuses with `ESME_RINVCMDID`.
    ///
    /// Read the new text with [`ReplaceSm::content`]. Its encoding is the one of the
    /// original message.
    ///
    /// Usual error: `ESME_RREPLACEFAIL`. Any account can send any `message_id`: check that
    /// the message is from this one, with the same source address.
    fn replace(
        &self,
        session: &Session,
        replace: ReplaceSm,
    ) -> impl Future<Output = Result<(), CommandStatus>> + Send {
        let _ = (session, replace);
        async { Err(CommandStatus::ESME_RINVCMDID) }
    }

    /// Accepts or refuses a message for all the phones of an area (`broadcast_sm`,
    /// SMPP 5.0 §4.4.1). Returns its `message_id`, as [`Handler::submit`] does.
    ///
    /// Its mandatory TLVs can be missing: check them, and answer
    /// `ESME_RMISSINGOPTPARAM`. Only called for an SMPP 5.0 ESME. By default, refuses with
    /// `ESME_RINVCMDID`.
    fn broadcast(
        &self,
        session: &Session,
        message: BroadcastSm,
    ) -> impl Future<Output = Result<String, CommandStatus>> + Send {
        let _ = (session, message);
        async { Err(CommandStatus::ESME_RINVCMDID) }
    }

    /// Gives the state of a broadcast (`query_broadcast_sm`, SMPP 5.0 §4.6.1). By
    /// default, refuses with `ESME_RINVCMDID`.
    ///
    /// Usual error: `ESME_RBCASTQUERYFAIL`. The ESME must be the one that sent the
    /// broadcast: check it.
    fn query_broadcast(
        &self,
        session: &Session,
        query: QueryBroadcastSm,
    ) -> impl Future<Output = Result<QueryBroadcastSmResp, CommandStatus>> + Send {
        let _ = (session, query);
        async { Err(CommandStatus::ESME_RINVCMDID) }
    }

    /// Stops a broadcast (`cancel_broadcast_sm`, SMPP 5.0 §4.6.2). By default,
    /// refuses with `ESME_RINVCMDID`.
    ///
    /// Usual error: `ESME_RBCASTCANCELFAIL`. The ESME must be the one that sent the
    /// broadcast: check it.
    fn cancel_broadcast(
        &self,
        session: &Session,
        cancel: CancelBroadcastSm,
    ) -> impl Future<Output = Result<(), CommandStatus>> + Send {
        let _ = (session, cancel);
        async { Err(CommandStatus::ESME_RINVCMDID) }
    }

    /// Load of your SMSC, from 0 (idle) to 100 (congested), so that the ESME can
    /// slow down before you refuse its messages. By default, `None`: not given.
    ///
    /// Called after each message of an SMPP 5.0 ESME, to add `congestion_state` to
    /// the response (SMPP 5.0 §4.8.4.18): it must be quick. A value above 100 counts
    /// as 100.
    fn congestion_state(&self, session: &Session) -> Option<u8> {
        let _ = session;
        None
    }

    /// Called when a session is bound and ready. By default, does nothing.
    ///
    /// The place to send what waits for this account, with [`Session::deliver`],
    /// if [`BindType::can_deliver`]. Runs in its own task, so it can take its time.
    /// It is not stopped when the session closes: [`Session::deliver`] then returns
    /// [`DeliverError::Closed`].
    fn bound(&self, session: &Session) -> impl Future<Output = ()> + Send {
        let _ = session;
        async {}
    }
}

// ── bind ──────────────────────────────────────────────────────────────────────

/// What an ESME can do on a session (§2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BindType {
    /// `bind_transmitter`: sends messages.
    Transmitter,
    /// `bind_receiver`: receives messages and receipts.
    Receiver,
    /// `bind_transceiver`: both.
    Transceiver,
}

impl BindType {
    /// True if the ESME can send messages.
    pub fn can_submit(self) -> bool {
        self != Self::Receiver
    }

    /// True if the ESME can receive messages and receipts.
    pub fn can_deliver(self) -> bool {
        self != Self::Transmitter
    }

    fn response(self, body: BindResp) -> Pdu {
        match self {
            Self::Transmitter => Pdu::BindTransmitterResp(body),
            Self::Receiver => Pdu::BindReceiverResp(body),
            Self::Transceiver => Pdu::BindTransceiverResp(body),
        }
    }
}

/// Limits of an account, returned by [`Handler::bind`]. An account is a `system_id`.
///
/// ```
/// use smppkit::server::Limits;
///
/// let limits = Limits::new()
///     .max_sessions(2)
///     .window(20)
///     .messages_per_second(50);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Limits {
    max_sessions: Option<usize>,
    /// Hash of the key.
    count_by: Option<u64>,
    when_full: WhenFull,
    window: Option<usize>,
    messages_per_second: Option<u32>,
}

impl Limits {
    /// No limit, except those of the [`Server`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Set how many sessions the same bind can have at the same time: same
    /// [`BindType`], `system_id` and password. Beyond, see [`Limits::when_full`].
    /// Default: no limit.
    ///
    /// Useful for an ESME that runs on several machines. [`Limits::count_by`]
    /// changes which sessions count together.
    pub fn max_sessions(mut self, max: usize) -> Self {
        self.max_sessions = Some(max);
        self
    }

    /// Set which sessions of the `system_id` count together for
    /// [`Limits::max_sessions`]: those with the same `key`. Default: the
    /// [`BindType`] and the password.
    ///
    /// The key can be any value, or several ones in a tuple: fields of the
    /// [`BindRequest`], or your own data.
    ///
    /// ```
    /// use smppkit::server::{BindRequest, Limits};
    ///
    /// fn limits(request: &BindRequest) -> Limits {
    ///     // The same bind can connect twice from each IP address, for each version.
    ///     let key = (
    ///         request.bind_type,
    ///         &request.password,
    ///         request.peer_addr.ip(),
    ///         request.version,
    ///     );
    ///     Limits::new().max_sessions(2).count_by(key)
    /// }
    ///
    /// // At most 4 sessions, whatever they are.
    /// let limits = Limits::new().max_sessions(4).count_by(());
    /// ```
    pub fn count_by(mut self, key: impl Hash) -> Self {
        self.count_by = Some(hash(key));
        self
    }

    /// Set what to do with one more bind over [`Limits::max_sessions`]. Default:
    /// [`WhenFull::Refuse`].
    pub fn when_full(mut self, when_full: WhenFull) -> Self {
        self.when_full = when_full;
        self
    }

    /// Set the window of this session, instead of [`Server::window`].
    pub fn window(mut self, window: usize) -> Self {
        self.window = Some(window.clamp(1, MAX_WINDOW));
        self
    }

    /// Set how many messages the account can send per second, all its sessions
    /// together. Beyond, a message is refused with `ESME_RTHROTTLED`, and does not
    /// count. A `submit_multi` counts once per destination: it is accepted if there is room
    /// for one, and the next messages wait for the others. Default: no limit.
    ///
    /// After a pause, the account can send one second of messages at once. With
    /// several sessions, the limit given to the last bind applies to all. Messages
    /// to the ESME are not limited.
    pub fn messages_per_second(mut self, rate: u32) -> Self {
        self.messages_per_second = Some(rate);
        self
    }
}

fn hash(key: impl Hash) -> u64 {
    let mut hasher = DefaultHasher::new();
    key.hash(&mut hasher);
    hasher.finish()
}

/// What to do with one more bind over [`Limits::max_sessions`], see
/// [`Limits::when_full`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum WhenFull {
    /// Refuse the new bind with `ESME_RALYBND`.
    ///
    /// A connection that died silently counts until the server notices, see
    /// [`Server::enquire_link_interval`]. Until then, its ESME cannot come back.
    #[default]
    Refuse,
    /// Accept the new bind and close the oldest session that counts with it: the server answers its
    /// messages in progress, then sends `unbind`.
    CloseOldest,
}

/// An ESME that asks to bind, see [`Handler::bind`].
///
/// The `Debug` output hides the password.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BindRequest {
    /// Address of the ESME.
    pub peer_addr: SocketAddr,
    /// Address and port of the server that the ESME connected to.
    pub local_addr: SocketAddr,
    /// Type of bind.
    pub bind_type: BindType,
    /// Account of the ESME (§5.2.1).
    pub system_id: String,
    /// Password (§5.2.2).
    pub password: String,
    /// Type of ESME (§5.2.3), often empty.
    pub system_type: String,
    /// SMPP version that the ESME announces (§5.2.4).
    pub version: SmppVersion,
    /// TON of `address_range` (§5.2.5).
    pub addr_ton: u8,
    /// NPI of `address_range` (§5.2.6).
    pub addr_npi: u8,
    /// Addresses served by the ESME (§5.2.7), often empty.
    pub address_range: String,
    /// Certificate of the ESME, in DER, already verified. `None` without TLS, or
    /// when the server does not ask for one, see [`Server::start_tls`].
    #[cfg(feature = "tls")]
    pub client_certificate: Option<CertificateDer<'static>>,
}

/// A new connection, before the bind.
struct Accepted {
    id: u64,
    peer: SocketAddr,
    local: SocketAddr,
    at: Instant,
    #[cfg(feature = "tls")]
    client_certificate: Option<CertificateDer<'static>>,
}

impl Accepted {
    fn new(id: u64, peer: SocketAddr, local: SocketAddr) -> Self {
        Self {
            id,
            peer,
            local,
            at: Instant::now(),
            #[cfg(feature = "tls")]
            client_certificate: None,
        }
    }

    /// How long it still has to bind.
    fn time_to_bind(&self, config: &Config) -> Duration {
        config.bind_timeout.saturating_sub(self.at.elapsed())
    }
}

/// What the connections go through.
#[derive(Clone)]
enum Transport {
    Tcp,
    #[cfg(feature = "tls")]
    Tls(TlsAcceptor),
}

impl BindRequest {
    fn new(accepted: &Accepted, bind_type: BindType, body: BindBody) -> Self {
        Self {
            peer_addr: accepted.peer,
            local_addr: accepted.local,
            bind_type,
            version: body.version(),
            system_id: body.system_id,
            password: body.password,
            system_type: body.system_type,
            addr_ton: body.addr_ton,
            addr_npi: body.addr_npi,
            address_range: body.address_range,
            #[cfg(feature = "tls")]
            client_certificate: accepted.client_certificate.clone(),
        }
    }
}

impl fmt::Debug for BindRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("BindRequest");
        debug
            .field("peer_addr", &self.peer_addr)
            .field("local_addr", &self.local_addr)
            .field("bind_type", &self.bind_type)
            .field("system_id", &self.system_id)
            .field("password", &"***")
            .field("system_type", &self.system_type)
            .field("version", &self.version)
            .field("addr_ton", &self.addr_ton)
            .field("addr_npi", &self.addr_npi)
            .field("address_range", &self.address_range);
        #[cfg(feature = "tls")]
        debug.field("client_certificate", &self.client_certificate);
        debug.finish()
    }
}

/// A bound ESME. One account can have several sessions, with the same
/// [`Session::system_id`].
///
/// Clones are the same session. Keeping one does not keep the connection open.
#[derive(Clone)]
pub struct Session(Arc<SessionInner>);

struct SessionInner {
    info: SessionInfo,
    link: Link,
}

/// What is known of a session once its bind is accepted.
struct SessionInfo {
    id: u64,
    peer_addr: SocketAddr,
    bind_type: BindType,
    system_id: String,
    version: SmppVersion,
}

impl Session {
    fn new(info: SessionInfo, link: Link) -> Self {
        Self(Arc::new(SessionInner { info, link }))
    }

    fn link(&self) -> &Link {
        &self.0.link
    }

    /// Number of this session, unique on this server until it stops.
    pub fn id(&self) -> u64 {
        self.0.info.id
    }

    /// Address of the ESME.
    pub fn peer_addr(&self) -> SocketAddr {
        self.0.info.peer_addr
    }

    /// Type of bind.
    pub fn bind_type(&self) -> BindType {
        self.0.info.bind_type
    }

    /// Account of the ESME, accepted by [`Handler::bind`].
    pub fn system_id(&self) -> &str {
        &self.0.info.system_id
    }

    /// SMPP version announced by the ESME. On a 3.3 session, the server sends no
    /// TLV and refuses `data_sm`, which does not exist in 3.3.
    pub fn version(&self) -> SmppVersion {
        self.0.info.version
    }

    /// Send a `deliver_sm` (§4.6) on this session, and wait until the ESME accepts
    /// it. Same as [`ServerHandle::deliver`], but never uses another session.
    pub async fn deliver(&self, mut message: SubmitSm) -> Result<(), DeliverError> {
        if !self.bind_type().can_deliver() {
            return Err(DeliverError::NoReceiver);
        }
        if !self.version().supports_tlvs() {
            // They only repeat the text of a receipt.
            message
                .tlvs
                .retain(|tlv| !matches!(tlv.tag, Tlv::RECEIPTED_MESSAGE_ID | Tlv::MESSAGE_STATE));
        }
        self.link().check_tlvs(&message.tlvs)?;
        let request = Pdu::DeliverSm(message);
        match self.link().request_in_window(&request).await? {
            (Pdu::DeliverSmResp(_), CommandStatus::ESME_ROK) => Ok(()),
            (Pdu::DeliverSmResp(_) | Pdu::GenericNack(_), status) => {
                Err(DeliverError::Rejected(status))
            }
            _ => Err(DeliverError::UnexpectedResponse),
        }
    }

    /// Same with a `data_sm` (§4.7), which needs a session in 3.4 or later. See
    /// [`ServerHandle::deliver_data`].
    pub async fn deliver_data(&self, message: DataSm) -> Result<(), DeliverError> {
        if !self.can_take_data() {
            return Err(DeliverError::NoReceiver);
        }
        self.link().check_tlvs(&message.tlvs)?;
        let request = Pdu::DataSm(message);
        match self.link().request_in_window(&request).await? {
            (Pdu::DataSmResp(_), CommandStatus::ESME_ROK) => Ok(()),
            (Pdu::DataSmResp(_) | Pdu::GenericNack(_), status) => {
                Err(DeliverError::Rejected(status))
            }
            _ => Err(DeliverError::UnexpectedResponse),
        }
    }

    /// `data_sm` does not exist in 3.3.
    fn can_take_data(&self) -> bool {
        self.bind_type().can_deliver() && self.version().supports_tlvs()
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id())
            .field("peer_addr", &self.peer_addr())
            .field("bind_type", &self.bind_type())
            .field("system_id", &self.system_id())
            .field("version", &self.version())
            .finish()
    }
}

/// Why a message was not delivered to an ESME.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeliverError {
    /// The account has no session that can take the message: not connected, or only
    /// as a transmitter. For a `data_sm`, also when it only speaks SMPP 3.3.
    /// Nothing was sent. Try again in [`Handler::bound`].
    NoReceiver,
    /// The ESME refused the message, with a non-OK `command_status` or a
    /// `generic_nack`. `ESME_RMSGQFUL` or `ESME_RX_T_APPN` ask to try again later.
    Rejected(CommandStatus),
    /// No response in time, see [`Server::request_timeout`]. The ESME may still
    /// have the message.
    Timeout,
    /// The session closed before the response. The ESME may still have the message.
    Closed,
    /// The ESME answered with a PDU of the wrong type.
    UnexpectedResponse,
    /// The message cannot be encoded, for example because an address is too long.
    /// Nothing was sent.
    Encode(EncodeError),
    /// The message has a TLV that the ESME does not support: any of them in 3.3,
    /// those of SMPP 5.0 in 3.4. Nothing was sent.
    TlvNotSupported {
        /// Tag of the first TLV that is not supported.
        tag: u16,
    },
}

impl fmt::Display for DeliverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoReceiver => write!(f, "no session can receive the message"),
            Self::Rejected(s) => write!(f, "message rejected: command_status={s}"),
            Self::Timeout => write!(f, "no response in time"),
            Self::Closed => write!(f, "session closed"),
            Self::UnexpectedResponse => write!(f, "response of the wrong type"),
            Self::Encode(e) => write!(f, "encode error: {e}"),
            Self::TlvNotSupported { tag } => write!(
                f,
                "TLV {} cannot be sent: the ESME did not announce SMPP {}",
                DisplayTag(*tag),
                SmppVersion::required_by(*tag)
            ),
        }
    }
}

impl std::error::Error for DeliverError {}

impl From<RequestError> for DeliverError {
    fn from(e: RequestError) -> Self {
        match e {
            RequestError::Encode(e) => Self::Encode(e),
            RequestError::Timeout => Self::Timeout,
            RequestError::Closed | RequestError::NotSent => Self::Closed,
            RequestError::TlvNotSupported { tag } => Self::TlvNotSupported { tag },
        }
    }
}

// ── Server ────────────────────────────────────────────────────────────────────

/// Settings of every connection, set with the methods of [`Server`].
struct Config {
    system_id: String,
    /// From 1 to [`MAX_WINDOW`].
    window: usize,
    max_pdu_len: u32,
    enquire_link_interval: Option<Duration>,
    request_timeout: Duration,
    bind_timeout: Duration,
    max_connections: usize,
    silent_refusals: bool,
}

/// An SMSC server, not started yet. See the [module documentation](self).
pub struct Server<H> {
    handler: H,
    config: Config,
}

impl<H: Handler> Server<H> {
    /// Create a server that asks `handler` what to do. Change its settings, then
    /// call [`Server::start`].
    pub fn new(handler: H) -> Self {
        Self {
            handler,
            config: Config {
                system_id: "SMSC".to_owned(),
                window: 10,
                max_pdu_len: DEFAULT_MAX_PDU_LEN,
                enquire_link_interval: Some(Duration::from_secs(30)),
                request_timeout: Duration::from_secs(30),
                bind_timeout: Duration::from_secs(30),
                max_connections: 1024,
                silent_refusals: false,
            },
        }
    }

    /// Set the `system_id` of the server, sent in the bind responses. Default:
    /// `SMSC`. Max 15 characters, checked by [`Server::start`].
    pub fn system_id(mut self, system_id: impl Into<String>) -> Self {
        self.config.system_id = system_id.into();
        self
    }

    /// With `true`, a bind that [`Handler::bind`] refuses gets no response: the
    /// connection just closes. It gives less help to someone who tries passwords,
    /// but also to an ESME with a wrong setting. Default: `false`.
    ///
    /// A bind over the [`Limits`] still gets its `ESME_RALYBND`: its password is
    /// right.
    pub fn silent_refusals(mut self, silent: bool) -> Self {
        self.config.silent_refusals = silent;
        self
    }

    /// Set how many connections the server accepts at the same time, those that did
    /// not bind yet included. Default: 1024. Beyond, a new connection is closed at
    /// once.
    ///
    /// Each connection is an open file: check the limit of the system before raising
    /// it.
    pub fn max_connections(mut self, max: usize) -> Self {
        self.config.max_connections = max;
        self
    }

    /// Set how many messages of one session can wait for [`Handler::submit`] at
    /// the same time. Default: 10. From 1 to 65535: a value outside counts as the
    /// nearest one. [`Limits::window`] sets it for one account.
    ///
    /// A message over the window is refused with `ESME_RTHROTTLED`.
    ///
    /// Also how many [`ServerHandle::deliver`] can wait for a response on one
    /// session. The next ones wait for their turn.
    pub fn window(mut self, window: usize) -> Self {
        self.config.window = window.clamp(1, MAX_WINDOW);
        self
    }

    /// Set the largest PDU to send or accept, in bytes, header included. Default:
    /// [`DEFAULT_MAX_PDU_LEN`], 4096 bytes, far above the size of an SMS. A value
    /// above [`MAX_PDU_LEN`] counts as [`MAX_PDU_LEN`].
    ///
    /// A longer request is skipped and answered with a `generic_nack` and
    /// `ESME_RINVCMDLEN` (§4.3), and the session stays open. Above
    /// [`MAX_PDU_LEN`], the connection closes.
    pub fn max_pdu_len(mut self, max: u32) -> Self {
        self.config.max_pdu_len = max.min(MAX_PDU_LEN);
        self
    }

    /// Set how often to check each session with `enquire_link` (§4.11), or `None`
    /// to never do it. Default: 30 seconds. A session that does not answer within
    /// [`Server::request_timeout`] is closed.
    pub fn enquire_link_interval(mut self, interval: impl Into<Option<Duration>>) -> Self {
        self.config.enquire_link_interval = interval.into();
        self
    }

    /// Set how long to wait for the response of an ESME, and for an ESME that does
    /// not read what the server sends. Default: 30 seconds.
    ///
    /// Also how long an `unbind` waits for the messages in progress.
    pub fn request_timeout(mut self, timeout: Duration) -> Self {
        self.config.request_timeout = timeout;
        self
    }

    /// Set how long a new connection has to bind, TLS handshake and
    /// [`Handler::bind`] included.
    /// Default: 30 seconds. After that, it is closed.
    pub fn bind_timeout(mut self, timeout: Duration) -> Self {
        self.config.bind_timeout = timeout;
        self
    }

    /// Start to accept connections on `addr`, for example `0.0.0.0:2775`, or
    /// `[::]:2775` for IPv6. With port 0, the system picks a free one, see
    /// [`ServerHandle::addr`].
    ///
    /// Returns an error if the address cannot be used, or if
    /// [`Server::system_id`] is invalid.
    pub async fn start<A: ToSocketAddrs>(self, addr: A) -> io::Result<ServerHandle> {
        self.start_with(addr, Transport::Tcp).await
    }

    /// Like [`Server::start`], over TLS.
    ///
    /// `config` holds the certificate of the server, and says if ESMEs need one too.
    /// [`Handler::bind`] then gets it in [`BindRequest::client_certificate`]: check
    /// there that it belongs to the account, or any ESME with a valid certificate can
    /// bind as another one that it knows the password of.
    ///
    /// Build `config` with the rustls that this crate re-exports:
    ///
    /// ```no_run
    /// use std::sync::Arc;
    ///
    /// use smppkit::server::{Handler, Server, ServerHandle};
    /// use smppkit::tokio_rustls::rustls::pki_types::pem::PemObject;
    /// use smppkit::tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
    /// use smppkit::tokio_rustls::rustls::{RootCertStore, ServerConfig, server::WebPkiClientVerifier};
    ///
    /// # async fn run(my_smsc: impl Handler) -> Result<ServerHandle, Box<dyn std::error::Error>> {
    /// // Only to ask ESMEs for a certificate. Otherwise: `.with_no_client_auth()`.
    /// let mut roots = RootCertStore::empty();
    /// roots.add(CertificateDer::from_pem_file("clients-ca.pem")?)?;
    /// let verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
    ///
    /// let chain = CertificateDer::pem_file_iter("server.pem")?.collect::<Result<_, _>>()?;
    /// let config = ServerConfig::builder()
    ///     .with_client_cert_verifier(verifier)
    ///     .with_single_cert(chain, PrivateKeyDer::from_pem_file("server.key")?)?;
    /// let server = Server::new(my_smsc).start_tls("0.0.0.0:3550", Arc::new(config)).await?;
    /// # Ok(server)
    /// # }
    /// ```
    ///
    /// A connection whose handshake fails is closed, and the [`Handler`] does not see
    /// it. The handshake counts in [`Server::bind_timeout`].
    #[cfg(feature = "tls")]
    pub async fn start_tls<A: ToSocketAddrs>(
        self,
        addr: A,
        config: Arc<ServerConfig>,
    ) -> io::Result<ServerHandle> {
        self.start_with(addr, Transport::Tls(config.into())).await
    }

    async fn start_with<A: ToSocketAddrs>(
        self,
        addr: A,
        transport: Transport,
    ) -> io::Result<ServerHandle> {
        let Self { handler, config } = self;
        let resp = BindResp {
            system_id: config.system_id.clone(),
            tlvs: vec![],
        };
        resp.encode_transceiver_resp(1, CommandStatus::ESME_ROK, &mut Vec::new())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let listener = TcpListener::bind(addr).await?;
        let addr = listener.local_addr()?;
        let sessions = Arc::new(Sessions::default());
        let (stop, stop_rx) = watch::channel(None);
        let (stopped_tx, stopped) = watch::channel(None);
        let task = tokio::spawn(accept_loop(
            listener,
            transport,
            Arc::new(handler),
            Arc::new(config),
            Arc::clone(&sessions),
            Stop(stop_rx),
            stopped_tx,
        ));
        Ok(ServerHandle {
            addr,
            sessions,
            stop,
            stopped,
            task,
        })
    }
}

/// A running server. Dropping it stops the server and closes the connections at
/// once: call [`ServerHandle::shutdown`] first to end the sessions properly.
///
/// Calls of the [`Handler`] in progress still run to their end.
///
/// Put it in an [`Arc`] to deliver messages from several tasks.
#[must_use = "the server stops when its handle is dropped"]
pub struct ServerHandle {
    addr: SocketAddr,
    sessions: Arc<Sessions>,
    /// The time limit of the shutdown, once requested.
    stop: watch::Sender<Option<Duration>>,
    /// How many connections were cut, once stopped.
    stopped: watch::Receiver<Option<usize>>,
    task: JoinHandle<()>,
}

impl ServerHandle {
    /// Address that the server listens on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Stop the server properly, within `limit`:
    ///
    /// 1. No new connection, and those that did not bind yet are closed.
    /// 2. The messages in progress get their response, in both directions. New ones
    ///    are refused: `ESME_RTHROTTLED` for the ESME,
    ///    [`DeliverError::NoReceiver`] for [`ServerHandle::deliver`].
    /// 3. Each ESME gets an `unbind` (§4.2). Its connection closes after its
    ///    response, or after [`Server::request_timeout`].
    ///
    /// Returns how many connections were still open at the `limit`, and had to be
    /// cut: 0 when all went well.
    ///
    /// Once called, the server stops even if the returned future is dropped. A
    /// second call waits for the same end, with the limit of the first one.
    ///
    /// ```no_run
    /// # use std::time::Duration;
    /// # async fn example(server: smppkit::server::ServerHandle) {
    /// let cut = server.shutdown(Duration::from_secs(10)).await;
    /// if cut > 0 {
    ///     eprintln!("{cut} ESMEs did not answer in time");
    /// }
    /// # }
    /// ```
    pub async fn shutdown(&self, limit: Duration) -> usize {
        self.stop.send_if_modified(|stop| {
            let first = stop.is_none();
            if first {
                *stop = Some(limit);
            }
            first
        });
        let mut stopped = self.stopped.clone();
        // An error means that the task is gone, and every connection with it.
        let cut = stopped.wait_for(Option::is_some).await;
        cut.ok().and_then(|cut| *cut).unwrap_or_default()
    }

    /// Send a `deliver_sm` (§4.6) to the account `system_id`, and wait until the
    /// ESME accepts it: a receipt, or a message from a phone.
    ///
    /// It goes to a receiver or transceiver session of this account. With several
    /// ones, each takes its turn, unless its [`Server::window`] is full.
    ///
    /// Nothing is sent again: see the [module documentation](self) to lose no
    /// message.
    pub async fn deliver(&self, system_id: &str, message: SubmitSm) -> Result<(), DeliverError> {
        let session = self
            .sessions
            .pick(system_id, |s| s.bind_type().can_deliver());
        session
            .ok_or(DeliverError::NoReceiver)?
            .deliver(message)
            .await
    }

    /// Same with a `data_sm` (§4.7). Only goes to a session in SMPP 3.4 or later.
    pub async fn deliver_data(&self, system_id: &str, message: DataSm) -> Result<(), DeliverError> {
        let session = self.sessions.pick(system_id, Session::can_take_data);
        session
            .ok_or(DeliverError::NoReceiver)?
            .deliver_data(message)
            .await
    }
}

/// Tells the tasks of the server to end.
#[derive(Clone)]
struct Stop(watch::Receiver<Option<Duration>>);

impl Stop {
    /// Waits for [`ServerHandle::shutdown`]. Returns its time limit.
    async fn limit(&mut self) -> Duration {
        match self.0.wait_for(Option::is_some).await {
            Ok(limit) => limit.unwrap_or_default(),
            // The handle is dropped: its tasks are aborted anyway.
            Err(_) => Duration::ZERO,
        }
    }

    async fn requested(&mut self) {
        self.limit().await;
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Ends with [`ServerHandle::shutdown`]. When aborted, its connections are too.
async fn accept_loop<H: Handler>(
    listener: TcpListener,
    transport: Transport,
    handler: Arc<H>,
    config: Arc<Config>,
    sessions: Arc<Sessions>,
    mut stop: Stop,
    stopped: watch::Sender<Option<usize>>,
) {
    let mut connections = JoinSet::new();
    let mut next_id = 1;
    let limit = loop {
        let accepted = tokio::select! {
            limit = stop.limit() => break limit,
            accepted = listener.accept() => accepted,
            // Forgets the connections that ended.
            Some(_) = connections.join_next() => continue,
        };
        let Ok((stream, peer)) = accepted else {
            time::sleep(ACCEPT_RETRY).await;
            continue;
        };
        while connections.try_join_next().is_some() {}
        if connections.len() >= config.max_connections {
            continue; // Closes it.
        }
        let Ok(local) = stream.local_addr() else {
            continue; // Already closed.
        };
        // PDUs are small: send them without waiting for more. Only a matter of
        // speed, so an error does not matter.
        let _ = stream.set_nodelay(true);
        connections.spawn(connection::serve(
            transport.clone(),
            stream,
            Accepted::new(next_id, peer, local),
            Arc::clone(&handler),
            Arc::clone(&config),
            Arc::clone(&sessions),
            stop.clone(),
        ));
        next_id += 1;
    };

    drop(listener);
    let all_ended = async { while connections.join_next().await.is_some() {} };
    let _ = time::timeout(limit, all_ended).await;
    let cut = connections.len();
    connections.shutdown().await;
    stopped.send_replace(Some(cut));
}
