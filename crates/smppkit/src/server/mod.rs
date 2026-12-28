//! Async SMSC server, enabled by the `server` feature.
//!
//! Implement [`Handler`] to say who can bind and what to do with each message,
//! then give it to a [`Server`]. The server does the rest: sessions, window,
//! `enquire_link`, errors.
//!
//! In progress: the server receives messages, but does not send receipts yet.
//!
//! To test an ESME, use the mock SMSC of the `testkit` feature instead.
//!
//! # Example
//!
//! ```no_run
//! use smppkit::codec::{CommandStatus, SubmitSm};
//! use smppkit::server::{BindRequest, Handler, Server, Session};
//!
//! struct MySmsc;
//!
//! impl Handler for MySmsc {
//!     async fn bind(&self, request: &BindRequest) -> Result<(), CommandStatus> {
//!         match (request.system_id.as_str(), request.password.as_str()) {
//!             ("esme", "secret") => Ok(()),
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

mod connection;

use std::fmt;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, ToSocketAddrs};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time;

use crate::codec::{
    BindBody, BindResp, CommandStatus, DEFAULT_MAX_PDU_LEN, DataSm, MAX_PDU_LEN, Pdu, SmppVersion,
    SubmitSm,
};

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
/// with `ESME_RSYSERR`.
pub trait Handler: Send + Sync + 'static {
    /// Accepts or refuses an ESME that binds.
    ///
    /// Usual errors: `ESME_RINVSYSID`, `ESME_RINVPASWD`, or `ESME_RBINDFAIL` to
    /// not tell which one is wrong. The connection is closed after an error, and
    /// also if this takes longer than [`Server::bind_timeout`].
    fn bind(&self, request: &BindRequest)
    -> impl Future<Output = Result<(), CommandStatus>> + Send;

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

/// An ESME that asks to bind, see [`Handler::bind`].
///
/// The `Debug` output hides the password.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BindRequest {
    /// Address of the ESME.
    pub peer_addr: SocketAddr,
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
}

impl BindRequest {
    fn new(peer_addr: SocketAddr, bind_type: BindType, body: BindBody) -> Self {
        Self {
            peer_addr,
            bind_type,
            version: body.version(),
            system_id: body.system_id,
            password: body.password,
            system_type: body.system_type,
            addr_ton: body.addr_ton,
            addr_npi: body.addr_npi,
            address_range: body.address_range,
        }
    }
}

impl fmt::Debug for BindRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BindRequest")
            .field("peer_addr", &self.peer_addr)
            .field("bind_type", &self.bind_type)
            .field("system_id", &self.system_id)
            .field("password", &"***")
            .field("system_type", &self.system_type)
            .field("version", &self.version)
            .field("addr_ton", &self.addr_ton)
            .field("addr_npi", &self.addr_npi)
            .field("address_range", &self.address_range)
            .finish()
    }
}

/// A bound ESME. One account can have several sessions, with the same
/// [`Session::system_id`].
#[derive(Debug)]
pub struct Session {
    id: u64,
    peer_addr: SocketAddr,
    bind_type: BindType,
    system_id: String,
    version: SmppVersion,
}

impl Session {
    /// Number of this session, unique on this server until it stops.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Address of the ESME.
    pub fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Type of bind.
    pub fn bind_type(&self) -> BindType {
        self.bind_type
    }

    /// Account of the ESME, accepted by [`Handler::bind`].
    pub fn system_id(&self) -> &str {
        &self.system_id
    }

    /// SMPP version announced by the ESME. On a 3.3 session, the server sends no
    /// TLV and refuses `data_sm`, which does not exist in 3.3.
    pub fn version(&self) -> SmppVersion {
        self.version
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
            },
        }
    }

    /// Set the `system_id` of the server, sent in the bind responses. Default:
    /// `SMSC`. Max 15 characters, checked by [`Server::start`].
    pub fn system_id(mut self, system_id: impl Into<String>) -> Self {
        self.config.system_id = system_id.into();
        self
    }

    /// Set how many messages of one session can wait for [`Handler::submit`] at
    /// the same time. Default: 10. From 1 to 65535: a value outside counts as the
    /// nearest one.
    ///
    /// A message over the window is refused with `ESME_RTHROTTLED`.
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

    /// Set how long a new connection has to bind, [`Handler::bind`] included.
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
        let Self { handler, config } = self;
        let resp = BindResp {
            system_id: config.system_id.clone(),
            tlvs: vec![],
        };
        resp.encode_transceiver_resp(1, CommandStatus::ESME_ROK, &mut Vec::new())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let listener = TcpListener::bind(addr).await?;
        let addr = listener.local_addr()?;
        let task = tokio::spawn(accept_loop(listener, Arc::new(handler), Arc::new(config)));
        Ok(ServerHandle { addr, task })
    }
}

/// A running server. Dropping it stops the server and closes the connections.
/// Calls of the [`Handler`] in progress still run to their end.
#[must_use = "the server stops when its handle is dropped"]
pub struct ServerHandle {
    addr: SocketAddr,
    task: JoinHandle<()>,
}

impl ServerHandle {
    /// Address that the server listens on.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }
}

impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Never ends by itself. When aborted, its connections are too.
async fn accept_loop<H: Handler>(listener: TcpListener, handler: Arc<H>, config: Arc<Config>) {
    let mut connections = JoinSet::new();
    let mut next_id = 1;
    loop {
        let accepted = tokio::select! {
            accepted = listener.accept() => accepted,
            // Forgets the connections that ended.
            Some(_) = connections.join_next() => continue,
        };
        let Ok((stream, peer_addr)) = accepted else {
            time::sleep(ACCEPT_RETRY).await;
            continue;
        };
        // PDUs are small: send them without waiting for more. Only a matter of
        // speed, so an error does not matter.
        let _ = stream.set_nodelay(true);
        connections.spawn(connection::serve(
            stream,
            peer_addr,
            next_id,
            Arc::clone(&handler),
            Arc::clone(&config),
        ));
        next_id += 1;
    }
}
