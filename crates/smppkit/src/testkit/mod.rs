//! Mock SMSC for integration tests (feature `testkit`).
//!
//! Start a server with [`MockSmsc::start`], connect an ESME under test, and
//! use [`MockSmsc::submitted`] / [`MockSmsc::deliver_receipt`] to drive and
//! inspect the session. [`MockSmsc::events`] reports everything that happens on
//! the wire, for logging or finer assertions.
//!
//! To test how the application reacts to failures, script the answers with
//! [`MockSmsc::on_submit`], [`MockSmsc::on_bind`], [`MockSmsc::on_enquire_link`]
//! and [`MockSmsc::on_unbind`]: error status, delay, no answer, disconnection.
//!
#![cfg_attr(feature = "client", doc = "```")]
#![cfg_attr(not(feature = "client"), doc = "```ignore")]
//! use smppkit::client::Client;
//! use smppkit::codec::SubmitSm;
//! use smppkit::testkit::MockSmsc;
//!
//! # #[tokio::main] async fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let smsc = MockSmsc::start().await;
//!
//! // Your application would do this part.
//! let session = Client::connect(smsc.addr())
//!     .await?
//!     .bind_transceiver("esme", "secret")
//!     .await?;
//! let sent = session.submit(SubmitSm::new("12345", "33600000000", b"hi")).await?;
//!
//! assert_eq!(smsc.submitted()[0].destination_addr, "33600000000");
//!
//! smsc.deliver_receipt(&sent.message_id).await?;
//! let receipt = session.delivers().recv().await.unwrap().delivery_receipt();
//! assert_eq!(receipt.unwrap().message_id, sent.message_id);
//! # Ok(())
//! # }
//! ```

mod receipts;
mod script;

use std::collections::BTreeMap;
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::sleep;
#[cfg(feature = "tls")]
use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

use crate::codec::{
    BindResp, CommandStatus, DataSm, DataSmResp, DecodeError, EncodeError, HEADER_LEN,
    HeaderOnlyBody, MAX_PDU_LEN, Pdu, SmppVersion, SubmitSm, SubmitSmResp, Tlv,
};
use crate::privacy::mask_receipt_text;

use receipts::ReceiptQueue;
pub use script::MockRule;
use script::{Action, Script};

// ── public types ──────────────────────────────────────────────────────────────

/// A message recorded by the mock SMSC, from a `submit_sm` or a `data_sm`.
#[derive(Debug, Clone)]
pub struct SubmittedMessage {
    /// SMSC-assigned message identifier, given in the response.
    pub message_id: String,
    /// Whether it came in a `data_sm`. Its receipt is then a `data_sm` too.
    pub data_sm: bool,
    /// `system_id` of the ESME that submitted it, from its bind request.
    pub system_id: String,
    /// TON of the source address (§5.2.5).
    pub source_addr_ton: u8,
    /// NPI of the source address (§5.2.6).
    pub source_addr_npi: u8,
    /// Source address.
    pub source_addr: String,
    /// TON of the destination address (§5.2.5).
    pub dest_addr_ton: u8,
    /// NPI of the destination address (§5.2.6).
    pub dest_addr_npi: u8,
    /// Destination address.
    pub destination_addr: String,
    /// `esm_class` of the message. With `0x40`, `short_message` starts
    /// with a user data header.
    pub esm_class: u8,
    /// `data_coding` of the message: encoding of `short_message`.
    pub data_coding: u8,
    /// Content: `short_message` of a `submit_sm`, `message_payload` TLV of a
    /// `data_sm`.
    pub short_message: Vec<u8>,
    /// When the mock received it, as `YYMMDDhhmm` in UTC.
    pub submit_date: String,
}

/// Errors returned by [`MockSmsc`] operations.
#[derive(Debug)]
pub enum MockError {
    /// The given `message_id` is not in the submitted message list.
    UnknownMessageId,
    /// The receipt cannot be encoded, for example because the ESME submitted
    /// an address longer than the spec allows.
    InvalidReceipt(EncodeError),
}

impl fmt::Display for MockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownMessageId => write!(f, "no message was given this message_id"),
            Self::InvalidReceipt(e) => write!(f, "cannot encode the receipt: {e}"),
        }
    }
}

impl std::error::Error for MockError {}

/// Something that happened on a connection to the mock SMSC.
///
/// See [`MockSmsc::events`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum MockEvent {
    /// An ESME opened a TCP connection.
    Connected {
        /// Address of the ESME.
        peer: SocketAddr,
    },
    /// A PDU was received from the ESME.
    Received {
        /// Address of the ESME.
        peer: SocketAddr,
        /// The decoded PDU. Bind requests contain the password: do not log
        /// them as is.
        pdu: Pdu,
        /// `sequence_number` of the PDU.
        sequence_number: u32,
        /// `command_status` of the PDU.
        status: CommandStatus,
    },
    /// A PDU was written to the ESME.
    Sent {
        /// Address of the ESME.
        peer: SocketAddr,
        /// The PDU.
        pdu: Pdu,
        /// `sequence_number` of the PDU.
        sequence_number: u32,
        /// `command_status` of the PDU.
        status: CommandStatus,
    },
    /// A receipt waits, because its ESME has no RX or TRX session. It is sent
    /// after the next bind of this ESME.
    ReceiptQueued {
        /// `system_id` of the ESME that submitted the message.
        system_id: String,
        /// `message_id` of the message.
        message_id: String,
    },
    /// The ESME answered a `deliver_sm` or a `data_sm` that was never sent to it,
    /// answered twice, or with the response of the other one. A response must
    /// carry the `sequence_number` of its request. The mock rejects it with a
    /// `generic_nack`.
    UnexpectedResponse {
        /// Address of the ESME.
        peer: SocketAddr,
        /// The unknown `sequence_number`.
        sequence_number: u32,
    },
    /// The ESME sent bytes that are not a valid PDU. The mock closes the
    /// connection.
    DecodeFailed {
        /// Address of the ESME.
        peer: SocketAddr,
        /// Why decoding failed.
        error: DecodeError,
    },
    /// The TLS handshake failed, for example because the ESME does not trust
    /// the certificate, or has no client certificate. The mock closes the
    /// connection.
    TlsFailed {
        /// Address of the ESME.
        peer: SocketAddr,
        /// Why the handshake failed.
        error: String,
    },
    /// The connection is closed.
    Disconnected {
        /// Address of the ESME.
        peer: SocketAddr,
    },
}

/// Stream of [`MockEvent`]s. Obtained from [`MockSmsc::events`].
pub struct MockEvents {
    rx: mpsc::UnboundedReceiver<MockEvent>,
}

impl MockEvents {
    /// Waits for the next event. Returns `None` once the mock is gone.
    pub async fn recv(&mut self) -> Option<MockEvent> {
        self.rx.recv().await
    }
}

// ── internal state ────────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum BindKind {
    Tx,
    Rx,
    Trx,
}

impl BindKind {
    fn can_submit(self) -> bool {
        matches!(self, Self::Tx | Self::Trx)
    }
    fn can_deliver(self) -> bool {
        matches!(self, Self::Rx | Self::Trx)
    }
}

/// A PDU waiting to be written to an ESME.
struct Outgoing {
    pdu: Pdu,
    sequence_number: u32,
    status: CommandStatus,
}

/// What the writer task of a connection has to do.
enum WriteCommand {
    Send(Outgoing),
    /// Close the connection.
    Close,
}

struct Session {
    bind: BindKind,
    system_id: String,
    /// The bind response is on its way: receipts can follow.
    ready: bool,
    /// Lower of the versions of the ESME and of the mock (§3.4).
    version: SmppVersion,
    /// PDUs to write to the ESME.
    tx: mpsc::UnboundedSender<WriteCommand>,
}

struct MockState {
    version: SmppVersion,
    submitted: Vec<SubmittedMessage>,
    next_message_id: u32,
    receipts: ReceiptQueue,
    /// Active sessions keyed by connection ID. Multiple connections may be
    /// bound simultaneously (e.g. a TX and an RX pair). Ordered, so that "the
    /// first active session" is always the oldest connection.
    sessions: BTreeMap<u64, Session>,
    next_conn_id: u64,
    listeners: Vec<mpsc::UnboundedSender<MockEvent>>,
    script: Script,
    mask_receipt_text: bool,
}

impl MockState {
    fn emit(&mut self, event: MockEvent) {
        self.listeners.retain(|l| l.send(event.clone()).is_ok());
    }

    /// Lets receipts go to a session, once its bind response is sent.
    fn start_receipts(&mut self, conn_id: u64) {
        if let Some(session) = self.sessions.get_mut(&conn_id) {
            session.ready = true;
            if session.bind.can_deliver() {
                let system_id = session.system_id.clone();
                self.receipts.on_bind(&system_id, &self.sessions);
            }
        }
    }

    /// Version of a session, or of the mock before the bind.
    fn version_of(&self, conn_id: u64) -> SmppVersion {
        self.sessions
            .get(&conn_id)
            .map_or(self.version, |s| s.version)
    }

    /// Records a message that is accepted, and returns its new `message_id`.
    fn record(&mut self, conn_id: u64, sm: SubmitSm, data_sm: bool) -> String {
        let system_id = self
            .sessions
            .get(&conn_id)
            .map_or(String::new(), |s| s.system_id.clone());
        let message_id = message_id(self.next_message_id, self.version_of(conn_id));
        self.next_message_id += 1;
        let short_message = if data_sm {
            sm.content().to_vec()
        } else {
            sm.short_message
        };
        self.submitted.push(SubmittedMessage {
            message_id: message_id.clone(),
            data_sm,
            system_id,
            source_addr_ton: sm.source_addr_ton,
            source_addr_npi: sm.source_addr_npi,
            source_addr: sm.source_addr,
            dest_addr_ton: sm.dest_addr_ton,
            dest_addr_npi: sm.dest_addr_npi,
            destination_addr: sm.destination_addr,
            esm_class: sm.esm_class,
            data_coding: sm.data_coding,
            short_message,
            submit_date: receipt_date(SystemTime::now()),
        });
        message_id
    }

    fn end_session(&mut self, conn_id: u64) {
        if self.sessions.remove(&conn_id).is_some() {
            self.receipts.on_session_end(conn_id, &self.sessions);
        }
    }
}

// ── MockSmsc ──────────────────────────────────────────────────────────────────

/// Minimal mock SMSC for integration tests.
///
/// Accepts `bind_transmitter`, `bind_receiver`, and `bind_transceiver` and
/// enforces SMPP 3.4 session rules (§2.1):
/// - TX sessions send messages (`submit_sm`, `data_sm`) but receive nothing.
/// - RX sessions receive receipts (`deliver_sm`, `data_sm`) but may not send
///   messages.
/// - TRX sessions do both.
///
/// Automatically answers each message with an incrementing `message_id` and
/// answers `enquire_link`, unless scripted otherwise, see [`MockRule`]. Use
/// [`MockSmsc::deliver_receipt`] to push a delivery receipt to the bound ESME.
pub struct MockSmsc {
    addr: SocketAddr,
    state: Arc<Mutex<MockState>>,
}

impl MockSmsc {
    /// Starts the mock SMSC on a random localhost port.
    pub async fn start() -> Self {
        Self::start_on("127.0.0.1:0")
            .await
            .expect("mock SMSC: bind failed")
    }

    /// Starts the mock SMSC on a given address, for example `127.0.0.1:2775`, or
    /// `[::1]:2775` for IPv6. With port 0, the system picks a free one.
    ///
    /// Returns an error if the address cannot be bound.
    pub async fn start_on<A: ToSocketAddrs>(addr: A) -> std::io::Result<Self> {
        Self::start_with(addr, SmppVersion::V3_4, Transport::Tcp).await
    }

    /// Starts a mock SMSC that only speaks SMPP 3.3, on a random localhost port.
    ///
    /// It rejects `bind_transceiver` and `data_sm` as unknown commands, never sends a TLV,
    /// ignores the ones it receives, and keeps `message_id` to 8 characters. A
    /// regular mock treats each ESME that binds with an `interface_version`
    /// below `0x34` in the same way (§3.4).
    pub async fn start_v33() -> Self {
        Self::start_with("127.0.0.1:0", SmppVersion::V3_3, Transport::Tcp)
            .await
            .expect("mock SMSC: bind failed")
    }

    /// Starts a mock SMSC that only accepts TLS, on a given address. Use
    /// `127.0.0.1:0` for a random port.
    ///
    /// The certificate, and whether the ESME needs one too, are up to `config`.
    /// rustls is re-exported as [`crate::tokio_rustls::rustls`]. Failed
    /// handshakes are reported as [`MockEvent::TlsFailed`].
    ///
    /// Returns an error if the address cannot be bound.
    #[cfg(feature = "tls")]
    pub async fn start_tls_on<A: ToSocketAddrs>(
        addr: A,
        config: Arc<ServerConfig>,
    ) -> std::io::Result<Self> {
        Self::start_with(addr, SmppVersion::V3_4, Transport::Tls(config.into())).await
    }

    async fn start_with<A: ToSocketAddrs>(
        addr: A,
        version: SmppVersion,
        transport: Transport,
    ) -> std::io::Result<Self> {
        let listener = TcpListener::bind(addr).await?;
        let addr = listener.local_addr()?;
        let state = Arc::new(Mutex::new(MockState {
            version,
            submitted: Vec::new(),
            next_message_id: 1,
            receipts: ReceiptQueue::default(),
            sessions: BTreeMap::new(),
            next_conn_id: 0,
            listeners: Vec::new(),
            script: Script::default(),
            mask_receipt_text: false,
        }));
        let bg_state = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                let s = Arc::clone(&bg_state);
                let conn_id = {
                    let mut st = s.lock().unwrap();
                    let id = st.next_conn_id;
                    st.next_conn_id += 1;
                    id
                };
                tokio::spawn(transport.clone().serve(stream, peer, s, conn_id));
            }
        });
        Ok(Self { addr, state })
    }

    /// TCP port the mock is listening on.
    pub fn port(&self) -> u16 {
        self.addr.port()
    }

    /// Socket address of the mock SMSC.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns a stream of everything that happens from now on, on all
    /// connections. Call it before connecting an ESME to miss nothing.
    pub fn events(&self) -> MockEvents {
        let (tx, rx) = mpsc::unbounded_channel();
        self.state.lock().unwrap().listeners.push(tx);
        MockEvents { rx }
    }

    /// Returns all messages accepted so far. A message refused with an error status
    /// is not one of them.
    pub fn submitted(&self) -> Vec<SubmittedMessage> {
        self.state.lock().unwrap().submitted.clone()
    }

    /// With `true`, the next receipts carry `text:XXXXX` instead of the start of
    /// the message, like those of an SMSC that hides contents.
    ///
    /// [`submitted`](Self::submitted) still gives the messages in full.
    pub fn mask_receipt_text(&self, mask: bool) {
        self.state.lock().unwrap().mask_receipt_text = mask;
    }

    /// Sends a delivery receipt to the bound ESME for the given `message_id`: a
    /// `deliver_sm` for a `submit_sm`, a `data_sm` for a `data_sm`.
    ///
    /// In a `data_sm`, the text of the receipt is in the `message_payload` TLV.
    /// The `receipted_message_id` and `message_state` TLVs are there too.
    ///
    /// The source address of the receipt is the original
    /// `destination_addr` and the destination address is the original
    /// `source_addr`, with their TON and NPI, matching standard SMSC
    /// delivery-receipt semantics.
    ///
    /// The receipt goes to the ESME that submitted the message: to its oldest RX
    /// or TRX session, recognised by its `system_id`. Without such a session, it
    /// waits for the next bind ([`MockEvent::ReceiptQueued`]).
    ///
    /// A receipt is sent again until the ESME accepts it: at once on another
    /// session, or else after the next bind, if the connection closes before the
    /// response; after the next bind if the ESME answers with an error.
    /// As with a real SMSC, the ESME can therefore get the same receipt twice.
    pub async fn deliver_receipt(&self, message_id: &str) -> Result<(), MockError> {
        let mut guard = self.state.lock().unwrap();
        let state = &mut *guard;
        let msg = state
            .submitted
            .iter()
            .find(|m| m.message_id == message_id)
            .ok_or(MockError::UnknownMessageId)?;

        // Appendix B format; `text` is the first 20 bytes of the message.
        let mut short_message = format!(
            "id:{message_id} sub:001 dlvrd:001 submit date:{} done date:{} \
             stat:DELIVRD err:000 text:",
            msg.submit_date,
            receipt_date(SystemTime::now()),
        )
        .into_bytes();
        short_message.extend(msg.short_message.iter().take(20));
        if state.mask_receipt_text {
            short_message = mask_receipt_text(&short_message);
        }

        let system_id = msg.system_id.clone();
        let mut deliver = SubmitSm::new(
            msg.destination_addr.clone(),
            msg.source_addr.clone(),
            short_message,
        )
        .source_ton_npi(msg.dest_addr_ton, msg.dest_addr_npi)
        .dest_ton_npi(msg.source_addr_ton, msg.source_addr_npi);
        deliver.esm_class = 0x04; // delivery receipt (§5.2.12)
        let receipt = if msg.data_sm {
            Pdu::DataSm(data_sm_receipt(message_id, deliver))
        } else {
            Pdu::DeliverSm(deliver)
        };
        receipt
            .encode(1, CommandStatus::ESME_ROK, &mut Vec::new())
            .map_err(MockError::InvalidReceipt)?;

        let sent = state
            .receipts
            .push(system_id.clone(), receipt, &state.sessions);
        if !sent {
            state.emit(MockEvent::ReceiptQueued {
                system_id,
                message_id: message_id.to_owned(),
            });
        }
        Ok(())
    }
}

// ── connection handler ────────────────────────────────────────────────────────

/// What the mock expects on a new TCP connection.
#[derive(Clone)]
enum Transport {
    Tcp,
    #[cfg(feature = "tls")]
    Tls(TlsAcceptor),
}

impl Transport {
    async fn serve(
        self,
        stream: TcpStream,
        peer: SocketAddr,
        state: Arc<Mutex<MockState>>,
        conn_id: u64,
    ) {
        state.lock().unwrap().emit(MockEvent::Connected { peer });
        match self {
            Self::Tcp => handle_connection(stream, peer, &state, conn_id).await,
            #[cfg(feature = "tls")]
            Self::Tls(acceptor) => match acceptor.accept(stream).await {
                Ok(stream) => handle_connection(stream, peer, &state, conn_id).await,
                Err(e) => {
                    let error = e.to_string();
                    let event = MockEvent::TlsFailed { peer, error };
                    state.lock().unwrap().emit(event);
                }
            },
        }
        let event = MockEvent::Disconnected { peer };
        state.lock().unwrap().emit(event);
    }
}

async fn handle_connection<S: AsyncRead + AsyncWrite + Send + 'static>(
    stream: S,
    peer: SocketAddr,
    state: &Arc<Mutex<MockState>>,
    conn_id: u64,
) {
    let (rd, wr) = tokio::io::split(stream);
    let (tx, rx) = mpsc::unbounded_channel();

    // Writer task — drains the channel and sends PDUs to the ESME.
    let mut writer = tokio::spawn(write_loop(wr, rx, peer, Arc::clone(state)));

    let writer_ended = tokio::select! {
        () = read_loop(BufReader::new(rd), tx, peer, state, conn_id) => false,
        // The script closed the connection, or it is broken.
        _ = &mut writer => true,
    };

    // Remove only this connection's session, then let the writer flush.
    state.lock().unwrap().end_session(conn_id);
    if !writer_ended {
        let _ = writer.await;
    }
}

/// Reads PDUs and answers them, until the ESME unbinds or disconnects.
async fn read_loop<R: AsyncRead + Unpin>(
    mut rd: R,
    tx: mpsc::UnboundedSender<WriteCommand>,
    peer: SocketAddr,
    state: &Mutex<MockState>,
    conn_id: u64,
) {
    let mut bind_kind: Option<BindKind> = None;
    // Answers that the script delays. Dropped with the connection.
    let mut delayed = JoinSet::new();

    while let Some(frame) = read_frame(&mut rd).await {
        while delayed.try_join_next().is_some() {}
        let (pdu, sequence_number, status) = match Pdu::decode(&frame) {
            Ok(r) => r,
            Err(error) => {
                let event = MockEvent::DecodeFailed { peer, error };
                state.lock().unwrap().emit(event);
                return;
            }
        };
        state.lock().unwrap().emit(MockEvent::Received {
            peer,
            pdu: pdu.clone(),
            sequence_number,
            status,
        });
        let send = |(pdu, status)| {
            WriteCommand::Send(Outgoing {
                pdu,
                sequence_number,
                status,
            })
        };

        if matches!(pdu, Pdu::DeliverSmResp(_) | Pdu::DataSmResp(_)) {
            let expected =
                state
                    .lock()
                    .unwrap()
                    .receipts
                    .on_response(conn_id, sequence_number, &pdu, status);
            if !expected {
                state.lock().unwrap().emit(MockEvent::UnexpectedResponse {
                    peer,
                    sequence_number,
                });
                let nack = send(nack(CommandStatus::ESME_RSYSERR));
                if tx.send(nack).is_err() {
                    return;
                }
            }
            continue;
        }

        let version = state.lock().unwrap().version_of(conn_id);
        if let Some(refused) = check_session_rules(&pdu, bind_kind, version) {
            if tx.send(send(refused)).is_err() {
                return;
            }
            continue;
        }

        let step = state.lock().unwrap().script.step_for(&pdu);
        let is_unbind = matches!(pdu, Pdu::Unbind(_));
        // A bind or an unbind takes effect when it is answered, and nothing can
        // be handled before that.
        let is_bind = bind_kind.is_none();
        let in_order = is_bind || is_unbind;
        if in_order && !step.delay.is_zero() {
            sleep(step.delay).await;
        }
        let command = match step.action {
            Action::Reply(status) if !status.is_ok() => Some(send(refusal(&pdu, status))),
            action => {
                let response = accept(pdu, &mut bind_kind, state, &tx, conn_id);
                match action {
                    Action::Reply(status) => Some(send((response, status))),
                    Action::NoReply => None,
                    Action::Disconnect => Some(WriteCommand::Close),
                }
            }
        };
        let Some(command) = command else { continue };
        if in_order || step.delay.is_zero() {
            let close = matches!(command, WriteCommand::Close) || is_unbind && bind_kind.is_none();
            if tx.send(command).is_err() || close {
                return;
            }
            if is_bind {
                state.lock().unwrap().start_receipts(conn_id);
            }
        } else {
            let tx = tx.clone();
            delayed.spawn(async move {
                sleep(step.delay).await;
                // Fails if the connection is closed: nothing left to answer.
                let _ = tx.send(command);
            });
        }
    }
}

/// Reads one full PDU. Returns `None` when the connection is closed or the
/// announced length is out of range.
async fn read_frame<R: AsyncReadExt + Unpin>(rd: &mut R) -> Option<Vec<u8>> {
    let mut hdr = [0u8; HEADER_LEN];
    rd.read_exact(&mut hdr).await.ok()?;
    let cmd_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let total = usize::try_from(cmd_len).ok()?;
    if total < HEADER_LEN || cmd_len > MAX_PDU_LEN {
        return None;
    }
    let mut buf = hdr.to_vec();
    buf.resize(total, 0);
    rd.read_exact(&mut buf[HEADER_LEN..]).await.ok()?;
    Some(buf)
}

async fn write_loop<W: AsyncWrite + Unpin>(
    mut wr: W,
    mut rx: mpsc::UnboundedReceiver<WriteCommand>,
    peer: SocketAddr,
    state: Arc<Mutex<MockState>>,
) {
    while let Some(WriteCommand::Send(out)) = rx.recv().await {
        let mut bytes = Vec::new();
        out.pdu
            .encode(out.sequence_number, out.status, &mut bytes)
            .expect("the mock only builds valid PDUs");
        if wr.write_all(&bytes).await.is_err() || wr.flush().await.is_err() {
            break;
        }
        state.lock().unwrap().emit(MockEvent::Sent {
            peer,
            pdu: out.pdu,
            sequence_number: out.sequence_number,
            status: out.status,
        });
    }
    let _ = wr.shutdown().await;
}

// ── PDU dispatch ──────────────────────────────────────────────────────────────

/// Returns the answer to a request that the session rules (§2.1) forbid, or that
/// the mock does not know.
fn check_session_rules(
    pdu: &Pdu,
    bind_kind: Option<BindKind>,
    version: SmppVersion,
) -> Option<(Pdu, CommandStatus)> {
    let status = match (pdu, bind_kind) {
        (Pdu::BindTransmitter(_) | Pdu::BindReceiver(_) | Pdu::BindTransceiver(_), Some(_)) => {
            CommandStatus::ESME_RALYBND
        }
        (Pdu::BindTransceiver(b), None) if !version.min(b.version()).supports_transceiver() => {
            return Some(nack(CommandStatus::ESME_RINVCMDID));
        }
        (Pdu::BindTransmitter(_) | Pdu::BindReceiver(_) | Pdu::BindTransceiver(_), None) => {
            return None;
        }
        // `data_sm` does not exist in 3.3.
        (Pdu::DataSm(_), Some(_)) if !version.supports_tlvs() => {
            return Some(nack(CommandStatus::ESME_RINVCMDID));
        }
        (Pdu::SubmitSm(_) | Pdu::DataSm(_), Some(kind)) if kind.can_submit() => return None,
        (Pdu::EnquireLink(_) | Pdu::Unbind(_), Some(_)) => return None,
        _ => CommandStatus::ESME_RINVBNDSTS,
    };
    Some(refusal(pdu, status))
}

/// Applies a request that passed [`check_session_rules`], and returns its
/// response.
fn accept(
    pdu: Pdu,
    bind_kind: &mut Option<BindKind>,
    state: &Mutex<MockState>,
    tx: &mpsc::UnboundedSender<WriteCommand>,
    conn_id: u64,
) -> Pdu {
    let mut s = state.lock().unwrap();
    match pdu {
        Pdu::BindTransmitter(ref b) | Pdu::BindReceiver(ref b) | Pdu::BindTransceiver(ref b) => {
            let version = s.version.min(b.version());
            let resp = bind_resp(version);
            let system_id = b.system_id.clone();
            let (kind, resp) = match pdu {
                Pdu::BindTransmitter(_) => (BindKind::Tx, Pdu::BindTransmitterResp(resp)),
                Pdu::BindReceiver(_) => (BindKind::Rx, Pdu::BindReceiverResp(resp)),
                _ => (BindKind::Trx, Pdu::BindTransceiverResp(resp)),
            };
            *bind_kind = Some(kind);
            s.sessions.insert(
                conn_id,
                Session {
                    bind: kind,
                    system_id,
                    ready: false,
                    version,
                    tx: tx.clone(),
                },
            );
            resp
        }
        Pdu::SubmitSm(sm) => Pdu::SubmitSmResp(SubmitSmResp {
            message_id: s.record(conn_id, sm, false),
        }),
        Pdu::DataSm(data) => Pdu::DataSmResp(DataSmResp {
            message_id: s.record(conn_id, data.into(), true),
            tlvs: vec![],
        }),
        Pdu::Unbind(_) => {
            *bind_kind = None;
            s.end_session(conn_id);
            Pdu::UnbindResp(HeaderOnlyBody)
        }
        // The session rules let nothing else through.
        _ => Pdu::EnquireLinkResp(HeaderOnlyBody),
    }
}

// ── helpers ───────────────────────────────────────────────────────────────────

fn bind_resp(version: SmppVersion) -> BindResp {
    let mut tlvs = vec![];
    if version.supports_tlvs() {
        tlvs.push(Tlv {
            tag: Tlv::SC_INTERFACE_VERSION,
            value: vec![version.interface_version()],
        });
    }
    BindResp {
        system_id: "MockSMSC".to_owned(),
        tlvs,
    }
}

/// The receipt of a `data_sm`, from the one that a `submit_sm` would get.
fn data_sm_receipt(message_id: &str, deliver: SubmitSm) -> DataSm {
    DataSm {
        source_addr_ton: deliver.source_addr_ton,
        source_addr_npi: deliver.source_addr_npi,
        dest_addr_ton: deliver.dest_addr_ton,
        dest_addr_npi: deliver.dest_addr_npi,
        esm_class: deliver.esm_class,
        tlvs: vec![
            Tlv {
                tag: Tlv::RECEIPTED_MESSAGE_ID,
                value: [message_id.as_bytes(), b"\0"].concat(),
            },
            Tlv {
                tag: Tlv::MESSAGE_STATE,
                value: vec![2], // DELIVERED (§5.2.28)
            },
            Tlv {
                tag: Tlv::MESSAGE_PAYLOAD,
                value: deliver.short_message,
            },
        ],
        ..DataSm::new(deliver.source_addr, deliver.destination_addr, "")
    }
}

/// At most 8 characters on a 3.3 session (§3.4).
fn message_id(n: u32, version: SmppVersion) -> String {
    match version {
        SmppVersion::V3_3 => (n % 100_000_000).to_string(),
        _ => n.to_string(),
    }
}

/// Refuses a request with its own response PDU. `generic_nack` is only for a
/// command that the mock does not know (§4.3).
fn refusal(request: &Pdu, status: CommandStatus) -> (Pdu, CommandStatus) {
    let bind_resp = BindResp {
        system_id: String::new(),
        tlvs: vec![],
    };
    let response = match request {
        Pdu::BindTransmitter(_) => Pdu::BindTransmitterResp(bind_resp),
        Pdu::BindReceiver(_) => Pdu::BindReceiverResp(bind_resp),
        Pdu::BindTransceiver(_) => Pdu::BindTransceiverResp(bind_resp),
        Pdu::SubmitSm(_) => Pdu::SubmitSmResp(SubmitSmResp {
            message_id: String::new(),
        }),
        Pdu::DataSm(_) => Pdu::DataSmResp(DataSmResp::default()),
        Pdu::EnquireLink(_) => Pdu::EnquireLinkResp(HeaderOnlyBody),
        Pdu::Unbind(_) => Pdu::UnbindResp(HeaderOnlyBody),
        _ => return nack(CommandStatus::ESME_RINVCMDID),
    };
    (response, status)
}

fn nack(status: CommandStatus) -> (Pdu, CommandStatus) {
    (Pdu::GenericNack(HeaderOnlyBody), status)
}

/// Formats a time as `YYMMDDhhmm` in UTC (Appendix B).
fn receipt_date(time: SystemTime) -> String {
    let secs = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (hour, minute) = (secs / 3600 % 24, secs / 60 % 60);
    // Days to civil date. Years start in March, so that the leap day comes last.
    let days = secs / 86_400 + 719_468; // since 0000-03-01
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = (shifted_month + 2) % 12 + 1;
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    format!("{:02}{month:02}{day:02}{hour:02}{minute:02}", year % 100)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn receipt_dates() {
        for (secs, expected) in [
            (0, "7001010000"),
            (951_782_340, "0002282359"),   // the day before a leap day
            (951_782_400, "0002290000"),   // 2000-02-29
            (1_798_761_599, "2612312359"), // last second of 2026
            (1_798_761_600, "2701010000"),
        ] {
            assert_eq!(
                receipt_date(UNIX_EPOCH + Duration::from_secs(secs)),
                expected
            );
        }
    }

    #[test]
    fn message_id_length_limit() {
        assert_eq!(message_id(99_999_999, SmppVersion::V3_3), "99999999");
        assert_eq!(message_id(100_000_001, SmppVersion::V3_3), "1");
        assert_eq!(message_id(100_000_001, SmppVersion::V3_4), "100000001");
    }
}
