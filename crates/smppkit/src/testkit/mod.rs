//! Mock SMSC for integration tests (feature `testkit`).
//!
//! Start a server with [`MockSmsc::start`], connect an ESME under test, and
//! use [`MockSmsc::submitted`] / [`MockSmsc::deliver_receipt`] to drive and
//! inspect the session.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use crate::codec::{BindResp, CommandStatus, HeaderOnlyBody, Pdu, SubmitSm, SubmitSmResp};

// ── public types ──────────────────────────────────────────────────────────────

/// A `submit_sm` PDU recorded by the mock SMSC.
#[derive(Debug, Clone)]
pub struct SubmittedMessage {
    /// SMSC-assigned message identifier (echoed in `submit_sm_resp`).
    pub message_id: String,
    /// Source address from the `submit_sm`.
    pub source_addr: String,
    /// Destination address from the `submit_sm`.
    pub destination_addr: String,
    /// Short message content from the `submit_sm`.
    pub short_message: Vec<u8>,
}

/// Errors returned by [`MockSmsc`] operations.
#[derive(Debug)]
pub enum MockError {
    /// No ESME is currently bound as a receiver or transceiver.
    NoActiveSession,
    /// The given `message_id` is not in the submitted message list.
    UnknownMessageId,
    /// The outbound write channel is closed (connection dropped).
    SendFailed,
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

struct Session {
    bind: BindKind,
    /// Encoded PDU bytes to write to the ESME.
    tx: mpsc::Sender<Vec<u8>>,
}

struct MockState {
    submitted: Vec<SubmittedMessage>,
    next_message_id: u32,
    next_sequence: u32,
    /// Active sessions keyed by connection ID. Multiple connections may be
    /// bound simultaneously (e.g. a TX and an RX pair).
    sessions: HashMap<u64, Session>,
    next_conn_id: u64,
}

// ── MockSmsc ──────────────────────────────────────────────────────────────────

/// Minimal mock SMSC for integration tests.
///
/// Accepts `bind_transmitter`, `bind_receiver`, and `bind_transceiver` and
/// enforces SMPP 3.4 session rules (§2.1):
/// - TX sessions may send `submit_sm`; they do not receive `deliver_sm`.
/// - RX sessions receive `deliver_sm`; they may not send `submit_sm`.
/// - TRX sessions may both send `submit_sm` and receive `deliver_sm`.
///
/// Automatically answers `submit_sm` with an incrementing `message_id` and
/// answers `enquire_link`. Use [`MockSmsc::deliver_receipt`] to push a
/// `deliver_sm` delivery receipt to the bound ESME.
pub struct MockSmsc {
    port: u16,
    state: Arc<Mutex<MockState>>,
}

impl MockSmsc {
    /// Starts the mock SMSC on a random localhost port.
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("mock SMSC: bind failed");
        let port = listener
            .local_addr()
            .expect("mock SMSC: no local addr")
            .port();
        let state = Arc::new(Mutex::new(MockState {
            submitted: Vec::new(),
            next_message_id: 1,
            next_sequence: 1,
            sessions: HashMap::new(),
            next_conn_id: 0,
        }));
        let bg_state = Arc::clone(&state);
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let s = Arc::clone(&bg_state);
                let conn_id = {
                    let mut st = s.lock().unwrap();
                    let id = st.next_conn_id;
                    st.next_conn_id += 1;
                    id
                };
                tokio::spawn(handle_connection(stream, s, conn_id));
            }
        });
        Self { port, state }
    }

    /// TCP port the mock is listening on.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Socket address of the mock SMSC.
    pub fn addr(&self) -> std::net::SocketAddr {
        format!("127.0.0.1:{}", self.port)
            .parse()
            .expect("valid addr")
    }

    /// Returns all `submit_sm` PDUs received so far.
    pub fn submitted(&self) -> Vec<SubmittedMessage> {
        self.state.lock().unwrap().submitted.clone()
    }

    /// Sends a `deliver_sm` delivery receipt to the bound ESME for the given
    /// `message_id`.
    ///
    /// The source address of the `deliver_sm` is the original
    /// `destination_addr` and the destination address is the original
    /// `source_addr`, matching standard SMSC delivery-receipt semantics.
    ///
    /// When multiple sessions are active, the first RX or TRX session is
    /// chosen (§2.1). Returns [`MockError::NoActiveSession`] when no such
    /// session exists.
    pub async fn deliver_receipt(&self, message_id: &str) -> Result<(), MockError> {
        let (bytes, tx) = {
            let mut state = self.state.lock().unwrap();

            let tx = state
                .sessions
                .values()
                .find(|s| s.bind.can_deliver())
                .ok_or(MockError::NoActiveSession)?
                .tx
                .clone();

            let msg = state
                .submitted
                .iter()
                .find(|m| m.message_id == message_id)
                .ok_or(MockError::UnknownMessageId)?
                .clone();

            let seq = state.next_sequence;
            state.next_sequence += 1;

            let receipt = format!("id:{message_id} sub:001 dlvrd:001 stat:DELIVRD err:000");
            let mut short_message = receipt.into_bytes();
            short_message.truncate(254);

            let deliver = SubmitSm {
                service_type: String::new(),
                source_addr_ton: 1,
                source_addr_npi: 1,
                source_addr: msg.destination_addr,
                dest_addr_ton: 1,
                dest_addr_npi: 1,
                destination_addr: msg.source_addr,
                esm_class: 0x04, // delivery receipt (§5.2.12)
                protocol_id: 0,
                priority_flag: 0,
                schedule_delivery_time: String::new(),
                validity_period: String::new(),
                registered_delivery: 0,
                replace_if_present_flag: 0,
                data_coding: 0,
                sm_default_msg_id: 0,
                short_message,
                tlvs: vec![],
            };
            let mut bytes = Vec::new();
            deliver
                .encode_deliver_sm(seq, &mut bytes)
                .expect("deliver_sm encode");
            (bytes, tx)
        };
        tx.send(bytes).await.map_err(|_| MockError::SendFailed)
    }
}

// ── connection handler ────────────────────────────────────────────────────────

async fn handle_connection(
    stream: tokio::net::TcpStream,
    state: Arc<Mutex<MockState>>,
    conn_id: u64,
) {
    let (rd, wr) = stream.into_split();
    let mut rd = BufReader::new(rd);
    let (tx, rx) = mpsc::channel::<Vec<u8>>(16);

    // Writer task — drains the channel and sends bytes to the ESME.
    tokio::spawn(write_loop(wr, rx));

    let mut bind_kind: Option<BindKind> = None;

    loop {
        // ── framing: read the full PDU ────────────────────────────────────
        let mut hdr = [0u8; 16];
        if rd.read_exact(&mut hdr).await.is_err() {
            break;
        }
        let cmd_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
        let total = match usize::try_from(cmd_len) {
            Ok(n) if (16..=65_536).contains(&n) => n,
            _ => break,
        };
        let mut buf = hdr.to_vec();
        buf.resize(total, 0);
        if total > 16 && rd.read_exact(&mut buf[16..]).await.is_err() {
            break;
        }

        let (pdu, seq, _status) = match Pdu::decode(&buf) {
            Ok(r) => r,
            Err(_) => break,
        };

        // ── dispatch ──────────────────────────────────────────────────────
        let response = dispatch(pdu, seq, &mut bind_kind, &state, &tx, conn_id);

        match response {
            DispatchResult::Send(bytes) => {
                if tx.send(bytes).await.is_err() {
                    break;
                }
            }
            DispatchResult::SendAndClose(bytes) => {
                let _ = tx.send(bytes).await;
                break;
            }
            DispatchResult::None => {}
        }
    }

    // Remove only this connection's session.
    state.lock().unwrap().sessions.remove(&conn_id);
}

async fn write_loop(mut wr: tokio::net::tcp::OwnedWriteHalf, mut rx: mpsc::Receiver<Vec<u8>>) {
    while let Some(bytes) = rx.recv().await {
        if wr.write_all(&bytes).await.is_err() {
            break;
        }
    }
}

// ── PDU dispatch ──────────────────────────────────────────────────────────────

enum DispatchResult {
    None,
    Send(Vec<u8>),
    SendAndClose(Vec<u8>),
}

fn dispatch(
    pdu: Pdu,
    seq: u32,
    bind_kind: &mut Option<BindKind>,
    state: &Arc<Mutex<MockState>>,
    tx: &mpsc::Sender<Vec<u8>>,
    conn_id: u64,
) -> DispatchResult {
    match pdu {
        // ── bind ──────────────────────────────────────────────────────────
        Pdu::BindTransmitter(_) | Pdu::BindReceiver(_) | Pdu::BindTransceiver(_) => {
            if bind_kind.is_some() {
                return DispatchResult::Send(nack(seq, CommandStatus::ESME_RALYBND));
            }
            let (kind, resp_pdu) = match pdu {
                Pdu::BindTransmitter(_) => (BindKind::Tx, Pdu::BindTransmitterResp(bind_resp())),
                Pdu::BindReceiver(_) => (BindKind::Rx, Pdu::BindReceiverResp(bind_resp())),
                _ => (BindKind::Trx, Pdu::BindTransceiverResp(bind_resp())),
            };
            *bind_kind = Some(kind);

            {
                let mut s = state.lock().unwrap();
                s.sessions.insert(
                    conn_id,
                    Session {
                        bind: kind,
                        tx: tx.clone(),
                    },
                );
            }

            DispatchResult::Send(encode(resp_pdu, seq, CommandStatus::ESME_ROK))
        }

        // ── submit_sm ─────────────────────────────────────────────────────
        Pdu::SubmitSm(ref sm) => {
            match bind_kind {
                Some(bk) if bk.can_submit() => {}
                Some(_) => return DispatchResult::Send(nack(seq, CommandStatus::ESME_RINVBNDSTS)),
                None => return DispatchResult::Send(nack(seq, CommandStatus::ESME_RINVBNDSTS)),
            };

            let bytes = {
                let mut s = state.lock().unwrap();
                let msg_id = s.next_message_id.to_string();
                s.next_message_id += 1;
                s.submitted.push(SubmittedMessage {
                    message_id: msg_id.clone(),
                    source_addr: sm.source_addr.clone(),
                    destination_addr: sm.destination_addr.clone(),
                    short_message: sm.short_message.clone(),
                });
                let resp = Pdu::SubmitSmResp(SubmitSmResp {
                    message_id: msg_id,
                    tlvs: vec![],
                });
                encode(resp, seq, CommandStatus::ESME_ROK)
            };
            DispatchResult::Send(bytes)
        }

        // ── enquire_link ──────────────────────────────────────────────────
        Pdu::EnquireLink(_) => {
            if bind_kind.is_none() {
                return DispatchResult::Send(nack(seq, CommandStatus::ESME_RINVBNDSTS));
            }
            DispatchResult::Send(encode(
                Pdu::EnquireLinkResp(HeaderOnlyBody),
                seq,
                CommandStatus::ESME_ROK,
            ))
        }

        // ── unbind ────────────────────────────────────────────────────────
        Pdu::Unbind(_) => {
            if bind_kind.is_none() {
                return DispatchResult::Send(nack(seq, CommandStatus::ESME_RINVBNDSTS));
            }
            *bind_kind = None;
            state.lock().unwrap().sessions.remove(&conn_id);
            DispatchResult::SendAndClose(encode(
                Pdu::UnbindResp(HeaderOnlyBody),
                seq,
                CommandStatus::ESME_ROK,
            ))
        }

        // ── deliver_sm_resp (from ESME) ───────────────────────────────────
        Pdu::DeliverSmResp(_) => DispatchResult::None,

        // ── anything else ─────────────────────────────────────────────────
        _ => {
            let status = if bind_kind.is_none() {
                CommandStatus::ESME_RINVBNDSTS
            } else {
                CommandStatus::ESME_RINVCMDID
            };
            DispatchResult::Send(nack(seq, status))
        }
    }
}

// ── helpers ───────────────────────────────────────────────────────────────────

fn bind_resp() -> BindResp {
    BindResp {
        system_id: "MockSMSC".to_owned(),
        tlvs: vec![],
    }
}

fn nack(seq: u32, status: CommandStatus) -> Vec<u8> {
    encode(Pdu::GenericNack(HeaderOnlyBody), seq, status)
}

fn encode(pdu: Pdu, seq: u32, status: CommandStatus) -> Vec<u8> {
    let mut out = Vec::new();
    pdu.encode(seq, status, &mut out).expect("encode");
    out
}
