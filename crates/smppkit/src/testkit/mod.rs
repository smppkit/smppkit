//! Mock SMSC for integration tests (feature `testkit`).
//!
//! Start a server with [`MockSmsc::start`], connect an ESME under test, and
//! use [`MockSmsc::submitted`] / [`MockSmsc::deliver_receipt`] to drive and
//! inspect the session. [`MockSmsc::events`] reports everything that happens on
//! the wire, for logging or finer assertions.
//!
//! To test how the application reacts to failures, script the answers with
//! [`MockSmsc::on_submit`], [`MockSmsc::on_bind`], [`MockSmsc::on_enquire_link`]
//! and the other `on_*` methods: error status, delay, no answer, disconnection.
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

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream, ToSocketAddrs};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio::time::sleep;
#[cfg(feature = "tls")]
use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

use crate::codec::{
    BindResp, BroadcastSm, BroadcastSmResp, CancelBroadcastSm, CancelSm, CommandId, CommandStatus,
    DataCoding, DataSm, DataSmResp, DecodeError, Destination, EncodeError, EsmClass,
    HeaderOnlyBody, MAX_PDU_LEN, Pdu, QueryBroadcastSmResp, QuerySmResp, ReplaceSm, SmppVersion,
    SubmitMulti, SubmitMultiResp, SubmitSm, SubmitSmResp, Tlv,
};
use crate::privacy::mask_receipt_text;
use crate::receipt::{DeliveryReceipt, MessageState, format_absolute_time, format_date};
use crate::session::{Incoming, body_error, encode_pdu, read_pdu};

use receipts::ReceiptQueue;
pub use script::MockRule;
use script::{Action, Script};

// ── public types ──────────────────────────────────────────────────────────────

/// A message recorded by the mock SMSC, from a `submit_sm` or a `data_sm`, or for one
/// destination of a `submit_multi`.
#[derive(Debug, Clone)]
pub struct SubmittedMessage {
    /// SMSC-assigned message identifier, given in the response. The same one for all
    /// the destinations of a `submit_multi`.
    pub message_id: String,
    /// Whether it came in a `data_sm`. Its receipt is then a `data_sm` too.
    pub data_sm: bool,
    /// `system_id` of the ESME that submitted it, from its bind request.
    pub system_id: String,
    /// `service_type` of the message, often empty.
    pub service_type: String,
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
    /// Destination address, or the name of a distribution list.
    pub destination_addr: String,
    /// Whether `destination_addr` is the name of a distribution list, in a
    /// `submit_multi`.
    pub distribution_list: bool,
    /// `esm_class` of the message. With [`EsmClass::UDHI`],
    /// `short_message` starts with a user data header.
    pub esm_class: EsmClass,
    /// `data_coding` of the message: encoding of `short_message`.
    pub data_coding: DataCoding,
    /// Content: `short_message` of a `submit_sm`, `message_payload` TLV of a
    /// `data_sm`. After a replacement, the new one.
    pub short_message: Vec<u8>,
    /// The contents that a `replace_sm` replaced, oldest first.
    pub replaced: Vec<Vec<u8>>,
    /// `ENROUTE` at first, `DELIVERED` after [`MockSmsc::deliver_receipt`], or `DELETED`
    /// if the ESME cancelled it.
    pub state: MessageState,
    /// When it was delivered or cancelled, as in `query_sm_resp`. Empty before.
    pub final_date: String,
    /// When the mock received it, as `YYMMDDhhmm` in UTC.
    pub submit_date: String,
}

impl SubmittedMessage {
    fn is_from(&self, source: (u8, u8, &str)) -> bool {
        source
            == (
                self.source_addr_ton,
                self.source_addr_npi,
                &*self.source_addr,
            )
    }

    /// Neither delivered nor cancelled yet.
    fn is_pending(&self) -> bool {
        self.state == MessageState::Enroute
    }

    /// Whether a cancellation without a `message_id` is about this one (§4.9).
    fn is_in_group(&self, cancel: &CancelSm) -> bool {
        let destination = (
            self.dest_addr_ton,
            self.dest_addr_npi,
            &self.destination_addr,
        );
        self.is_from((
            cancel.source_addr_ton,
            cancel.source_addr_npi,
            &cancel.source_addr,
        )) && destination
            == (
                cancel.dest_addr_ton,
                cancel.dest_addr_npi,
                &cancel.destination_addr,
            )
            && (cancel.service_type.is_empty() || cancel.service_type == self.service_type)
    }

    fn end(&mut self, state: MessageState) {
        self.state = state;
        self.final_date = format_absolute_time(SystemTime::now());
    }

    /// The receipt to send now: the message is delivered, unless it ended before.
    fn receipt(&self, mask_text: bool) -> Result<Pdu, EncodeError> {
        let state = if self.is_pending() {
            MessageState::Delivered
        } else {
            self.state.clone()
        };
        let mut text = DeliveryReceipt {
            submit_date: Some(self.submit_date.clone()),
            done_date: Some(format_date(SystemTime::now())),
            // The first 20 bytes of the message (Appendix B).
            text: Some(self.short_message.iter().take(20).copied().collect()),
            ..DeliveryReceipt::new(&self.message_id, state.clone())
        }
        .to_text();
        if mask_text {
            text = mask_receipt_text(&text);
        }
        let mut deliver = SubmitSm::new(&self.destination_addr, &self.source_addr, text)
            .source_ton_npi(self.dest_addr_ton, self.dest_addr_npi)
            .dest_ton_npi(self.source_addr_ton, self.source_addr_npi);
        deliver.esm_class = EsmClass::DELIVERY_RECEIPT;
        let receipt = if self.data_sm {
            Pdu::DataSm(data_sm_receipt(&self.message_id, &state, deliver))
        } else {
            Pdu::DeliverSm(deliver)
        };
        receipt.encode(1, CommandStatus::ESME_ROK, &mut Vec::new())?;
        Ok(receipt)
    }

    /// The answer to a `query_sm`.
    fn status(&self) -> QuerySmResp {
        QuerySmResp {
            final_date: self.final_date.clone(),
            ..QuerySmResp::new(&self.message_id, &self.state)
        }
    }
}

/// A `broadcast_sm` recorded by the mock SMSC.
#[derive(Debug, Clone)]
pub struct SubmittedBroadcast {
    /// SMSC-assigned message identifier, given in the response.
    pub message_id: String,
    /// `system_id` of the ESME that submitted it, from its bind request.
    pub system_id: String,
    /// The message, as received. After a replacement, the new one.
    pub broadcast: BroadcastSm,
    /// The messages that `broadcast` replaced, oldest first.
    pub replaced: Vec<BroadcastSm>,
    /// Whether the ESME cancelled it.
    pub cancelled: bool,
}

impl SubmittedBroadcast {
    /// Whether a request names this broadcast: same `message_id`, or same
    /// `user_message_reference` without one, and same source address.
    fn matches(&self, message_id: &str, source: (u8, u8, &str), tlvs: &[Tlv]) -> bool {
        let found = if message_id.is_empty() {
            let reference = tlvs.iter().find(|t| t.tag == Tlv::USER_MESSAGE_REFERENCE);
            // A replacement by `message_id` has no reference: the first one stays valid.
            let mut versions = self.replaced.iter().chain([&self.broadcast]);
            reference.is_some_and(|t| versions.any(|sm| sm.tlv_value(t.tag) == Some(&t.value)))
        } else {
            self.message_id == message_id
        };
        found && self.is_from(source)
    }

    fn is_from(&self, source: (u8, u8, &str)) -> bool {
        let sm = &self.broadcast;
        source == (sm.source_addr_ton, sm.source_addr_npi, &sm.source_addr)
    }

    /// Whether a cancellation that names no broadcast is about this one (SMPP 5.0
    /// §4.6.2).
    fn is_in_group(&self, cancel: &CancelBroadcastSm) -> bool {
        let sm = &self.broadcast;
        let content_type = cancel
            .tlvs
            .iter()
            .find(|t| t.tag == Tlv::BROADCAST_CONTENT_TYPE);
        !self.cancelled
            && self.is_from(cancel_source(cancel))
            && (cancel.service_type.is_empty() || cancel.service_type == sm.service_type)
            && content_type.is_none_or(|t| sm.tlv_value(t.tag) == Some(&t.value))
    }

    /// The answer to a query: the message is on air in every cell.
    fn status(&self) -> QueryBroadcastSmResp {
        let state = if self.cancelled {
            MessageState::Deleted
        } else {
            MessageState::Enroute
        };
        let areas = self.broadcast.areas();
        QueryBroadcastSmResp {
            message_id: self.message_id.clone(),
            tlvs: Tlv::message_state(&state)
                .into_iter()
                .chain(areas.iter().map(Tlv::broadcast_area_identifier))
                .chain(areas.iter().map(|_| Tlv::broadcast_area_success(Some(100))))
                .collect(),
        }
    }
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
    /// The ESME sent bytes that are not a valid PDU.
    ///
    /// With an invalid body, the mock refuses the request in its own response:
    /// `ESME_RINVOPTPARSTREAM` for a TLV, `ESME_RINVCMDLEN` for the rest. The
    /// session goes on, and the script does not count this request. An invalid
    /// body in a response is not answered.
    ///
    /// With an invalid `command_length`, the next PDU cannot be found: the mock
    /// closes the connection.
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
    broadcasts: Vec<SubmittedBroadcast>,
    congestion: Option<u8>,
    /// By phone number, see [`MockSmsc::refuse_destination`].
    refused: HashMap<String, CommandStatus>,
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

    fn system_id_of(&self, conn_id: u64) -> String {
        self.sessions
            .get(&conn_id)
            .map_or(String::new(), |s| s.system_id.clone())
    }

    fn next_message_id(&mut self, conn_id: u64) -> String {
        let message_id = message_id(self.next_message_id, self.version_of(conn_id));
        self.next_message_id += 1;
        message_id
    }

    /// Records a new broadcast, and returns its `message_id`.
    fn record_broadcast(&mut self, conn_id: u64, broadcast: BroadcastSm) -> String {
        let (message_id, system_id) = (self.next_message_id(conn_id), self.system_id_of(conn_id));
        self.broadcasts.push(SubmittedBroadcast {
            message_id: message_id.clone(),
            system_id,
            broadcast,
            replaced: Vec::new(),
            cancelled: false,
        });
        message_id
    }

    /// Replaces the broadcast that `new` names, and returns its `message_id`, which does
    /// not change. `None` if it cannot be replaced: nothing is recorded, unlike with a
    /// `submit_sm` (SMPP 5.0 §4.4.4).
    fn replace_broadcast(&mut self, conn_id: u64, new: BroadcastSm) -> Option<String> {
        // One or the other, never both (SMPP 5.0 §4.4.1.1).
        let has_reference = new.tlv_value(Tlv::USER_MESSAGE_REFERENCE).is_some();
        if has_reference && !new.message_id.is_empty() {
            return None;
        }
        let source = (new.source_addr_ton, new.source_addr_npi, &*new.source_addr);
        let old = self
            .find_broadcast(conn_id, &new.message_id, source, &new.tlvs)
            .filter(|b| !b.cancelled)?;
        old.replaced
            .push(std::mem::replace(&mut old.broadcast, new));
        Some(old.message_id.clone())
    }

    /// The broadcast that a request names, if the same ESME sent it. The
    /// latest one if a reference was used twice (SMPP 5.0 §4.6.1).
    fn find_broadcast(
        &mut self,
        conn_id: u64,
        message_id: &str,
        source: (u8, u8, &str),
        tlvs: &[Tlv],
    ) -> Option<&mut SubmittedBroadcast> {
        let system_id = self.system_id_of(conn_id);
        self.broadcasts
            .iter_mut()
            .rev()
            .find(|b| b.system_id == system_id && b.matches(message_id, source, tlvs))
    }

    /// Cancels the broadcasts that a request is about. `false` if there is none.
    fn cancel_broadcasts(&mut self, conn_id: u64, cancel: &CancelBroadcastSm) -> bool {
        let has_reference = cancel
            .tlvs
            .iter()
            .any(|t| t.tag == Tlv::USER_MESSAGE_REFERENCE);
        if !cancel.message_id.is_empty() || has_reference {
            let source = cancel_source(cancel);
            let found = self.find_broadcast(conn_id, &cancel.message_id, source, &cancel.tlvs);
            return found.map(|b| b.cancelled = true).is_some();
        }
        let system_id = self.system_id_of(conn_id);
        let mut any = false;
        for broadcast in &mut self.broadcasts {
            if broadcast.system_id == system_id && broadcast.is_in_group(cancel) {
                broadcast.cancelled = true;
                any = true;
            }
        }
        any
    }

    /// The message that a request names, if the same ESME sent it, from the same source
    /// address. Several ones for a `submit_multi`: one per destination.
    fn find_messages<'a>(
        &'a mut self,
        conn_id: u64,
        message_id: &'a str,
        source: (u8, u8, &'a str),
    ) -> impl Iterator<Item = &'a mut SubmittedMessage> {
        let system_id = self.system_id_of(conn_id);
        self.submitted.iter_mut().filter(move |m| {
            m.message_id == message_id && m.system_id == system_id && m.is_from(source)
        })
    }

    /// Cancels the messages that a request is about. `false` if there is none.
    fn cancel_messages(&mut self, conn_id: u64, cancel: &CancelSm) -> bool {
        if !cancel.message_id.is_empty() {
            let source = (
                cancel.source_addr_ton,
                cancel.source_addr_npi,
                &*cancel.source_addr,
            );
            let count = self
                .find_messages(conn_id, &cancel.message_id, source)
                .filter(|m| m.is_pending())
                .map(|m| m.end(MessageState::Deleted))
                .count();
            return count > 0;
        }
        let system_id = self.system_id_of(conn_id);
        let mut any = false;
        for message in &mut self.submitted {
            if message.system_id == system_id && message.is_pending() && message.is_in_group(cancel)
            {
                message.end(MessageState::Deleted);
                any = true;
            }
        }
        any
    }

    /// Replaces the content of a message. `false` if it cannot be replaced.
    fn replace_message(&mut self, conn_id: u64, replace: ReplaceSm) -> bool {
        // Before 5.0, `replace_sm` has no TLV: ignored (§3.3).
        let content = if self.version_of(conn_id) >= SmppVersion::V5_0 {
            replace.content().to_vec()
        } else {
            replace.short_message
        };
        let source = (
            replace.source_addr_ton,
            replace.source_addr_npi,
            &*replace.source_addr,
        );
        let count = self
            .find_messages(conn_id, &replace.message_id, source)
            .filter(|m| m.is_pending())
            .map(|m| {
                let old = std::mem::replace(&mut m.short_message, content.clone());
                m.replaced.push(old);
            })
            .count();
        count > 0
    }

    /// Records a message that is accepted, and returns its new `message_id`.
    fn record(&mut self, conn_id: u64, sm: SubmitSm, data_sm: bool) -> String {
        let message_id = self.next_message_id(conn_id);
        self.add_message(conn_id, message_id.clone(), sm, data_sm, false);
        message_id
    }

    /// Records a `submit_multi` for each destination that is not refused, and returns its
    /// answer.
    fn record_multi(
        &mut self,
        conn_id: u64,
        multi: &SubmitMulti,
    ) -> (SubmitMultiResp, CommandStatus) {
        let (mut accepted, mut unsuccessful) = (Vec::new(), Vec::new());
        for destination in &multi.destinations {
            let refusal = match destination {
                Destination::Address { addr, .. } => self.refused.get(addr),
                Destination::DistributionList(_) => None,
            };
            match refusal.and_then(|&status| destination.refused(status)) {
                Some(refused) => unsuccessful.push(refused),
                None => accepted.push(destination),
            }
        }
        let mut resp = SubmitMultiResp {
            unsuccessful,
            ..Default::default()
        };
        if accepted.is_empty() {
            return (resp, CommandStatus::ESME_RSUBMITFAIL);
        }
        resp.message_id = self.next_message_id(conn_id);
        for destination in accepted {
            let is_list = matches!(destination, Destination::DistributionList(_));
            let sm = multi.to_message(destination);
            self.add_message(conn_id, resp.message_id.clone(), sm, false, is_list);
        }
        (resp, CommandStatus::ESME_ROK)
    }

    fn add_message(
        &mut self,
        conn_id: u64,
        message_id: String,
        sm: SubmitSm,
        data_sm: bool,
        distribution_list: bool,
    ) {
        let system_id = self.system_id_of(conn_id);
        let short_message = if data_sm {
            sm.content().to_vec()
        } else {
            sm.short_message
        };
        self.submitted.push(SubmittedMessage {
            message_id,
            data_sm,
            system_id,
            service_type: sm.service_type,
            source_addr_ton: sm.source_addr_ton,
            source_addr_npi: sm.source_addr_npi,
            source_addr: sm.source_addr,
            dest_addr_ton: sm.dest_addr_ton,
            dest_addr_npi: sm.dest_addr_npi,
            destination_addr: sm.destination_addr,
            distribution_list,
            esm_class: sm.esm_class,
            data_coding: sm.data_coding,
            short_message,
            replaced: Vec::new(),
            state: MessageState::Enroute,
            final_date: String::new(),
            submit_date: format_date(SystemTime::now()),
        });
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
/// - TX sessions send messages (`submit_sm`, `submit_multi`, `data_sm`, and in SMPP 5.0
///   `broadcast_sm`) but receive nothing.
/// - RX sessions receive receipts (`deliver_sm`, `data_sm`) but may not send
///   messages.
/// - TRX sessions do both.
///
/// Automatically answers each message with an incrementing `message_id`, and
/// answers `enquire_link`, `query_sm`, `cancel_sm` and `replace_sm`, unless scripted
/// otherwise, see [`MockRule`]. Use [`MockSmsc::deliver_receipt`] to push a delivery
/// receipt to the bound ESME.
///
/// It speaks SMPP 5.0, 3.4 and 3.3: each session is in the version that the ESME
/// asks for. See [`MockSmsc::start_v34`] and [`MockSmsc::start_v33`] for an older
/// SMSC.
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
        Self::start_with(addr, SmppVersion::V5_0, Transport::Tcp).await
    }

    /// Starts a mock SMSC that does not know SMPP 5.0, on a random localhost port.
    ///
    /// An ESME that asks for SMPP 5.0 gets a 3.4 session, and the broadcast requests
    /// are unknown commands.
    pub async fn start_v34() -> Self {
        Self::start_with("127.0.0.1:0", SmppVersion::V3_4, Transport::Tcp)
            .await
            .expect("mock SMSC: bind failed")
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
        Self::start_with(addr, SmppVersion::V5_0, Transport::Tls(config.into())).await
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
            broadcasts: Vec::new(),
            congestion: None,
            refused: HashMap::new(),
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
    ///
    /// The mock answers `query_sm`, `cancel_sm` and `replace_sm` by itself, and
    /// [`SubmittedMessage`] shows the result. A message is on its way (`ENROUTE`) until
    /// [`deliver_receipt`](Self::deliver_receipt) or a cancellation: after that, it can
    /// only be queried. It is found by its `message_id`, for the ESME that sent it, with
    /// the same source address. A cancellation without a `message_id` is for all the
    /// messages between its two addresses. When there is nothing to act on, the answer is
    /// `ESME_RQUERYFAIL`, `ESME_RCANCELFAIL` or `ESME_RREPLACEFAIL`.
    ///
    /// A `submit_multi` gives one message per destination, all with the same `message_id`.
    /// A receipt, a cancellation or a replacement is for all of them, and a query gives the
    /// state of the first one. The mock does not know the members of a distribution list:
    /// it is one message, with the name of the list.
    pub fn submitted(&self) -> Vec<SubmittedMessage> {
        self.state.lock().unwrap().submitted.clone()
    }

    /// Returns all broadcasts accepted so far, cancelled ones included.
    ///
    /// The mock answers `query_broadcast_sm` and `cancel_broadcast_sm` by itself. A
    /// broadcast is on air (`ENROUTE`) in all its areas until it is cancelled
    /// (`DELETED`). It is found by its `message_id`, or by its
    /// `user_message_reference`, for the ESME that sent it. A cancellation without any
    /// of them is for all the broadcasts of its source address.
    ///
    /// A broadcast without one of its mandatory TLVs is refused with
    /// `ESME_RMISSINGOPTPARAM`.
    ///
    /// With `replace_if_present_flag` 1, a broadcast replaces the one that it names, by
    /// `message_id` or by `user_message_reference`, and keeps its `message_id`. If there
    /// is none, if it is cancelled, or if both are given, the answer is
    /// `ESME_RBCASTFAIL`.
    pub fn broadcasts(&self) -> Vec<SubmittedBroadcast> {
        self.state.lock().unwrap().broadcasts.clone()
    }

    /// Refuses the next messages to this phone number with this status, or accepts them
    /// again with [`CommandStatus::ESME_ROK`].
    ///
    /// In a `submit_multi`, only this destination is refused: it is in the `unsuccessful`
    /// list of the response. If all of them are, the answer is `ESME_RSUBMITFAIL`.
    ///
    #[cfg_attr(feature = "client", doc = "```")]
    #[cfg_attr(not(feature = "client"), doc = "```ignore")]
    /// use smppkit::client::Client;
    /// use smppkit::codec::{CommandStatus, SubmitMulti, SubmitSm};
    /// use smppkit::testkit::MockSmsc;
    ///
    /// # #[tokio::main] async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let smsc = MockSmsc::start().await;
    /// smsc.refuse_destination("33600000001", CommandStatus::ESME_RINVDSTADR);
    ///
    /// let session = Client::connect(smsc.addr())
    ///     .await?
    ///     .bind_transceiver("esme", "secret")
    ///     .await?;
    /// let message = SubmitSm::new("12345", "", b"hi");
    /// let multi = SubmitMulti::from_message(message, ["33600000000", "33600000001"]);
    /// let resp = session.submit_multi(multi).await?;
    /// assert_eq!(resp.unsuccessful[0].destination_addr, "33600000001");
    /// assert_eq!(smsc.submitted().len(), 1);
    /// # Ok(())
    /// # }
    /// ```
    pub fn refuse_destination(&self, number: impl Into<String>, status: CommandStatus) {
        let refused = &mut self.state.lock().unwrap().refused;
        if status.is_ok() {
            refused.remove(&number.into());
        } else {
            refused.insert(number.into(), status);
        }
    }

    /// Adds `congestion_state` to the next responses to messages, on SMPP 5.0
    /// sessions: from 0 (idle) to 100 (congested), see
    /// [`Tlv::congestion_state`]. `None`, the default, stops.
    ///
    /// This is only what the mock says: it still accepts every message.
    pub fn congestion_state(&self, percentage: impl Into<Option<u8>>) {
        self.state.lock().unwrap().congestion = percentage.into();
    }

    /// With `true`, the next receipts carry `text:XXXXX` instead of the start of
    /// the message, like those of an SMSC that hides contents.
    ///
    /// [`submitted`](Self::submitted) still gives the messages in full.
    pub fn mask_receipt_text(&self, mask: bool) {
        self.state.lock().unwrap().mask_receipt_text = mask;
    }

    /// Sends a delivery receipt to the bound ESME for the given `message_id`: a
    /// `deliver_sm` for a `submit_sm`, a `data_sm` for a `data_sm`, a `deliver_sm` per
    /// destination for a `submit_multi`.
    ///
    /// The message is then delivered (`DELIVRD`). If the ESME cancelled it, the receipt
    /// says so (`DELETED`).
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
        let mask = state.mask_receipt_text;
        let messages = || {
            state
                .submitted
                .iter()
                .filter(|m| m.message_id == message_id)
        };
        let receipts = messages()
            .map(|m| Ok((m.system_id.clone(), m.receipt(mask)?)))
            .collect::<Result<Vec<_>, _>>()
            .map_err(MockError::InvalidReceipt)?;
        if receipts.is_empty() {
            return Err(MockError::UnknownMessageId);
        }
        for message in &mut state.submitted {
            if message.message_id == message_id && message.is_pending() {
                message.end(MessageState::Delivered);
            }
        }
        for (system_id, receipt) in receipts {
            let sent = state
                .receipts
                .push(system_id.clone(), receipt, &state.sessions);
            if !sent {
                state.emit(MockEvent::ReceiptQueued {
                    system_id,
                    message_id: message_id.to_owned(),
                });
            }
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

    while let Ok(incoming) = read_pdu(&mut rd, MAX_PDU_LEN).await {
        while delayed.try_join_next().is_some() {}
        let (pdu, sequence_number, status) = match incoming {
            Incoming::Pdu(pdu, seq, status) => (pdu, seq, status),
            Incoming::TooLong(header) => {
                let error = DecodeError::InvalidLength(header.command_length);
                return decode_failed(state, peer, error);
            }
            Incoming::Invalid(error) => return decode_failed(state, peer, error),
            Incoming::InvalidBody(header, error) => {
                let status = body_error(&error);
                decode_failed(state, peer, error);
                let version = state.lock().unwrap().version_of(conn_id);
                let refused = refuse_invalid(header.command_id, status, bind_kind, version);
                if let Some((pdu, status)) = refused {
                    let refused = WriteCommand::Send(Outgoing {
                        pdu,
                        sequence_number: header.sequence_number,
                        status,
                    });
                    if tx.send(refused).is_err() {
                        return;
                    }
                }
                continue;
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
            Action::Reply(status) if !status.is_ok() => Some(send(with_congestion(
                refusal(pdu.command_id(), status),
                state,
                conn_id,
            ))),
            action => {
                let answer = accept(pdu, &mut bind_kind, state, &tx, conn_id);
                match action {
                    Action::Reply(_) => Some(send(with_congestion(answer, state, conn_id))),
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

fn decode_failed(state: &Mutex<MockState>, peer: SocketAddr, error: DecodeError) {
    let event = MockEvent::DecodeFailed { peer, error };
    state.lock().unwrap().emit(event);
}

async fn write_loop<W: AsyncWrite + Unpin>(
    mut wr: W,
    mut rx: mpsc::UnboundedReceiver<WriteCommand>,
    peer: SocketAddr,
    state: Arc<Mutex<MockState>>,
) {
    while let Some(WriteCommand::Send(out)) = rx.recv().await {
        let bytes = encode_pdu(&out.pdu, out.sequence_number, out.status, MAX_PDU_LEN)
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
        (pdu, Some(_)) if is_too_recent(pdu.command_id(), version) => {
            return Some(nack(CommandStatus::ESME_RINVCMDID));
        }
        (
            Pdu::SubmitSm(_)
            | Pdu::DataSm(_)
            | Pdu::SubmitMulti(_)
            | Pdu::QuerySm(_)
            | Pdu::CancelSm(_)
            | Pdu::ReplaceSm(_),
            Some(kind),
        ) if kind.can_submit() => return None,
        (pdu, Some(kind)) if pdu.command_id().is_broadcast_request() && kind.can_submit() => {
            return None;
        }
        (Pdu::EnquireLink(_) | Pdu::Unbind(_), Some(_)) => return None,
        _ => CommandStatus::ESME_RINVBNDSTS,
    };
    Some(refusal(pdu.command_id(), status))
}

/// Whether a request does not exist in the version of the session: `data_sm` before
/// 3.4, and the broadcast requests before 5.0.
fn is_too_recent(command: CommandId, version: SmppVersion) -> bool {
    command == CommandId::DataSm && !version.supports_tlvs()
        || command.is_broadcast_request() && !version.supports_broadcast()
}

/// Returns the answer to a PDU with an invalid body, if it expects one.
fn refuse_invalid(
    command: CommandId,
    status: CommandStatus,
    bind_kind: Option<BindKind>,
    version: SmppVersion,
) -> Option<(Pdu, CommandStatus)> {
    // These have no response (§4.1.7, §4.12).
    let one_way = matches!(command, CommandId::Outbind | CommandId::AlertNotification);
    if command.is_response() || one_way {
        return None;
    }
    if bind_kind.is_some() && is_too_recent(command, version) {
        return Some(nack(CommandStatus::ESME_RINVCMDID));
    }
    Some(refusal(command, status))
}

/// Applies a request that passed [`check_session_rules`], and returns its answer.
fn accept(
    pdu: Pdu,
    bind_kind: &mut Option<BindKind>,
    state: &Mutex<MockState>,
    tx: &mpsc::UnboundedSender<WriteCommand>,
    conn_id: u64,
) -> (Pdu, CommandStatus) {
    let mut s = state.lock().unwrap();
    let response = match pdu {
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
        Pdu::SubmitSm(SubmitSm {
            ref destination_addr,
            ..
        })
        | Pdu::DataSm(DataSm {
            ref destination_addr,
            ..
        }) if s.refused.contains_key(destination_addr) => {
            return refusal(pdu.command_id(), s.refused[destination_addr]);
        }
        Pdu::SubmitMulti(multi) => {
            let (resp, status) = s.record_multi(conn_id, &multi);
            return (Pdu::SubmitMultiResp(resp), status);
        }
        Pdu::SubmitSm(sm) => Pdu::SubmitSmResp(SubmitSmResp {
            message_id: s.record(conn_id, sm, false),
            tlvs: vec![],
        }),
        Pdu::DataSm(data) => Pdu::DataSmResp(DataSmResp {
            message_id: s.record(conn_id, data.into(), true),
            tlvs: vec![],
        }),
        Pdu::QuerySm(ref q) => {
            let source = (q.source_addr_ton, q.source_addr_npi, &*q.source_addr);
            let found = s.find_messages(conn_id, &q.message_id, source).next();
            match found.map(|message| message.status()) {
                Some(status) => Pdu::QuerySmResp(status),
                None => return refusal(pdu.command_id(), CommandStatus::ESME_RQUERYFAIL),
            }
        }
        Pdu::CancelSm(ref c) => {
            if !s.cancel_messages(conn_id, c) {
                return refusal(pdu.command_id(), CommandStatus::ESME_RCANCELFAIL);
            }
            Pdu::CancelSmResp(HeaderOnlyBody)
        }
        Pdu::ReplaceSm(replace) => {
            let response = Pdu::ReplaceSmResp(HeaderOnlyBody);
            if !s.replace_message(conn_id, replace) {
                return (response, CommandStatus::ESME_RREPLACEFAIL);
            }
            response
        }
        Pdu::BroadcastSm(ref broadcast) if misses_a_tlv(broadcast) => {
            return refusal(pdu.command_id(), CommandStatus::ESME_RMISSINGOPTPARAM);
        }
        // The other values are reserved (SMPP 5.0 §4.7.22).
        Pdu::BroadcastSm(broadcast) if broadcast.replace_if_present_flag == 1 => {
            let Some(message_id) = s.replace_broadcast(conn_id, broadcast) else {
                let response = Pdu::BroadcastSmResp(BroadcastSmResp::default());
                return (response, CommandStatus::ESME_RBCASTFAIL);
            };
            Pdu::BroadcastSmResp(BroadcastSmResp {
                message_id,
                tlvs: vec![],
            })
        }
        Pdu::BroadcastSm(broadcast) => Pdu::BroadcastSmResp(BroadcastSmResp {
            message_id: s.record_broadcast(conn_id, broadcast),
            tlvs: vec![],
        }),
        Pdu::QueryBroadcastSm(ref q) => {
            let source = (q.source_addr_ton, q.source_addr_npi, &*q.source_addr);
            match s.find_broadcast(conn_id, &q.message_id, source, &q.tlvs) {
                Some(broadcast) => Pdu::QueryBroadcastSmResp(broadcast.status()),
                None => return refusal(pdu.command_id(), CommandStatus::ESME_RBCASTQUERYFAIL),
            }
        }
        Pdu::CancelBroadcastSm(ref c) => {
            if !s.cancel_broadcasts(conn_id, c) {
                return refusal(pdu.command_id(), CommandStatus::ESME_RBCASTCANCELFAIL);
            }
            Pdu::CancelBroadcastSmResp(HeaderOnlyBody)
        }
        Pdu::Unbind(_) => {
            *bind_kind = None;
            s.end_session(conn_id);
            Pdu::UnbindResp(HeaderOnlyBody)
        }
        // The session rules let nothing else through.
        _ => Pdu::EnquireLinkResp(HeaderOnlyBody),
    };
    (response, CommandStatus::ESME_ROK)
}

/// Adds the `congestion_state` of the mock to an answer, if the session is in 5.0.
fn with_congestion(
    (mut response, status): (Pdu, CommandStatus),
    state: &Mutex<MockState>,
    conn_id: u64,
) -> (Pdu, CommandStatus) {
    let state = state.lock().unwrap();
    if state.version_of(conn_id) >= SmppVersion::V5_0 {
        if let Some(percentage) = state.congestion {
            response.add_congestion_state(percentage);
        }
    }
    (response, status)
}

// ── helpers ───────────────────────────────────────────────────────────────────

fn bind_resp(version: SmppVersion) -> BindResp {
    let mut tlvs = vec![];
    if version.supports_tlvs() {
        tlvs.push(Tlv::sc_interface_version(version));
    }
    BindResp {
        system_id: "MockSMSC".to_owned(),
        tlvs,
    }
}

/// The receipt of a `data_sm`, from the one that a `submit_sm` would get.
fn data_sm_receipt(message_id: &str, state: &MessageState, deliver: SubmitSm) -> DataSm {
    let mut tlvs = vec![Tlv::receipted_message_id(message_id)];
    tlvs.extend(Tlv::message_state(state));
    tlvs.push(Tlv::message_payload(deliver.short_message));
    DataSm {
        source_addr_ton: deliver.source_addr_ton,
        source_addr_npi: deliver.source_addr_npi,
        dest_addr_ton: deliver.dest_addr_ton,
        dest_addr_npi: deliver.dest_addr_npi,
        esm_class: deliver.esm_class,
        tlvs,
        ..DataSm::new(deliver.source_addr, deliver.destination_addr, "")
    }
}

fn cancel_source(cancel: &CancelBroadcastSm) -> (u8, u8, &str) {
    (
        cancel.source_addr_ton,
        cancel.source_addr_npi,
        &cancel.source_addr,
    )
}

/// Whether a mandatory TLV is missing (SMPP 5.0 §4.4.1.1). An immediate broadcast,
/// `priority_flag` 1, has no `broadcast_rep_num` (§4.8.4.13).
fn misses_a_tlv(broadcast: &BroadcastSm) -> bool {
    [
        Tlv::BROADCAST_AREA_IDENTIFIER,
        Tlv::BROADCAST_CONTENT_TYPE,
        Tlv::BROADCAST_REP_NUM,
        Tlv::BROADCAST_FREQUENCY_INTERVAL,
    ]
    .into_iter()
    .filter(|&tag| broadcast.priority_flag != 1 || tag != Tlv::BROADCAST_REP_NUM)
    .any(|tag| broadcast.tlv_value(tag).is_none())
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
fn refusal(request: CommandId, status: CommandStatus) -> (Pdu, CommandStatus) {
    let bind_resp = BindResp {
        system_id: String::new(),
        tlvs: vec![],
    };
    let response = match request {
        CommandId::BindTransmitter => Pdu::BindTransmitterResp(bind_resp),
        CommandId::BindReceiver => Pdu::BindReceiverResp(bind_resp),
        CommandId::BindTransceiver => Pdu::BindTransceiverResp(bind_resp),
        CommandId::SubmitSm => Pdu::SubmitSmResp(SubmitSmResp::default()),
        CommandId::DataSm => Pdu::DataSmResp(DataSmResp::default()),
        CommandId::SubmitMulti => Pdu::SubmitMultiResp(SubmitMultiResp::default()),
        CommandId::QuerySm => Pdu::QuerySmResp(QuerySmResp::default()),
        CommandId::CancelSm => Pdu::CancelSmResp(HeaderOnlyBody),
        CommandId::ReplaceSm => Pdu::ReplaceSmResp(HeaderOnlyBody),
        CommandId::BroadcastSm => Pdu::BroadcastSmResp(BroadcastSmResp::default()),
        CommandId::QueryBroadcastSm => Pdu::QueryBroadcastSmResp(QueryBroadcastSmResp::default()),
        CommandId::CancelBroadcastSm => Pdu::CancelBroadcastSmResp(HeaderOnlyBody),
        CommandId::EnquireLink => Pdu::EnquireLinkResp(HeaderOnlyBody),
        CommandId::Unbind => Pdu::UnbindResp(HeaderOnlyBody),
        _ => return nack(CommandStatus::ESME_RINVCMDID),
    };
    (response, status)
}

fn nack(status: CommandStatus) -> (Pdu, CommandStatus) {
    (Pdu::GenericNack(HeaderOnlyBody), status)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_id_length_limit() {
        assert_eq!(message_id(99_999_999, SmppVersion::V3_3), "99999999");
        assert_eq!(message_id(100_000_001, SmppVersion::V3_3), "1");
        assert_eq!(message_id(100_000_001, SmppVersion::V3_4), "100000001");
    }
}
