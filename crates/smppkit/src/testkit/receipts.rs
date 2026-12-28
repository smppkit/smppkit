//! Delivery receipts waiting for their ESME.

use std::collections::BTreeMap;

use super::{Outgoing, Session, WriteCommand};
use crate::codec::{CommandStatus, Pdu};

/// Where a receipt is on its way to the ESME.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    /// To send as soon as there is a session for it.
    Waiting,
    /// Sent, no response yet.
    Sent { conn_id: u64, sequence_number: u32 },
    /// Refused by the ESME: to send again after its next bind.
    Refused,
}

struct Receipt {
    system_id: String,
    /// A `deliver_sm` or a `data_sm`.
    pdu: Pdu,
    progress: Progress,
}

impl Receipt {
    /// Whether `response` is of the type that this receipt expects.
    fn is_answered_by(&self, response: &Pdu) -> bool {
        matches!(
            (&self.pdu, response),
            (Pdu::DeliverSm(_), Pdu::DeliverSmResp(_)) | (Pdu::DataSm(_), Pdu::DataSmResp(_))
        )
    }

    /// Whether this session can take the receipt. `data_sm` needs SMPP 3.4.
    fn fits(&self, session: &Session) -> bool {
        session.ready
            && session.bind.can_deliver()
            && session.system_id == self.system_id
            && (session.version.supports_tlvs() || !matches!(self.pdu, Pdu::DataSm(_)))
    }
}

/// The receipts that no ESME has acknowledged yet, oldest first.
#[derive(Default)]
pub(super) struct ReceiptQueue {
    receipts: Vec<Receipt>,
    last_sequence: u32,
}

impl ReceiptQueue {
    /// Adds a receipt for the ESME `system_id`. Returns `true` if it was sent at
    /// once, `false` if it waits for a session.
    pub(super) fn push(
        &mut self,
        system_id: String,
        pdu: Pdu,
        sessions: &BTreeMap<u64, Session>,
    ) -> bool {
        self.receipts.push(Receipt {
            system_id,
            pdu,
            progress: Progress::Waiting,
        });
        self.send_waiting(sessions);
        self.receipts
            .last()
            .is_some_and(|r| r.progress != Progress::Waiting)
    }

    /// Sends what waits for the ESME `system_id`, which has just bound.
    pub(super) fn on_bind(&mut self, system_id: &str, sessions: &BTreeMap<u64, Session>) {
        for receipt in &mut self.receipts {
            if receipt.progress == Progress::Refused && receipt.system_id == system_id {
                receipt.progress = Progress::Waiting;
            }
        }
        self.send_waiting(sessions);
    }

    /// Handles a `deliver_sm_resp` or a `data_sm_resp`. Returns `false` if it
    /// answers nothing.
    pub(super) fn on_response(
        &mut self,
        conn_id: u64,
        sequence_number: u32,
        response: &Pdu,
        status: CommandStatus,
    ) -> bool {
        let sent = Progress::Sent {
            conn_id,
            sequence_number,
        };
        let Some(i) = self
            .receipts
            .iter()
            .position(|r| r.progress == sent && r.is_answered_by(response))
        else {
            return false;
        };
        if status.is_ok() {
            self.receipts.remove(i);
        } else {
            self.receipts[i].progress = Progress::Refused;
        }
        true
    }

    /// Takes back the receipts that a closed session did not acknowledge.
    /// `sessions` no longer contains it.
    pub(super) fn on_session_end(&mut self, closed: u64, sessions: &BTreeMap<u64, Session>) {
        for receipt in &mut self.receipts {
            if matches!(receipt.progress, Progress::Sent { conn_id, .. } if conn_id == closed) {
                receipt.progress = Progress::Waiting;
            }
        }
        self.send_waiting(sessions);
    }

    /// Sends each waiting receipt to the oldest session that can take it.
    fn send_waiting(&mut self, sessions: &BTreeMap<u64, Session>) {
        for receipt in &mut self.receipts {
            if receipt.progress != Progress::Waiting {
                continue;
            }
            let Some((&conn_id, session)) = sessions.iter().find(|(_, s)| receipt.fits(s)) else {
                continue;
            };
            let sequence_number = self.last_sequence + 1;
            let command = WriteCommand::Send(Outgoing {
                pdu: receipt.pdu.clone(),
                sequence_number,
                status: CommandStatus::ESME_ROK,
            });
            // On error, the connection is closing: the receipt keeps waiting.
            if session.tx.send(command).is_ok() {
                self.last_sequence = sequence_number;
                receipt.progress = Progress::Sent {
                    conn_id,
                    sequence_number,
                };
            }
        }
    }
}
