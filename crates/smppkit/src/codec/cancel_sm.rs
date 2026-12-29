//! `cancel_sm` (§4.9.1). Its response is header-only, see
//! [`HeaderOnlyBody`](super::HeaderOnlyBody).

use super::{
    CommandId, CommandStatus, DecodeError, EncodeError, SubmitSm,
    buf::{Reader, write_cstr},
    header::write_pdu,
};

/// `cancel_sm` PDU body (§4.9.1): cancels messages that are not delivered yet.
///
/// With a `message_id`, cancels that message. With an empty one, cancels all
/// the messages with this source, destination and `service_type`.
///
/// No optional parameters in SMPP 3.4. TLVs sent by a peer anyway are ignored on
/// decode (§3.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CancelSm {
    /// Service type of the messages to cancel (§5.2.11). Max 5 chars.
    pub service_type: String,
    /// Identifier of the message to cancel (§5.2.23), or empty. Max 64 chars.
    pub message_id: String,
    /// TON of the source address (§5.2.5).
    pub source_addr_ton: u8,
    /// NPI of the source address (§5.2.6).
    pub source_addr_npi: u8,
    /// Source address, as submitted (§5.2.8). Max 20 chars.
    pub source_addr: String,
    /// TON of the destination address (§5.2.5).
    pub dest_addr_ton: u8,
    /// NPI of the destination address (§5.2.6).
    pub dest_addr_npi: u8,
    /// Destination address (§5.2.9). Max 20 chars. May be empty with a
    /// `message_id`.
    pub destination_addr: String,
}

impl CancelSm {
    /// Cancels `message`. `message_id` is the one of its response.
    ///
    /// Copies the addresses, their TON and their NPI: an SMSC refuses the request if
    /// the source address is not the one of the message.
    ///
    /// Never give an empty `message_id` by mistake: it cancels every message with the
    /// same addresses and `service_type`.
    pub fn for_message(message_id: impl Into<String>, message: &SubmitSm) -> Self {
        Self {
            service_type: message.service_type.clone(),
            message_id: message_id.into(),
            source_addr_ton: message.source_addr_ton,
            source_addr_npi: message.source_addr_npi,
            source_addr: message.source_addr.clone(),
            dest_addr_ton: message.dest_addr_ton,
            dest_addr_npi: message.dest_addr_npi,
            destination_addr: message.destination_addr.clone(),
        }
    }

    /// Decodes the PDU body (the bytes after the 16-byte header). Never panics
    /// on untrusted input.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        // Struct fields are evaluated in the order written: the wire order.
        let pdu = Self {
            service_type: r.read_cstr("service_type")?,
            message_id: r.read_cstr("message_id")?,
            source_addr_ton: r.read_u8("source_addr_ton")?,
            source_addr_npi: r.read_u8("source_addr_npi")?,
            source_addr: r.read_cstr("source_addr")?,
            dest_addr_ton: r.read_u8("dest_addr_ton")?,
            dest_addr_npi: r.read_u8("dest_addr_npi")?,
            destination_addr: r.read_cstr("destination_addr")?,
        };
        r.ignore_unexpected_tlvs()?;
        Ok(pdu)
    }

    /// Serialises the full PDU (header + body) into `out`.
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode(&self, sequence_number: u32, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut body = Vec::new();
        write_cstr(&mut body, "service_type", &self.service_type, 5)?;
        write_cstr(&mut body, "message_id", &self.message_id, 64)?;
        body.extend([self.source_addr_ton, self.source_addr_npi]);
        write_cstr(&mut body, "source_addr", &self.source_addr, 20)?;
        body.extend([self.dest_addr_ton, self.dest_addr_npi]);
        write_cstr(&mut body, "destination_addr", &self.destination_addr, 20)?;
        write_pdu(
            out,
            CommandId::CancelSm,
            CommandStatus::ESME_ROK,
            sequence_number,
            &body,
        )
    }
}
