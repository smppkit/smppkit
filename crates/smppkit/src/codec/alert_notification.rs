//! `alert_notification` (§4.12.1).

use super::{
    CommandId, CommandStatus, DecodeError, EncodeError, Tlv,
    buf::{Reader, write_cstr},
    header::write_pdu,
};

/// `alert_notification` PDU body (§4.12.1): the SMSC tells the ESME that a phone
/// is reachable again, after a message with the `set_dpf` TLV.
///
/// It has no response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AlertNotification {
    /// TON for the address of the phone (§5.2.5).
    pub source_addr_ton: u8,
    /// NPI for the address of the phone (§5.2.6).
    pub source_addr_npi: u8,
    /// Address of the phone that is available (§5.2.8). Max 64 chars.
    pub source_addr: String,
    /// TON for the ESME address (§5.2.5).
    pub esme_addr_ton: u8,
    /// NPI for the ESME address (§5.2.6).
    pub esme_addr_npi: u8,
    /// Address of the ESME that asked for the alert (§5.2.10). Max 64 chars.
    pub esme_addr: String,
    /// Optional TLV parameters: `ms_availability_status` (§5.3.2.30).
    pub tlvs: Vec<Tlv>,
}

impl AlertNotification {
    /// Decodes the PDU body (the bytes after the 16-byte header). Never panics
    /// on untrusted input.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        // Struct fields are evaluated in the order written: the wire order.
        Ok(Self {
            source_addr_ton: r.read_u8("source_addr_ton")?,
            source_addr_npi: r.read_u8("source_addr_npi")?,
            source_addr: r.read_cstr("source_addr")?,
            esme_addr_ton: r.read_u8("esme_addr_ton")?,
            esme_addr_npi: r.read_u8("esme_addr_npi")?,
            esme_addr: r.read_cstr("esme_addr")?,
            tlvs: r.read_tlvs()?,
        })
    }

    /// Serialises the full PDU (header + body) into `out`.
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode(&self, sequence_number: u32, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut body = vec![self.source_addr_ton, self.source_addr_npi];
        write_cstr(&mut body, "source_addr", &self.source_addr, 64)?;
        body.extend([self.esme_addr_ton, self.esme_addr_npi]);
        write_cstr(&mut body, "esme_addr", &self.esme_addr, 64)?;
        for tlv in &self.tlvs {
            tlv.encode(&mut body)?;
        }
        write_pdu(
            out,
            CommandId::AlertNotification,
            CommandStatus::ESME_ROK,
            sequence_number,
            &body,
        )
    }
}
