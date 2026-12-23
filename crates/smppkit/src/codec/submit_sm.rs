//! `submit_sm` (§4.4.1), `submit_sm_resp` (§4.4.2),
//! `deliver_sm` (§4.6.1), and `deliver_sm_resp` (§4.6.2).
//!
//! `deliver_sm` has the same wire body as `submit_sm`; both use [`SubmitSm`].

use super::{
    CommandId, CommandStatus, DecodeError, EncodeError, HEADER_LEN, Header, Tlv,
    buf::{Reader, validate_cstr},
};

// ── submit_sm / deliver_sm ────────────────────────────────────────────────────

/// PDU body shared by `submit_sm` (§4.4.1) and `deliver_sm` (§4.6.1).
///
/// Both PDUs carry an identical wire layout; the `command_id` in the header
/// distinguishes them. Use [`SubmitSm::encode`] for `submit_sm` and
/// [`SubmitSm::encode_deliver_sm`] for `deliver_sm`.
///
/// # Session constraints (§2.1)
///
/// `submit_sm` may only be sent by a **transmitter** or **transceiver** ESME.
/// `deliver_sm` is sent by the SMSC toward a **receiver** or **transceiver** ESME.
/// Enforcement is the responsibility of the session layer, not this codec.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubmitSm {
    /// SMSC-specific service type (§5.2.11). Empty string means default.
    pub service_type: String,
    /// TON for the source address (§5.2.5).
    pub source_addr_ton: u8,
    /// NPI for the source address (§5.2.6).
    pub source_addr_npi: u8,
    /// Source address (§5.2.12). Max 20 chars.
    pub source_addr: String,
    /// TON for the destination address (§5.2.5).
    pub dest_addr_ton: u8,
    /// NPI for the destination address (§5.2.6).
    pub dest_addr_npi: u8,
    /// Destination address (§5.2.9). Max 20 chars.
    pub destination_addr: String,
    /// Encoding/delivery characteristics of the message (§5.2.12).
    pub esm_class: u8,
    /// Protocol identifier — GSM/TDMA/CDMA specific (§5.2.13).
    pub protocol_id: u8,
    /// Message priority (§5.2.14).
    pub priority_flag: u8,
    /// Scheduled delivery time (§5.2.15). Empty string means immediate.
    pub schedule_delivery_time: String,
    /// Validity period (§5.2.16). Empty string means SMSC default.
    pub validity_period: String,
    /// Delivery receipt and acknowledgement request flags (§5.2.17).
    pub registered_delivery: u8,
    /// Replace-if-present flag (§5.2.18).
    pub replace_if_present_flag: u8,
    /// Data coding scheme (§5.2.19).
    pub data_coding: u8,
    /// Pre-defined message number. `0` means not used (§5.2.20).
    pub sm_default_msg_id: u8,
    /// Content of the short message (§5.2.21). Max 254 bytes.
    pub short_message: Vec<u8>,
    /// Optional TLV parameters (§5.3).
    pub tlvs: Vec<Tlv>,
}

impl SubmitSm {
    /// Decodes the PDU body (the bytes after the 16-byte header).
    ///
    /// Valid for both `submit_sm` and `deliver_sm`. Never panics on untrusted input.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        let service_type = r.read_cstr("service_type")?;
        let source_addr_ton = r.read_u8("source_addr_ton")?;
        let source_addr_npi = r.read_u8("source_addr_npi")?;
        let source_addr = r.read_cstr("source_addr")?;
        let dest_addr_ton = r.read_u8("dest_addr_ton")?;
        let dest_addr_npi = r.read_u8("dest_addr_npi")?;
        let destination_addr = r.read_cstr("destination_addr")?;
        let esm_class = r.read_u8("esm_class")?;
        let protocol_id = r.read_u8("protocol_id")?;
        let priority_flag = r.read_u8("priority_flag")?;
        let schedule_delivery_time = r.read_cstr("schedule_delivery_time")?;
        let validity_period = r.read_cstr("validity_period")?;
        let registered_delivery = r.read_u8("registered_delivery")?;
        let replace_if_present_flag = r.read_u8("replace_if_present_flag")?;
        let data_coding = r.read_u8("data_coding")?;
        let sm_default_msg_id = r.read_u8("sm_default_msg_id")?;
        let sm_length = usize::from(r.read_u8("sm_length")?);
        let short_message = r.read_bytes(sm_length, "short_message")?.to_vec();
        let tlvs = r.read_tlvs()?;
        Ok(Self {
            service_type,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            dest_addr_ton,
            dest_addr_npi,
            destination_addr,
            esm_class,
            protocol_id,
            priority_flag,
            schedule_delivery_time,
            validity_period,
            registered_delivery,
            replace_if_present_flag,
            data_coding,
            sm_default_msg_id,
            short_message,
            tlvs,
        })
    }

    /// Serialises a `submit_sm` PDU (§4.4.1) into `out`.
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode(&self, sequence_number: u32, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.encode_with(CommandId::SubmitSm, sequence_number, out)
    }

    /// Serialises a `deliver_sm` PDU (§4.6.1) into `out`.
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode_deliver_sm(
        &self,
        sequence_number: u32,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(CommandId::DeliverSm, sequence_number, out)
    }

    fn encode_with(
        &self,
        command_id: CommandId,
        sequence_number: u32,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        validate_cstr("service_type", &self.service_type, 5)?;
        validate_cstr("source_addr", &self.source_addr, 20)?;
        validate_cstr("destination_addr", &self.destination_addr, 20)?;
        validate_cstr("schedule_delivery_time", &self.schedule_delivery_time, 16)?;
        validate_cstr("validity_period", &self.validity_period, 16)?;
        if self.short_message.len() > 254 {
            return Err(EncodeError::MessageTooLong {
                actual: self.short_message.len(),
            });
        }

        let mut body = Vec::new();
        body.extend_from_slice(self.service_type.as_bytes());
        body.push(0);
        body.push(self.source_addr_ton);
        body.push(self.source_addr_npi);
        body.extend_from_slice(self.source_addr.as_bytes());
        body.push(0);
        body.push(self.dest_addr_ton);
        body.push(self.dest_addr_npi);
        body.extend_from_slice(self.destination_addr.as_bytes());
        body.push(0);
        body.push(self.esm_class);
        body.push(self.protocol_id);
        body.push(self.priority_flag);
        body.extend_from_slice(self.schedule_delivery_time.as_bytes());
        body.push(0);
        body.extend_from_slice(self.validity_period.as_bytes());
        body.push(0);
        body.push(self.registered_delivery);
        body.push(self.replace_if_present_flag);
        body.push(self.data_coding);
        body.push(self.sm_default_msg_id);
        body.push(u8::try_from(self.short_message.len()).expect("validated above"));
        body.extend_from_slice(&self.short_message);
        for tlv in &self.tlvs {
            tlv.encode(&mut body)?;
        }

        Header {
            command_length: u32::try_from(HEADER_LEN + body.len()).expect("PDU length fits u32"),
            command_id,
            command_status: CommandStatus::ESME_ROK,
            sequence_number,
        }
        .encode(out);
        out.extend_from_slice(&body);
        Ok(())
    }
}

// ── submit_sm_resp ─────────────────────────────────────────────────────────────

/// `submit_sm_resp` PDU body — SMSC response to a `submit_sm`.
///
/// Reference: SMPP 3.4 spec §4.4.2.
///
/// # Session constraints (§2.1)
///
/// Sent exclusively by the SMSC in reply to a `submit_sm`. An ESME must never
/// originate this PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitSmResp {
    /// SMSC-assigned message identifier. Empty on error responses (§5.2.4).
    pub message_id: String,
    /// Optional TLV parameters (§5.3).
    pub tlvs: Vec<Tlv>,
}

impl SubmitSmResp {
    /// Decodes the PDU body (the bytes after the 16-byte header) into a
    /// [`SubmitSmResp`]. Never panics on untrusted input.
    ///
    /// An empty body (some SMSCs send this on error) is accepted and returns
    /// `message_id == ""`.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        if body.is_empty() {
            return Ok(Self {
                message_id: String::new(),
                tlvs: vec![],
            });
        }
        let mut r = Reader::new(body);
        let message_id = r.read_cstr("message_id")?;
        let tlvs = r.read_tlvs()?;
        Ok(Self { message_id, tlvs })
    }

    /// Serialises the full PDU (header + body) into `out`.
    ///
    /// `status` is `CommandStatus::ESME_ROK` on success, or an error code set
    /// by the SMSC.
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode(
        &self,
        sequence_number: u32,
        status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        validate_cstr("message_id", &self.message_id, 64)?;

        let mut body = Vec::new();
        body.extend_from_slice(self.message_id.as_bytes());
        body.push(0);
        for tlv in &self.tlvs {
            tlv.encode(&mut body)?;
        }

        Header {
            command_length: u32::try_from(HEADER_LEN + body.len()).expect("PDU length fits u32"),
            command_id: CommandId::SubmitSmResp,
            command_status: status,
            sequence_number,
        }
        .encode(out);
        out.extend_from_slice(&body);
        Ok(())
    }
}

// ── deliver_sm_resp ───────────────────────────────────────────────────────────

/// `deliver_sm_resp` PDU body — ESME response to a `deliver_sm` (§4.6.2).
///
/// Per SMPP 3.4 §4.6.2, `message_id` is always empty (a single NUL byte on
/// the wire). The PDU carries no TLV parameters in SMPP 3.4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliverSmResp {
    /// Always empty per §4.6.2. Validated to max 64 chars on encode (§5.2.4).
    pub message_id: String,
}

impl DeliverSmResp {
    /// Decodes the PDU body (the bytes after the 16-byte header).
    ///
    /// An empty body is accepted and returns `message_id == ""`. Never panics
    /// on untrusted input.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        if body.is_empty() {
            return Ok(Self {
                message_id: String::new(),
            });
        }
        let mut r = Reader::new(body);
        let message_id = r.read_cstr("message_id")?;
        Ok(Self { message_id })
    }

    /// Serialises the full PDU (header + body) into `out`.
    ///
    /// Returns [`EncodeError`] if `message_id` is too long or contains a NUL.
    pub fn encode(
        &self,
        sequence_number: u32,
        status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        validate_cstr("message_id", &self.message_id, 64)?;

        let mut body = Vec::new();
        body.extend_from_slice(self.message_id.as_bytes());
        body.push(0);

        Header {
            command_length: u32::try_from(HEADER_LEN + body.len()).expect("PDU length fits u32"),
            command_id: CommandId::DeliverSmResp,
            command_status: status,
            sequence_number,
        }
        .encode(out);
        out.extend_from_slice(&body);
        Ok(())
    }
}
