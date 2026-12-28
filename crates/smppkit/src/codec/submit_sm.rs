//! `submit_sm` (§4.4.1), `submit_sm_resp` (§4.4.2),
//! `deliver_sm` (§4.6.1), and `deliver_sm_resp` (§4.6.2).
//!
//! `deliver_sm` has the same wire body as `submit_sm`; both use [`SubmitSm`].

use super::{
    CommandId, CommandStatus, DataCoding, DecodeError, EncodeError, EsmClass, HEADER_LEN, Header,
    RegisteredDelivery, Tlv,
    buf::{Reader, validate_cstr, write_short_message},
    header::command_length,
};

// ── submit_sm / deliver_sm ────────────────────────────────────────────────────

/// PDU body shared by `submit_sm` (§4.4.1) and `deliver_sm` (§4.6.1).
///
/// Both PDUs carry an identical wire layout; the `command_id` in the header
/// distinguishes them. Use [`SubmitSm::encode`] for `submit_sm` and
/// [`SubmitSm::encode_deliver_sm`] for `deliver_sm`.
///
/// # Building a message
///
/// [`SubmitSm::new`] covers the common case; every other field is zero or empty
/// until set, either with a method or directly.
///
/// ```
/// use smppkit::codec::{RegisteredDelivery, SubmitSm, npi, ton};
///
/// let sm = SubmitSm::new("12345", "33600000000", b"hello")
///     .source_ton_npi(ton::NETWORK_SPECIFIC, npi::UNKNOWN) // short code
///     .dest_ton_npi(ton::INTERNATIONAL, npi::ISDN)
///     .registered_delivery(RegisteredDelivery::RECEIPT);
/// ```
///
/// For text with accents or longer than one SMS, see
/// [`SubmitSm::split_text`].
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
    /// Source address (§5.2.8). Max 20 bytes.
    ///
    /// A received address that is not valid UTF-8 is read as Latin-1. Encoding
    /// always writes UTF-8, so an accent then takes two bytes.
    pub source_addr: String,
    /// TON for the destination address (§5.2.5).
    pub dest_addr_ton: u8,
    /// NPI for the destination address (§5.2.6).
    pub dest_addr_npi: u8,
    /// Destination address (§5.2.9). Max 20 chars.
    pub destination_addr: String,
    /// Encoding/delivery characteristics of the message (§5.2.12).
    pub esm_class: EsmClass,
    /// Protocol identifier — GSM/TDMA/CDMA specific (§5.2.13).
    pub protocol_id: u8,
    /// Message priority (§5.2.14).
    pub priority_flag: u8,
    /// Scheduled delivery time (§5.2.15). Empty string means immediate.
    pub schedule_delivery_time: String,
    /// Validity period (§5.2.16). Empty string means SMSC default.
    pub validity_period: String,
    /// Delivery receipt and acknowledgement request flags (§5.2.17).
    pub registered_delivery: RegisteredDelivery,
    /// Replace-if-present flag (§5.2.18).
    pub replace_if_present_flag: u8,
    /// Data coding scheme (§5.2.19).
    pub data_coding: DataCoding,
    /// Pre-defined message number. `0` means not used (§5.2.20).
    pub sm_default_msg_id: u8,
    /// Content of the short message (§5.2.22). Max 254 bytes.
    pub short_message: Vec<u8>,
    /// Optional TLV parameters (§5.3).
    pub tlvs: Vec<Tlv>,
}

impl SubmitSm {
    /// Creates a message from `source_addr` to `destination_addr`.
    ///
    /// Nothing is checked here: invalid values are reported on encode.
    pub fn new(
        source_addr: impl Into<String>,
        destination_addr: impl Into<String>,
        short_message: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            source_addr: source_addr.into(),
            destination_addr: destination_addr.into(),
            short_message: short_message.into(),
            ..Self::default()
        }
    }

    /// Sets the type and numbering plan of the source address (§5.2.5, §5.2.6),
    /// see [`ton`](super::ton) and [`npi`](super::npi). Default: unknown.
    #[must_use]
    pub fn source_ton_npi(mut self, ton: u8, npi: u8) -> Self {
        self.source_addr_ton = ton;
        self.source_addr_npi = npi;
        self
    }

    /// Sets the type and numbering plan of the destination address (§5.2.5,
    /// §5.2.6), see [`ton`](super::ton) and [`npi`](super::npi). Default: unknown.
    #[must_use]
    pub fn dest_ton_npi(mut self, ton: u8, npi: u8) -> Self {
        self.dest_addr_ton = ton;
        self.dest_addr_npi = npi;
        self
    }

    /// Sets `registered_delivery` (§5.2.17). [`RegisteredDelivery::RECEIPT`], or
    /// `1`, asks for a delivery receipt, whatever the outcome.
    #[must_use]
    pub fn registered_delivery(mut self, value: impl Into<RegisteredDelivery>) -> Self {
        self.registered_delivery = value.into();
        self
    }

    /// Sets `service_type` (§5.2.11).
    #[must_use]
    pub fn service_type(mut self, value: impl Into<String>) -> Self {
        self.service_type = value.into();
        self
    }

    /// Sets `validity_period` (§5.2.16).
    #[must_use]
    pub fn validity_period(mut self, value: impl Into<String>) -> Self {
        self.validity_period = value.into();
        self
    }

    /// Adds an optional parameter (§5.3).
    #[must_use]
    pub fn tlv(mut self, tag: u16, value: impl Into<Vec<u8>>) -> Self {
        self.tlvs.push(Tlv {
            tag,
            value: value.into(),
        });
        self
    }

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
        let esm_class = EsmClass(r.read_u8("esm_class")?);
        let protocol_id = r.read_u8("protocol_id")?;
        let priority_flag = r.read_u8("priority_flag")?;
        let schedule_delivery_time = r.read_cstr("schedule_delivery_time")?;
        let validity_period = r.read_cstr("validity_period")?;
        let registered_delivery = RegisteredDelivery(r.read_u8("registered_delivery")?);
        let replace_if_present_flag = r.read_u8("replace_if_present_flag")?;
        let data_coding = DataCoding(r.read_u8("data_coding")?);
        let sm_default_msg_id = r.read_u8("sm_default_msg_id")?;
        let short_message = r.read_short_message()?;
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
        body.push(self.esm_class.0);
        body.push(self.protocol_id);
        body.push(self.priority_flag);
        body.extend_from_slice(self.schedule_delivery_time.as_bytes());
        body.push(0);
        body.extend_from_slice(self.validity_period.as_bytes());
        body.push(0);
        body.push(self.registered_delivery.0);
        body.push(self.replace_if_present_flag);
        body.push(self.data_coding.0);
        body.push(self.sm_default_msg_id);
        write_short_message(&mut body, &self.short_message)?;
        for tlv in &self.tlvs {
            tlv.encode(&mut body)?;
        }

        Header {
            command_length: command_length(body.len())?,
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
/// Reference: SMPP 3.4 spec §4.4.2. This PDU has no optional parameters in
/// 3.4. TLVs sent by a peer anyway (SMPP 5.0 allows them) are ignored on
/// decode (§3.3).
///
/// # Session constraints (§2.1)
///
/// Sent exclusively by the SMSC in reply to a `submit_sm`. An ESME must never
/// originate this PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubmitSmResp {
    /// SMSC-assigned message identifier. Empty on error responses (§5.2.23).
    pub message_id: String,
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
            });
        }
        let mut r = Reader::new(body);
        let message_id = r.read_cstr("message_id")?;
        r.ignore_unexpected_tlvs()?;
        Ok(Self { message_id })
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
        r.ignore_unexpected_tlvs()?;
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
