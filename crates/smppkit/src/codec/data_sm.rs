//! `data_sm` (§4.7.1) and `data_sm_resp` (§4.7.2).

use super::{
    CommandId, CommandStatus, DataCoding, DecodeError, EncodeError, EsmClass, RegisteredDelivery,
    SubmitSm, Tlv,
    buf::{Reader, write_cstr},
    header::write_pdu,
};

/// `data_sm` PDU body (§4.7.1): a shorter alternative to `submit_sm` and
/// `deliver_sm`, sent by the ESME or by the SMSC.
///
/// There is no `short_message` field: the content goes in a `message_payload`
/// TLV (§5.3.2.32), which [`DataSm::new`] adds.
///
/// ```
/// use smppkit::codec::{DataSm, Tlv};
///
/// let data = DataSm::new("12345", "33600000000", b"hello");
/// assert_eq!(data.tlvs[0].tag, Tlv::MESSAGE_PAYLOAD);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DataSm {
    /// SMSC-specific service type (§5.2.11). Max 5 chars. Empty means default.
    pub service_type: String,
    /// TON for the source address (§5.2.5).
    pub source_addr_ton: u8,
    /// NPI for the source address (§5.2.6).
    pub source_addr_npi: u8,
    /// Source address (§5.2.8). Max 64 chars, more than in `submit_sm`.
    pub source_addr: String,
    /// TON for the destination address (§5.2.5).
    pub dest_addr_ton: u8,
    /// NPI for the destination address (§5.2.6).
    pub dest_addr_npi: u8,
    /// Destination address (§5.2.9). Max 64 chars, more than in `submit_sm`.
    pub destination_addr: String,
    /// Encoding/delivery characteristics of the message (§5.2.12).
    pub esm_class: EsmClass,
    /// Delivery receipt and acknowledgement request flags (§5.2.17).
    pub registered_delivery: RegisteredDelivery,
    /// Data coding scheme (§5.2.19).
    pub data_coding: DataCoding,
    /// Optional TLV parameters (§5.3), including the content.
    pub tlvs: Vec<Tlv>,
}

impl DataSm {
    /// Creates a message from `source_addr` to `destination_addr`, with
    /// `payload` in a `message_payload` TLV.
    ///
    /// Nothing is checked here: invalid values are reported on encode.
    pub fn new(
        source_addr: impl Into<String>,
        destination_addr: impl Into<String>,
        payload: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            source_addr: source_addr.into(),
            destination_addr: destination_addr.into(),
            tlvs: vec![Tlv::message_payload(payload)],
            ..Self::default()
        }
    }

    /// Decodes the PDU body (the bytes after the 16-byte header). Never panics
    /// on untrusted input.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        // Struct fields are evaluated in the order written: the wire order.
        Ok(Self {
            service_type: r.read_cstr("service_type")?,
            source_addr_ton: r.read_u8("source_addr_ton")?,
            source_addr_npi: r.read_u8("source_addr_npi")?,
            source_addr: r.read_cstr("source_addr")?,
            dest_addr_ton: r.read_u8("dest_addr_ton")?,
            dest_addr_npi: r.read_u8("dest_addr_npi")?,
            destination_addr: r.read_cstr("destination_addr")?,
            esm_class: EsmClass(r.read_u8("esm_class")?),
            registered_delivery: RegisteredDelivery(r.read_u8("registered_delivery")?),
            data_coding: DataCoding(r.read_u8("data_coding")?),
            tlvs: r.read_tlvs()?,
        })
    }

    /// Serialises the full PDU (header + body) into `out`.
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode(&self, sequence_number: u32, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut body = Vec::new();
        write_cstr(&mut body, "service_type", &self.service_type, 5)?;
        body.extend([self.source_addr_ton, self.source_addr_npi]);
        write_cstr(&mut body, "source_addr", &self.source_addr, 64)?;
        body.extend([self.dest_addr_ton, self.dest_addr_npi]);
        write_cstr(&mut body, "destination_addr", &self.destination_addr, 64)?;
        body.extend([
            self.esm_class.0,
            self.registered_delivery.0,
            self.data_coding.0,
        ]);
        for tlv in &self.tlvs {
            tlv.encode(&mut body)?;
        }
        write_pdu(
            out,
            CommandId::DataSm,
            CommandStatus::ESME_ROK,
            sequence_number,
            &body,
        )
    }
}

/// Gives a `data_sm` the form of a `deliver_sm`, to handle both in the same way.
///
/// The fields that `data_sm` does not have are zero or empty. The content stays
/// in the `message_payload` TLV: read it with [`SubmitSm::content`].
///
/// An address over 20 characters is kept, but [`SubmitSm::encode`] refuses it.
impl From<DataSm> for SubmitSm {
    fn from(data: DataSm) -> Self {
        Self {
            service_type: data.service_type,
            source_addr_ton: data.source_addr_ton,
            source_addr_npi: data.source_addr_npi,
            source_addr: data.source_addr,
            dest_addr_ton: data.dest_addr_ton,
            dest_addr_npi: data.dest_addr_npi,
            destination_addr: data.destination_addr,
            esm_class: data.esm_class,
            registered_delivery: data.registered_delivery,
            data_coding: data.data_coding,
            tlvs: data.tlvs,
            ..Self::default()
        }
    }
}

/// `data_sm_resp` PDU body (§4.7.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DataSmResp {
    /// SMSC-assigned message identifier (§5.2.23). Max 64 chars.
    pub message_id: String,
    /// Optional TLV parameters: `delivery_failure_reason`, `network_error_code`,
    /// `additional_status_info_text` and `dpf_result`.
    pub tlvs: Vec<Tlv>,
}

impl DataSmResp {
    /// Decodes the PDU body (the bytes after the 16-byte header). Never panics
    /// on untrusted input.
    ///
    /// An empty body (some SMSCs send this on error) is accepted and returns
    /// `message_id == ""`.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        if body.is_empty() {
            return Ok(Self::default());
        }
        let mut r = Reader::new(body);
        Ok(Self {
            message_id: r.read_cstr("message_id")?,
            tlvs: r.read_tlvs()?,
        })
    }

    /// Serialises the full PDU (header + body) into `out`.
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode(
        &self,
        sequence_number: u32,
        status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        let mut body = Vec::new();
        write_cstr(&mut body, "message_id", &self.message_id, 64)?;
        for tlv in &self.tlvs {
            tlv.encode(&mut body)?;
        }
        write_pdu(out, CommandId::DataSmResp, status, sequence_number, &body)
    }
}
