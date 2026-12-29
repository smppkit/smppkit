//! `replace_sm` (§4.10.1). Its response is header-only, see
//! [`HeaderOnlyBody`](super::HeaderOnlyBody).

use super::{
    CommandId, CommandStatus, DecodeError, EncodeError, RegisteredDelivery, SubmitSm, Tlv,
    buf::{Reader, write_cstr, write_short_message, write_tlvs},
    header::write_pdu,
    tlv,
};

/// `replace_sm` PDU body (§4.10.1): replaces the text of a message that is not
/// delivered yet.
///
/// There is no `data_coding` nor `esm_class`: the new text uses those of the
/// original message.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReplaceSm {
    /// Identifier of the message to replace (§5.2.23). Max 64 chars.
    pub message_id: String,
    /// TON of the source address (§5.2.5).
    pub source_addr_ton: u8,
    /// NPI of the source address (§5.2.6).
    pub source_addr_npi: u8,
    /// Source address, as submitted (§5.2.8). Max 20 chars.
    pub source_addr: String,
    /// New scheduled delivery time (§5.2.15). Empty keeps the original one.
    pub schedule_delivery_time: String,
    /// New validity period (§5.2.16). Empty keeps the original one.
    pub validity_period: String,
    /// Delivery receipt and acknowledgement request flags (§5.2.17).
    pub registered_delivery: RegisteredDelivery,
    /// Pre-defined message number. `0` means not used (§5.2.20).
    pub sm_default_msg_id: u8,
    /// New content of the message (§5.2.22). Max 254 bytes.
    pub short_message: Vec<u8>,
    /// Optional TLV parameters, only in SMPP 5.0 (its §4.5.3.3): `message_payload`,
    /// instead of `short_message`. Leave it empty for a 3.4 peer.
    pub tlvs: Vec<Tlv>,
}

impl ReplaceSm {
    /// Replaces the content of `message`. `message_id` is the one of its response.
    ///
    /// Copies the source address, its TON and its NPI: an SMSC refuses the request if
    /// they are not those of the message. Also copies `registered_delivery`, which the
    /// request sets again: without it, the receipt would be lost.
    ///
    /// `short_message` must be in the encoding of the original, see
    /// [`Encoding::from_data_coding`](crate::text::Encoding::from_data_coding), and
    /// start with a user data header if the original has one.
    pub fn for_message(
        message_id: impl Into<String>,
        message: &SubmitSm,
        short_message: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            message_id: message_id.into(),
            source_addr_ton: message.source_addr_ton,
            source_addr_npi: message.source_addr_npi,
            source_addr: message.source_addr.clone(),
            registered_delivery: message.registered_delivery,
            short_message: short_message.into(),
            ..Self::default()
        }
    }

    /// The new content: `short_message` or, when it is empty, the `message_payload` TLV
    /// of SMPP 5.0.
    pub fn content(&self) -> &[u8] {
        match tlv::values(&self.tlvs, Tlv::MESSAGE_PAYLOAD).next() {
            Some(payload) if self.short_message.is_empty() => payload,
            _ => &self.short_message,
        }
    }

    /// Decodes the PDU body (the bytes after the 16-byte header). Never panics
    /// on untrusted input.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        // Struct fields are evaluated in the order written: the wire order.
        Ok(Self {
            message_id: r.read_cstr("message_id")?,
            source_addr_ton: r.read_u8("source_addr_ton")?,
            source_addr_npi: r.read_u8("source_addr_npi")?,
            source_addr: r.read_cstr("source_addr")?,
            schedule_delivery_time: r.read_cstr("schedule_delivery_time")?,
            validity_period: r.read_cstr("validity_period")?,
            registered_delivery: RegisteredDelivery(r.read_u8("registered_delivery")?),
            sm_default_msg_id: r.read_u8("sm_default_msg_id")?,
            short_message: r.read_short_message()?,
            tlvs: r.read_tlvs()?,
        })
    }

    /// Serialises the full PDU (header + body) into `out`.
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode(&self, sequence_number: u32, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut body = Vec::new();
        write_cstr(&mut body, "message_id", &self.message_id, 64)?;
        body.extend([self.source_addr_ton, self.source_addr_npi]);
        write_cstr(&mut body, "source_addr", &self.source_addr, 20)?;
        write_cstr(
            &mut body,
            "schedule_delivery_time",
            &self.schedule_delivery_time,
            16,
        )?;
        write_cstr(&mut body, "validity_period", &self.validity_period, 16)?;
        body.extend([self.registered_delivery.0, self.sm_default_msg_id]);
        write_short_message(&mut body, &self.short_message)?;
        write_tlvs(&mut body, &self.tlvs)?;
        write_pdu(
            out,
            CommandId::ReplaceSm,
            CommandStatus::ESME_ROK,
            sequence_number,
            &body,
        )
    }
}
