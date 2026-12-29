//! `query_sm` (§4.8.1) and `query_sm_resp` (§4.8.2).

use super::{
    CommandId, CommandStatus, DecodeError, EncodeError, SubmitSm,
    buf::{Reader, write_cstr},
    header::write_pdu,
};

/// `query_sm` PDU body (§4.8.1): asks for the state of a submitted message.
///
/// No optional parameters in SMPP 3.4. TLVs sent by a peer anyway are ignored on
/// decode (§3.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuerySm {
    /// Identifier given by the SMSC in the response to the submission
    /// (§5.2.23). Max 64 chars.
    pub message_id: String,
    /// TON of the source address of the message (§5.2.5).
    pub source_addr_ton: u8,
    /// NPI of the source address of the message (§5.2.6).
    pub source_addr_npi: u8,
    /// Source address of the message, as submitted (§5.2.8). Max 20 chars.
    pub source_addr: String,
}

impl QuerySm {
    /// Asks for the state of `message`. `message_id` is the one of its response.
    ///
    /// Copies the source address, its TON and its NPI: an SMSC refuses the request if
    /// they are not those of the message.
    pub fn for_message(message_id: impl Into<String>, message: &SubmitSm) -> Self {
        Self {
            message_id: message_id.into(),
            source_addr_ton: message.source_addr_ton,
            source_addr_npi: message.source_addr_npi,
            source_addr: message.source_addr.clone(),
        }
    }

    /// Decodes the PDU body (the bytes after the 16-byte header). Never panics
    /// on untrusted input.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        let (message_id, source_addr_ton, source_addr_npi, source_addr) = read_query(&mut r)?;
        let pdu = Self {
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
        };
        r.ignore_unexpected_tlvs()?;
        Ok(pdu)
    }

    /// Serialises the full PDU (header + body) into `out`.
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode(&self, sequence_number: u32, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut body = Vec::new();
        write_query(
            &mut body,
            &self.message_id,
            [self.source_addr_ton, self.source_addr_npi],
            &self.source_addr,
        )?;
        write_pdu(
            out,
            CommandId::QuerySm,
            CommandStatus::ESME_ROK,
            sequence_number,
            &body,
        )
    }
}

/// Reads the fields that name a submitted message, shared with `query_broadcast_sm`
/// and `cancel_broadcast_sm`: `message_id`, then the TON, the NPI and the source
/// address.
pub(super) fn read_query(r: &mut Reader<'_>) -> Result<(String, u8, u8, String), DecodeError> {
    // Evaluated in the order written: the wire order.
    Ok((
        r.read_cstr("message_id")?,
        r.read_u8("source_addr_ton")?,
        r.read_u8("source_addr_npi")?,
        r.read_cstr("source_addr")?,
    ))
}

/// The reverse of [`read_query`].
pub(super) fn write_query(
    out: &mut Vec<u8>,
    message_id: &str,
    ton_npi: [u8; 2],
    source_addr: &str,
) -> Result<(), EncodeError> {
    write_cstr(out, "message_id", message_id, 64)?;
    out.extend(ton_npi);
    write_cstr(out, "source_addr", source_addr, 20)
}

/// `query_sm_resp` PDU body (§4.8.2).
///
/// No optional parameters in SMPP 3.4. TLVs sent by a peer anyway are ignored on
/// decode (§3.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QuerySmResp {
    /// Identifier of the message (§5.2.23). Max 64 chars.
    pub message_id: String,
    /// When the message reached its final state, in the format of §7.1.1, see
    /// [`format_absolute_time`](crate::receipt::format_absolute_time). Empty if it has
    /// not yet. Max 16 chars.
    pub final_date: String,
    /// State of the message (§5.2.28). See [`QuerySmResp::state`].
    pub message_state: u8,
    /// Network error code of a failed delivery. The values depend on the
    /// network and the SMSC.
    pub error_code: u8,
}

impl QuerySmResp {
    /// Decodes the PDU body (the bytes after the 16-byte header). Never panics
    /// on untrusted input.
    ///
    /// An empty body (some SMSCs send this on error) is accepted: every field is
    /// then zero or empty.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        if body.is_empty() {
            return Ok(Self::default());
        }
        let mut r = Reader::new(body);
        let pdu = Self {
            message_id: r.read_cstr("message_id")?,
            final_date: r.read_cstr("final_date")?,
            message_state: r.read_u8("message_state")?,
            error_code: r.read_u8("error_code")?,
        };
        r.ignore_unexpected_tlvs()?;
        Ok(pdu)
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
        write_cstr(&mut body, "final_date", &self.final_date, 16)?;
        body.extend([self.message_state, self.error_code]);
        write_pdu(out, CommandId::QuerySmResp, status, sequence_number, &body)
    }
}
