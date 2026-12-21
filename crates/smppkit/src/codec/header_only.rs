//! Header-only PDUs: `unbind` (§4.2), `generic_nack` (§4.3), `enquire_link` (§4.11).
//!
//! These PDUs carry no mandatory body fields; any trailing bytes are TLV optional
//! parameters (§3.2.4, §5.3).

use super::{
    CommandId, CommandStatus, DecodeError, EncodeError, HEADER_LEN, Header, Tlv, buf::Reader,
};

/// Body for PDUs that carry no mandatory fields: `unbind`, `unbind_resp`,
/// `generic_nack`, `enquire_link`, and `enquire_link_resp`.
///
/// The on-wire body is empty in the common case; any trailing bytes are decoded
/// as TLV optional parameters.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HeaderOnlyBody {
    /// Optional TLV parameters (§5.3).
    pub tlvs: Vec<Tlv>,
}

impl HeaderOnlyBody {
    /// Decodes the PDU body (the bytes after the 16-byte header).
    ///
    /// An empty body is valid; any bytes present are decoded as TLVs.
    /// Never panics on untrusted input.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        let tlvs = r.read_tlvs()?;
        Ok(Self { tlvs })
    }

    /// Serialises an `unbind` PDU (§4.2.1) into `out`.
    pub fn encode_unbind(
        &self,
        sequence_number: u32,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(
            CommandId::Unbind,
            sequence_number,
            CommandStatus::ESME_ROK,
            out,
        )
    }

    /// Serialises an `unbind_resp` PDU (§4.2.2) into `out`.
    pub fn encode_unbind_resp(
        &self,
        sequence_number: u32,
        command_status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(CommandId::UnbindResp, sequence_number, command_status, out)
    }

    /// Serialises a `generic_nack` PDU (§4.3) into `out`.
    ///
    /// `command_status` carries the reason for the nack (e.g.
    /// [`CommandStatus::ESME_RINVCMDID`]).
    pub fn encode_generic_nack(
        &self,
        sequence_number: u32,
        command_status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(CommandId::GenericNack, sequence_number, command_status, out)
    }

    /// Serialises an `enquire_link` PDU (§4.11.1) into `out`.
    pub fn encode_enquire_link(
        &self,
        sequence_number: u32,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(
            CommandId::EnquireLink,
            sequence_number,
            CommandStatus::ESME_ROK,
            out,
        )
    }

    /// Serialises an `enquire_link_resp` PDU (§4.11.2) into `out`.
    pub fn encode_enquire_link_resp(
        &self,
        sequence_number: u32,
        command_status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(
            CommandId::EnquireLinkResp,
            sequence_number,
            command_status,
            out,
        )
    }

    fn encode_with(
        &self,
        command_id: CommandId,
        sequence_number: u32,
        command_status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        let mut body = Vec::new();
        for tlv in &self.tlvs {
            tlv.encode(&mut body)?;
        }
        Header {
            command_length: u32::try_from(HEADER_LEN + body.len()).expect("PDU length fits u32"),
            command_id,
            command_status,
            sequence_number,
        }
        .encode(out);
        out.extend_from_slice(&body);
        Ok(())
    }
}
