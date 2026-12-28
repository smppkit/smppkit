//! Header-only PDUs: `unbind` (§4.2), `generic_nack` (§4.3), `enquire_link` (§4.11),
//! `cancel_sm_resp` (§4.9.2) and `replace_sm_resp` (§4.10.2).
//!
//! Per SMPP 3.4 §4, these PDUs carry **no body and no TLV parameters**: the
//! wire frame is exactly the 16-byte header. Any extra bytes in the frame are
//! silently ignored on decode to tolerate non-conforming implementations.

use super::{CommandId, CommandStatus, EncodeError, HEADER_LEN, Header};

/// Marker type for PDUs that are header-only in SMPP 3.4: `unbind`,
/// `unbind_resp`, `generic_nack`, `enquire_link`, `enquire_link_resp`,
/// `cancel_sm_resp`, `replace_sm_resp`, and `cancel_broadcast_sm_resp` in SMPP 5.0.
///
/// These PDUs have no body fields and no TLV parameters. The encoded form is
/// always exactly 16 bytes (the SMPP header). Extra bytes received on the wire
/// are silently discarded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeaderOnlyBody;

impl HeaderOnlyBody {
    /// Decodes the PDU body (the bytes after the 16-byte header).
    ///
    /// Any bytes present are silently ignored — the spec forbids a body for
    /// these PDUs, but non-conforming peers may send one. Never panics.
    pub fn decode_body(_body: &[u8]) -> Result<Self, super::DecodeError> {
        Ok(Self)
    }

    /// Serialises an `unbind` PDU (§4.2.1) into `out`.
    pub fn encode_unbind(self, sequence_number: u32, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.encode_with(
            CommandId::Unbind,
            sequence_number,
            CommandStatus::ESME_ROK,
            out,
        )
    }

    /// Serialises an `unbind_resp` PDU (§4.2.2) into `out`.
    pub fn encode_unbind_resp(
        self,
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
        self,
        sequence_number: u32,
        command_status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(CommandId::GenericNack, sequence_number, command_status, out)
    }

    /// Serialises an `enquire_link` PDU (§4.11.1) into `out`.
    pub fn encode_enquire_link(
        self,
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
        self,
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

    /// Serialises a `cancel_sm_resp` PDU (§4.9.2) into `out`.
    pub fn encode_cancel_sm_resp(
        self,
        sequence_number: u32,
        command_status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(
            CommandId::CancelSmResp,
            sequence_number,
            command_status,
            out,
        )
    }

    /// Serialises a `replace_sm_resp` PDU (§4.10.2) into `out`.
    pub fn encode_replace_sm_resp(
        self,
        sequence_number: u32,
        command_status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(
            CommandId::ReplaceSmResp,
            sequence_number,
            command_status,
            out,
        )
    }

    /// Serialises a `cancel_broadcast_sm_resp` PDU (SMPP 5.0 §4.6.2.3) into `out`.
    pub fn encode_cancel_broadcast_sm_resp(
        self,
        sequence_number: u32,
        command_status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(
            CommandId::CancelBroadcastSmResp,
            sequence_number,
            command_status,
            out,
        )
    }

    fn encode_with(
        self,
        command_id: CommandId,
        sequence_number: u32,
        command_status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        Header {
            command_length: u32::try_from(HEADER_LEN).expect("16 fits u32"),
            command_id,
            command_status,
            sequence_number,
        }
        .encode(out);
        Ok(())
    }
}
