//! Responses made of a `message_id` and optional parameters: `submit_sm_resp`,
//! `deliver_sm_resp`, `data_sm_resp`, `broadcast_sm_resp` and
//! `query_broadcast_sm_resp`.

use super::{
    CommandId, CommandStatus, DecodeError, EncodeError, HEADER_LEN, Tlv,
    buf::{Reader, write_cstr, write_tlvs},
    header::write_pdu_with,
};

pub(super) fn decode(body: &[u8]) -> Result<(String, Vec<Tlv>), DecodeError> {
    if body.is_empty() {
        return Ok(Default::default());
    }
    let mut r = Reader::new(body);
    Ok((r.read_cstr("message_id")?, r.read_tlvs()?))
}

pub(super) fn encode(
    out: &mut Vec<u8>,
    command_id: CommandId,
    status: CommandStatus,
    sequence_number: u32,
    message_id: &str,
    tlvs: &[Tlv],
) -> Result<(), EncodeError> {
    out.reserve(HEADER_LEN + message_id.len() + 1);
    write_pdu_with(out, command_id, status, sequence_number, |out| {
        write_cstr(out, "message_id", message_id, 64)?;
        write_tlvs(out, tlvs)
    })
}

/// Implements the codec of a response with the fields `message_id` and `tlvs`.
macro_rules! message_resp {
    ($name:ident) => {
        impl $name {
            /// Decodes the PDU body (the bytes after the 16-byte header). Never
            /// panics on untrusted input.
            ///
            /// An empty body (some SMSCs send this on error) is accepted and
            /// returns `message_id == ""`.
            pub fn decode_body(body: &[u8]) -> Result<Self, $crate::codec::DecodeError> {
                let (message_id, tlvs) = $crate::codec::message_resp::decode(body)?;
                Ok(Self { message_id, tlvs })
            }

            /// Serialises the full PDU (header + body) into `out`. `status` is
            /// [`CommandStatus::ESME_ROK`](crate::codec::CommandStatus::ESME_ROK) on
            /// success.
            ///
            /// Returns [`EncodeError`](crate::codec::EncodeError) if any field fails
            /// validation.
            pub fn encode(
                &self,
                sequence_number: u32,
                status: $crate::codec::CommandStatus,
                out: &mut Vec<u8>,
            ) -> Result<(), $crate::codec::EncodeError> {
                $crate::codec::message_resp::encode(
                    out,
                    $crate::codec::CommandId::$name,
                    status,
                    sequence_number,
                    &self.message_id,
                    &self.tlvs,
                )
            }

            /// Value of the `congestion_state` TLV (SMPP 5.0 §4.8.4.18): load of the
            /// peer, from 0 (idle) to 100 (congested). `None` if it does not give it.
            pub fn congestion_state(&self) -> Option<u8> {
                $crate::codec::tlv::congestion_state(&self.tlvs)
            }
        }
    };
}
pub(super) use message_resp;
