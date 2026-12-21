//! Top-level [`Pdu`] enum: one decoded SMPP frame ready for the session layer.

use super::{
    BindBody, BindResp, CommandId, CommandStatus, DecodeError, DeliverSmResp, EncodeError,
    HEADER_LEN, Header, HeaderOnlyBody, MAX_PDU_LEN, SubmitSm, SubmitSmResp,
};

/// A fully-decoded SMPP 3.4 PDU — header dispatched to the right body type.
///
/// `sequence_number` and `command_status` are returned separately by
/// [`Pdu::decode`] so that callers can correlate responses with requests
/// without matching on every variant.
///
/// Unknown or unimplemented `command_id` values land in [`Pdu::Unknown`] so
/// the session layer can respond with `generic_nack` without losing framing
/// information.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    /// `bind_transmitter` request (§4.1.1).
    BindTransmitter(BindBody),
    /// `bind_transmitter_resp` response (§4.1.1.1).
    BindTransmitterResp(BindResp),
    /// `bind_receiver` request (§4.1.2).
    BindReceiver(BindBody),
    /// `bind_receiver_resp` response (§4.1.2.1).
    BindReceiverResp(BindResp),
    /// `bind_transceiver` request (§4.1.5).
    BindTransceiver(BindBody),
    /// `bind_transceiver_resp` response (§4.1.5.1).
    BindTransceiverResp(BindResp),
    /// `submit_sm` request (§4.4.1).
    SubmitSm(SubmitSm),
    /// `submit_sm_resp` response (§4.4.2).
    SubmitSmResp(SubmitSmResp),
    /// `deliver_sm` request (§4.6.1).
    DeliverSm(SubmitSm),
    /// `deliver_sm_resp` response (§4.6.2).
    DeliverSmResp(DeliverSmResp),
    /// `unbind` request (§4.2.1).
    Unbind(HeaderOnlyBody),
    /// `unbind_resp` response (§4.2.2).
    UnbindResp(HeaderOnlyBody),
    /// `generic_nack` response (§4.3).
    GenericNack(HeaderOnlyBody),
    /// `enquire_link` request (§4.11.1).
    EnquireLink(HeaderOnlyBody),
    /// `enquire_link_resp` response (§4.11.2).
    EnquireLinkResp(HeaderOnlyBody),
    /// A PDU with an unrecognised or not-yet-implemented `command_id`.
    ///
    /// The session layer should reply with `generic_nack` and
    /// `ESME_RINVCMDID` (§4.3).
    Unknown {
        /// The raw header of the unrecognised PDU.
        header: Header,
        /// The raw body bytes (may be empty).
        body: Vec<u8>,
    },
}

impl Pdu {
    /// Decodes one PDU from the start of `buf`.
    ///
    /// Returns `(pdu, sequence_number, command_status)`.  On success the PDU
    /// occupies exactly the first `header.command_length` bytes of `buf`; the
    /// caller should advance their read cursor by that amount.
    ///
    /// # Errors
    ///
    /// - [`DecodeError::Incomplete`] with `needed = HEADER_LEN` if `buf` has
    ///   fewer than 16 bytes.
    /// - [`DecodeError::Incomplete`] with `needed = command_length` if `buf`
    ///   has the header but not the full body.
    /// - [`DecodeError::InvalidLength`] if `command_length` is out of range.
    /// - Any body-decode error from the per-PDU decoder.
    pub fn decode(buf: &[u8]) -> Result<(Self, u32, CommandStatus), DecodeError> {
        let header = Header::decode(buf)?;
        // Header::decode already validated command_length ≤ MAX_PDU_LEN (64 KiB).
        let len = usize::try_from(header.command_length)
            .expect("validated: command_length ≤ MAX_PDU_LEN");
        if buf.len() < len {
            return Err(DecodeError::Incomplete { needed: len });
        }
        let body = &buf[HEADER_LEN..len];
        let pdu = match header.command_id {
            CommandId::BindTransmitter => Self::BindTransmitter(BindBody::decode_body(body)?),
            CommandId::BindTransmitterResp => {
                Self::BindTransmitterResp(BindResp::decode_body(body)?)
            }
            CommandId::BindReceiver => Self::BindReceiver(BindBody::decode_body(body)?),
            CommandId::BindReceiverResp => Self::BindReceiverResp(BindResp::decode_body(body)?),
            CommandId::BindTransceiver => Self::BindTransceiver(BindBody::decode_body(body)?),
            CommandId::BindTransceiverResp => {
                Self::BindTransceiverResp(BindResp::decode_body(body)?)
            }
            CommandId::SubmitSm => Self::SubmitSm(SubmitSm::decode_body(body)?),
            CommandId::SubmitSmResp => Self::SubmitSmResp(SubmitSmResp::decode_body(body)?),
            CommandId::DeliverSm => Self::DeliverSm(SubmitSm::decode_body(body)?),
            CommandId::DeliverSmResp => Self::DeliverSmResp(DeliverSmResp::decode_body(body)?),
            CommandId::Unbind => Self::Unbind(HeaderOnlyBody::decode_body(body)?),
            CommandId::UnbindResp => Self::UnbindResp(HeaderOnlyBody::decode_body(body)?),
            CommandId::GenericNack => Self::GenericNack(HeaderOnlyBody::decode_body(body)?),
            CommandId::EnquireLink => Self::EnquireLink(HeaderOnlyBody::decode_body(body)?),
            CommandId::EnquireLinkResp => Self::EnquireLinkResp(HeaderOnlyBody::decode_body(body)?),
            _ => Self::Unknown {
                header,
                body: body.to_vec(),
            },
        };
        Ok((pdu, header.sequence_number, header.command_status))
    }

    /// Encodes this PDU into `out`.
    ///
    /// `command_status` is meaningful only for response PDUs; it is ignored
    /// for requests, which always encode `ESME_ROK` per spec §3.2.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode(
        &self,
        sequence_number: u32,
        command_status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        match self {
            Self::BindTransmitter(b) => b.encode_transmitter(sequence_number, out),
            Self::BindTransmitterResp(b) => {
                b.encode_transmitter_resp(sequence_number, command_status, out)
            }
            Self::BindReceiver(b) => b.encode_receiver(sequence_number, out),
            Self::BindReceiverResp(b) => {
                b.encode_receiver_resp(sequence_number, command_status, out)
            }
            Self::BindTransceiver(b) => b.encode_transceiver(sequence_number, out),
            Self::BindTransceiverResp(b) => {
                b.encode_transceiver_resp(sequence_number, command_status, out)
            }
            Self::SubmitSm(p) => p.encode(sequence_number, out),
            Self::SubmitSmResp(p) => p.encode(sequence_number, command_status, out),
            Self::DeliverSm(p) => p.encode_deliver_sm(sequence_number, out),
            Self::DeliverSmResp(p) => p.encode(sequence_number, command_status, out),
            Self::Unbind(p) => p.encode_unbind(sequence_number, out),
            Self::UnbindResp(p) => p.encode_unbind_resp(sequence_number, command_status, out),
            Self::GenericNack(p) => p.encode_generic_nack(sequence_number, command_status, out),
            Self::EnquireLink(p) => p.encode_enquire_link(sequence_number, out),
            Self::EnquireLinkResp(p) => {
                p.encode_enquire_link_resp(sequence_number, command_status, out)
            }
            Self::Unknown { header, body } => {
                let total = HEADER_LEN + body.len();
                let command_length = u32::try_from(total)
                    .ok()
                    .filter(|&n| n <= MAX_PDU_LEN)
                    .ok_or(EncodeError::PduTooLong { actual: total })?;
                Header {
                    command_length,
                    command_id: header.command_id,
                    command_status,
                    sequence_number,
                }
                .encode(out);
                out.extend_from_slice(body);
                Ok(())
            }
        }
    }
}
