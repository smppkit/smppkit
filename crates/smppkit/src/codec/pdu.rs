//! Top-level [`Pdu`] enum: one decoded SMPP frame ready for the session layer.

use super::{
    AlertNotification, BindBody, BindResp, BroadcastSm, BroadcastSmResp, CancelBroadcastSm,
    CancelSm, CommandId, CommandStatus, DataSm, DataSmResp, DecodeError, DeliverSmResp,
    EncodeError, HEADER_LEN, Header, HeaderOnlyBody, Outbind, QueryBroadcastSm,
    QueryBroadcastSmResp, QuerySm, QuerySmResp, ReplaceSm, SubmitMulti, SubmitMultiResp, SubmitSm,
    SubmitSmResp, Tlv, header, tlv,
};

/// A fully-decoded SMPP PDU — header dispatched to the right body type.
///
/// `sequence_number` and `command_status` are returned separately by
/// [`Pdu::decode`] so that callers can correlate responses with requests
/// without matching on every variant.
///
/// Unknown `command_id` values land in [`Pdu::Unknown`] so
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
    /// `data_sm` request (§4.7.1).
    DataSm(DataSm),
    /// `data_sm_resp` response (§4.7.2).
    DataSmResp(DataSmResp),
    /// `query_sm` request (§4.8.1).
    QuerySm(QuerySm),
    /// `query_sm_resp` response (§4.8.2).
    QuerySmResp(QuerySmResp),
    /// `cancel_sm` request (§4.9.1).
    CancelSm(CancelSm),
    /// `cancel_sm_resp` response (§4.9.2).
    CancelSmResp(HeaderOnlyBody),
    /// `replace_sm` request (§4.10.1).
    ReplaceSm(ReplaceSm),
    /// `replace_sm_resp` response (§4.10.2).
    ReplaceSmResp(HeaderOnlyBody),
    /// `submit_multi` request (§4.5.1).
    SubmitMulti(SubmitMulti),
    /// `submit_multi_resp` response (§4.5.2).
    SubmitMultiResp(SubmitMultiResp),
    /// `outbind` request, without a response (§4.1.7.1).
    Outbind(Outbind),
    /// `alert_notification` request, without a response (§4.12.1).
    AlertNotification(AlertNotification),
    /// `broadcast_sm` request (SMPP 5.0 §4.4.1.1).
    BroadcastSm(BroadcastSm),
    /// `broadcast_sm_resp` response (SMPP 5.0 §4.4.1.2).
    BroadcastSmResp(BroadcastSmResp),
    /// `query_broadcast_sm` request (SMPP 5.0 §4.6.1.1).
    QueryBroadcastSm(QueryBroadcastSm),
    /// `query_broadcast_sm_resp` response (SMPP 5.0 §4.6.1.3).
    QueryBroadcastSmResp(QueryBroadcastSmResp),
    /// `cancel_broadcast_sm` request (SMPP 5.0 §4.6.2.1).
    CancelBroadcastSm(CancelBroadcastSm),
    /// `cancel_broadcast_sm_resp` response (SMPP 5.0 §4.6.2.3).
    CancelBroadcastSmResp(HeaderOnlyBody),
    /// A PDU with a `command_id` that SMPP does not define.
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
            CommandId::DataSm => Self::DataSm(DataSm::decode_body(body)?),
            CommandId::DataSmResp => Self::DataSmResp(DataSmResp::decode_body(body)?),
            CommandId::QuerySm => Self::QuerySm(QuerySm::decode_body(body)?),
            CommandId::QuerySmResp => Self::QuerySmResp(QuerySmResp::decode_body(body)?),
            CommandId::CancelSm => Self::CancelSm(CancelSm::decode_body(body)?),
            CommandId::CancelSmResp => Self::CancelSmResp(HeaderOnlyBody::decode_body(body)?),
            CommandId::ReplaceSm => Self::ReplaceSm(ReplaceSm::decode_body(body)?),
            CommandId::ReplaceSmResp => Self::ReplaceSmResp(HeaderOnlyBody::decode_body(body)?),
            CommandId::SubmitMulti => Self::SubmitMulti(SubmitMulti::decode_body(body)?),
            CommandId::SubmitMultiResp => {
                Self::SubmitMultiResp(SubmitMultiResp::decode_body(body)?)
            }
            CommandId::Outbind => Self::Outbind(Outbind::decode_body(body)?),
            CommandId::AlertNotification => {
                Self::AlertNotification(AlertNotification::decode_body(body)?)
            }
            CommandId::BroadcastSm => Self::BroadcastSm(BroadcastSm::decode_body(body)?),
            CommandId::BroadcastSmResp => {
                Self::BroadcastSmResp(BroadcastSmResp::decode_body(body)?)
            }
            CommandId::QueryBroadcastSm => {
                Self::QueryBroadcastSm(QueryBroadcastSm::decode_body(body)?)
            }
            CommandId::QueryBroadcastSmResp => {
                Self::QueryBroadcastSmResp(QueryBroadcastSmResp::decode_body(body)?)
            }
            CommandId::CancelBroadcastSm => {
                Self::CancelBroadcastSm(CancelBroadcastSm::decode_body(body)?)
            }
            CommandId::CancelBroadcastSmResp => {
                Self::CancelBroadcastSmResp(HeaderOnlyBody::decode_body(body)?)
            }
            CommandId::Other(_) => Self::Unknown {
                header,
                body: body.to_vec(),
            },
        };
        Ok((pdu, header.sequence_number, header.command_status))
    }

    /// `command_id` of this PDU (§5.1.2).
    pub fn command_id(&self) -> CommandId {
        match self {
            Self::BindTransmitter(_) => CommandId::BindTransmitter,
            Self::BindTransmitterResp(_) => CommandId::BindTransmitterResp,
            Self::BindReceiver(_) => CommandId::BindReceiver,
            Self::BindReceiverResp(_) => CommandId::BindReceiverResp,
            Self::BindTransceiver(_) => CommandId::BindTransceiver,
            Self::BindTransceiverResp(_) => CommandId::BindTransceiverResp,
            Self::SubmitSm(_) => CommandId::SubmitSm,
            Self::SubmitSmResp(_) => CommandId::SubmitSmResp,
            Self::DeliverSm(_) => CommandId::DeliverSm,
            Self::DeliverSmResp(_) => CommandId::DeliverSmResp,
            Self::Unbind(_) => CommandId::Unbind,
            Self::UnbindResp(_) => CommandId::UnbindResp,
            Self::GenericNack(_) => CommandId::GenericNack,
            Self::EnquireLink(_) => CommandId::EnquireLink,
            Self::EnquireLinkResp(_) => CommandId::EnquireLinkResp,
            Self::DataSm(_) => CommandId::DataSm,
            Self::DataSmResp(_) => CommandId::DataSmResp,
            Self::QuerySm(_) => CommandId::QuerySm,
            Self::QuerySmResp(_) => CommandId::QuerySmResp,
            Self::CancelSm(_) => CommandId::CancelSm,
            Self::CancelSmResp(_) => CommandId::CancelSmResp,
            Self::ReplaceSm(_) => CommandId::ReplaceSm,
            Self::ReplaceSmResp(_) => CommandId::ReplaceSmResp,
            Self::SubmitMulti(_) => CommandId::SubmitMulti,
            Self::SubmitMultiResp(_) => CommandId::SubmitMultiResp,
            Self::Outbind(_) => CommandId::Outbind,
            Self::AlertNotification(_) => CommandId::AlertNotification,
            Self::BroadcastSm(_) => CommandId::BroadcastSm,
            Self::BroadcastSmResp(_) => CommandId::BroadcastSmResp,
            Self::QueryBroadcastSm(_) => CommandId::QueryBroadcastSm,
            Self::QueryBroadcastSmResp(_) => CommandId::QueryBroadcastSmResp,
            Self::CancelBroadcastSm(_) => CommandId::CancelBroadcastSm,
            Self::CancelBroadcastSmResp(_) => CommandId::CancelBroadcastSmResp,
            Self::Unknown { header, .. } => header.command_id,
        }
    }

    /// Value of the `congestion_state` TLV of a response to a message (SMPP 5.0
    /// §4.8.4.18): load of the peer, from 0 (idle) to 100 (congested). `None` if the
    /// PDU does not give it, or is not such a response.
    pub fn congestion_state(&self) -> Option<u8> {
        self.response_tlvs().and_then(tlv::congestion_state)
    }

    fn response_tlvs(&self) -> Option<&[Tlv]> {
        match self {
            Self::SubmitSmResp(SubmitSmResp { tlvs, .. })
            | Self::DeliverSmResp(DeliverSmResp { tlvs, .. })
            | Self::DataSmResp(DataSmResp { tlvs, .. })
            | Self::SubmitMultiResp(SubmitMultiResp { tlvs, .. })
            | Self::BroadcastSmResp(BroadcastSmResp { tlvs, .. })
            | Self::QueryBroadcastSmResp(QueryBroadcastSmResp { tlvs, .. }) => Some(tlvs),
            _ => None,
        }
    }

    /// Adds a `congestion_state` TLV to a response that takes one.
    #[cfg(any(feature = "server", feature = "testkit"))]
    pub(crate) fn add_congestion_state(&mut self, percentage: u8) {
        if let Self::SubmitSmResp(SubmitSmResp { tlvs, .. })
        | Self::DataSmResp(DataSmResp { tlvs, .. })
        | Self::SubmitMultiResp(SubmitMultiResp { tlvs, .. })
        | Self::BroadcastSmResp(BroadcastSmResp { tlvs, .. })
        | Self::QueryBroadcastSmResp(QueryBroadcastSmResp { tlvs, .. }) = self
        {
            tlvs.push(Tlv::congestion_state(percentage.min(100)));
        }
    }

    /// Encodes this PDU into `out`.
    ///
    /// `command_status` is meaningful only for response PDUs; it is ignored
    /// for requests, which always encode `ESME_ROK` per spec §3.2.
    ///
    /// # Errors
    ///
    /// Returns [`EncodeError`] if any field fails validation, or if the PDU is
    /// longer than [`MAX_PDU_LEN`](super::MAX_PDU_LEN).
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
            Self::DataSm(p) => p.encode(sequence_number, out),
            Self::DataSmResp(p) => p.encode(sequence_number, command_status, out),
            Self::QuerySm(p) => p.encode(sequence_number, out),
            Self::QuerySmResp(p) => p.encode(sequence_number, command_status, out),
            Self::CancelSm(p) => p.encode(sequence_number, out),
            Self::CancelSmResp(p) => p.encode_cancel_sm_resp(sequence_number, command_status, out),
            Self::ReplaceSm(p) => p.encode(sequence_number, out),
            Self::ReplaceSmResp(p) => {
                p.encode_replace_sm_resp(sequence_number, command_status, out)
            }
            Self::SubmitMulti(p) => p.encode(sequence_number, out),
            Self::SubmitMultiResp(p) => p.encode(sequence_number, command_status, out),
            Self::Outbind(p) => p.encode(sequence_number, out),
            Self::AlertNotification(p) => p.encode(sequence_number, out),
            Self::BroadcastSm(p) => p.encode(sequence_number, out),
            Self::BroadcastSmResp(p) => p.encode(sequence_number, command_status, out),
            Self::QueryBroadcastSm(p) => p.encode(sequence_number, out),
            Self::QueryBroadcastSmResp(p) => p.encode(sequence_number, command_status, out),
            Self::CancelBroadcastSm(p) => p.encode(sequence_number, out),
            Self::CancelBroadcastSmResp(p) => {
                p.encode_cancel_broadcast_sm_resp(sequence_number, command_status, out)
            }
            Self::Unknown {
                header: Header { command_id, .. },
                body,
            } => {
                Header {
                    command_length: header::command_length(body.len())?,
                    command_id: *command_id,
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
