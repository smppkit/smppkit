//! TLV (Tag-Length-Value) optional parameters (§5.3, §3.2.4).

use std::fmt;

use super::{DecodeError, EncodeError, SmppVersion};

/// A TLV optional parameter (§5.3).
///
/// Wire format: `tag` (2 bytes BE) + `length` (2 bytes BE) + `value`
/// (`length` bytes). Maximum value length is 65535 bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    /// Tag identifying the parameter type.
    pub tag: u16,
    /// Raw value bytes. Maximum 65535 bytes.
    pub value: Vec<u8>,
}

/// Defines the tag constants and [`Tlv::tag_name`] from one list, so that they
/// cannot diverge.
macro_rules! tags {
    ($($(#[$doc:meta])* $name:ident = $value:literal, $spec_name:literal;)*) => {
        impl Tlv {
            $($(#[$doc])* pub const $name: u16 = $value;)*

            /// Name of a tag in the SMPP spec, for example `message_payload`, or
            /// `None` for a tag it does not define, such as a vendor-specific one.
            pub fn tag_name(tag: u16) -> Option<&'static str> {
                match tag {
                    $($value => Some($spec_name),)*
                    _ => None,
                }
            }
        }
    };
}

tags! {
    /// Tag of `dest_addr_subunit`: subunit of the destination device (§5.3.2.1).
    DEST_ADDR_SUBUNIT = 0x0005, "dest_addr_subunit";
    /// Tag of `source_addr_subunit`: subunit of the source device (§5.3.2.2).
    SOURCE_ADDR_SUBUNIT = 0x000D, "source_addr_subunit";
    /// Tag of `dest_network_type`: network type of the destination (§5.3.2.3).
    DEST_NETWORK_TYPE = 0x0006, "dest_network_type";
    /// Tag of `source_network_type`: network type of the source (§5.3.2.4).
    SOURCE_NETWORK_TYPE = 0x000E, "source_network_type";
    /// Tag of `dest_bearer_type`: bearer type of the destination (§5.3.2.5).
    DEST_BEARER_TYPE = 0x0007, "dest_bearer_type";
    /// Tag of `source_bearer_type`: bearer type of the source (§5.3.2.6).
    SOURCE_BEARER_TYPE = 0x000F, "source_bearer_type";
    /// Tag of `dest_telematics_id`: telematics identifier of the destination (§5.3.2.7).
    DEST_TELEMATICS_ID = 0x0008, "dest_telematics_id";
    /// Tag of `source_telematics_id`: telematics identifier of the source (§5.3.2.8).
    SOURCE_TELEMATICS_ID = 0x0010, "source_telematics_id";
    /// Tag of `qos_time_to_live`: how long to keep the message, in seconds (§5.3.2.9).
    QOS_TIME_TO_LIVE = 0x0017, "qos_time_to_live";
    /// Tag of `payload_type`: type of the payload, for example WCMP (§5.3.2.10).
    PAYLOAD_TYPE = 0x0019, "payload_type";
    /// Tag of `additional_status_info_text`: text explaining the status of a response (§5.3.2.11).
    ADDITIONAL_STATUS_INFO_TEXT = 0x001D, "additional_status_info_text";
    /// Tag of `receipted_message_id`: message a receipt is about (§5.3.2.12).
    RECEIPTED_MESSAGE_ID = 0x001E, "receipted_message_id";
    /// Tag of `ms_msg_wait_facilities`: message waiting indicator on the phone (§5.3.2.13).
    MS_MSG_WAIT_FACILITIES = 0x0030, "ms_msg_wait_facilities";
    /// Tag of `privacy_indicator`: privacy level of the message (§5.3.2.14).
    PRIVACY_INDICATOR = 0x0201, "privacy_indicator";
    /// Tag of `source_subaddress`: subaddress of the source (§5.3.2.15).
    SOURCE_SUBADDRESS = 0x0202, "source_subaddress";
    /// Tag of `dest_subaddress`: subaddress of the destination (§5.3.2.16).
    DEST_SUBADDRESS = 0x0203, "dest_subaddress";
    /// Tag of `user_message_reference`: reference chosen by the ESME (§5.3.2.17).
    USER_MESSAGE_REFERENCE = 0x0204, "user_message_reference";
    /// Tag of `user_response_code`: response code set by the user (§5.3.2.18).
    USER_RESPONSE_CODE = 0x0205, "user_response_code";
    /// Tag of `language_indicator`: language of the message (§5.3.2.19).
    LANGUAGE_INDICATOR = 0x020D, "language_indicator";
    /// Tag of `source_port`: application port of the source (§5.3.2.20).
    SOURCE_PORT = 0x020A, "source_port";
    /// Tag of `destination_port`: application port of the destination (§5.3.2.21).
    DESTINATION_PORT = 0x020B, "destination_port";
    /// Tag of `sar_msg_ref_num`: reference shared by the parts of a long message (§5.3.2.22).
    SAR_MSG_REF_NUM = 0x020C, "sar_msg_ref_num";
    /// Tag of `sar_total_segments`: number of parts of a long message (§5.3.2.23).
    SAR_TOTAL_SEGMENTS = 0x020E, "sar_total_segments";
    /// Tag of `sar_segment_seqnum`: number of this part, from 1 (§5.3.2.24).
    SAR_SEGMENT_SEQNUM = 0x020F, "sar_segment_seqnum";
    /// Tag of `sc_interface_version`: SMPP version supported by the SMSC (§5.3.2.25).
    SC_INTERFACE_VERSION = 0x0210, "sc_interface_version";
    /// Tag of `display_time`: how the phone displays the message (§5.3.2.26).
    DISPLAY_TIME = 0x1201, "display_time";
    /// Tag of `ms_validity`: validity of the message on the phone (§5.3.2.27).
    MS_VALIDITY = 0x1204, "ms_validity";
    /// Tag of `dpf_result`: whether the delivery pending flag was set (§5.3.2.28).
    DPF_RESULT = 0x0420, "dpf_result";
    /// Tag of `set_dpf`: asks to set the delivery pending flag (§5.3.2.29).
    SET_DPF = 0x0421, "set_dpf";
    /// Tag of `ms_availability_status`: availability of the phone (§5.3.2.30).
    MS_AVAILABILITY_STATUS = 0x0422, "ms_availability_status";
    /// Tag of `network_error_code`: error code from the network (§5.3.2.31).
    NETWORK_ERROR_CODE = 0x0423, "network_error_code";
    /// Tag of `message_payload`: message text too long for `short_message` (§5.3.2.32).
    MESSAGE_PAYLOAD = 0x0424, "message_payload";
    /// Tag of `delivery_failure_reason`: why the delivery failed (§5.3.2.33).
    DELIVERY_FAILURE_REASON = 0x0425, "delivery_failure_reason";
    /// Tag of `more_messages_to_send`: more messages follow for the same destination (§5.3.2.34).
    MORE_MESSAGES_TO_SEND = 0x0426, "more_messages_to_send";
    /// Tag of `message_state`: final state of a message (§5.3.2.35).
    MESSAGE_STATE = 0x0427, "message_state";
    /// Tag of `callback_num`: number to call back (§5.3.2.36).
    CALLBACK_NUM = 0x0381, "callback_num";
    /// Tag of `callback_num_pres_ind`: presentation and screening of the callback number (§5.3.2.37).
    CALLBACK_NUM_PRES_IND = 0x0302, "callback_num_pres_ind";
    /// Tag of `callback_num_atag`: text shown with the callback number (§5.3.2.38).
    CALLBACK_NUM_ATAG = 0x0303, "callback_num_atag";
    /// Tag of `number_of_messages`: number of messages in the mailbox (§5.3.2.39).
    NUMBER_OF_MESSAGES = 0x0304, "number_of_messages";
    /// Tag of `sms_signal`: alert signal of the phone (§5.3.2.40).
    SMS_SIGNAL = 0x1203, "sms_signal";
    /// Tag of `alert_on_message_delivery`: asks the phone to alert the user (§5.3.2.41).
    ALERT_ON_MESSAGE_DELIVERY = 0x130C, "alert_on_message_delivery";
    /// Tag of `its_reply_type`: how the user replies in an interactive session (§5.3.2.42).
    ITS_REPLY_TYPE = 0x1380, "its_reply_type";
    /// Tag of `its_session_info`: session information of an interactive session (§5.3.2.43).
    ITS_SESSION_INFO = 0x1383, "its_session_info";
    /// Tag of `ussd_service_op`: USSD service operation (§5.3.2.44).
    USSD_SERVICE_OP = 0x0501, "ussd_service_op";
    /// Tag of `congestion_state`: load of the peer that answers (SMPP 5.0 §4.8.4.18).
    CONGESTION_STATE = 0x0428, "congestion_state";
    /// Tag of `broadcast_channel_indicator`: basic or extended broadcast channel (SMPP 5.0 §4.8.4.7).
    BROADCAST_CHANNEL_INDICATOR = 0x0600, "broadcast_channel_indicator";
    /// Tag of `broadcast_content_type`: kind of content (SMPP 5.0 §4.8.4.8).
    BROADCAST_CONTENT_TYPE = 0x0601, "broadcast_content_type";
    /// Tag of `broadcast_content_type_info`: more about the kind of content (SMPP 5.0 §4.8.4.6).
    BROADCAST_CONTENT_TYPE_INFO = 0x0602, "broadcast_content_type_info";
    /// Tag of `broadcast_message_class`: class of the message on the phone (SMPP 5.0 §4.8.4.12).
    BROADCAST_MESSAGE_CLASS = 0x0603, "broadcast_message_class";
    /// Tag of `broadcast_rep_num`: how many times to broadcast (SMPP 5.0 §4.8.4.13).
    BROADCAST_REP_NUM = 0x0604, "broadcast_rep_num";
    /// Tag of `broadcast_frequency_interval`: time between two broadcasts (SMPP 5.0 §4.8.4.11).
    BROADCAST_FREQUENCY_INTERVAL = 0x0605, "broadcast_frequency_interval";
    /// Tag of `broadcast_area_identifier`: area of a broadcast. Also
    /// `failed_broadcast_area_identifier`, in a `broadcast_sm_resp` (SMPP 5.0 §4.8.4.4).
    BROADCAST_AREA_IDENTIFIER = 0x0606, "broadcast_area_identifier";
    /// Tag of `broadcast_error_status`: why an area failed (SMPP 5.0 §4.8.4.10).
    BROADCAST_ERROR_STATUS = 0x0607, "broadcast_error_status";
    /// Tag of `broadcast_area_success`: percentage of the cells of an area that accepted the message (SMPP 5.0 §4.8.4.5).
    BROADCAST_AREA_SUCCESS = 0x0608, "broadcast_area_success";
    /// Tag of `broadcast_end_time`: when the broadcast ended (SMPP 5.0 §4.8.4.9).
    BROADCAST_END_TIME = 0x0609, "broadcast_end_time";
    /// Tag of `broadcast_service_group`: group of phones to reach (SMPP 5.0 §4.8.4.14).
    BROADCAST_SERVICE_GROUP = 0x060A, "broadcast_service_group";
    /// Tag of `billing_identification`: billing information for the SMSC (SMPP 5.0 §4.8.4.3).
    BILLING_IDENTIFICATION = 0x060B, "billing_identification";
    /// Tag of `source_network_id`: network of the source (SMPP 5.0 §4.8.4.56).
    SOURCE_NETWORK_ID = 0x060D, "source_network_id";
    /// Tag of `dest_network_id`: network of the destination (SMPP 5.0 §4.8.4.25).
    DEST_NETWORK_ID = 0x060E, "dest_network_id";
    /// Tag of `source_node_id`: node of the source (SMPP 5.0 §4.8.4.58).
    SOURCE_NODE_ID = 0x060F, "source_node_id";
    /// Tag of `dest_node_id`: node of the destination (SMPP 5.0 §4.8.4.27).
    DEST_NODE_ID = 0x0610, "dest_node_id";
    /// Tag of `dest_addr_np_resolution`: whether number portability was checked (SMPP 5.0 §4.8.4.22).
    DEST_ADDR_NP_RESOLUTION = 0x0611, "dest_addr_np_resolution";
    /// Tag of `dest_addr_np_information`: number portability information (SMPP 5.0 §4.8.4.21).
    DEST_ADDR_NP_INFORMATION = 0x0612, "dest_addr_np_information";
    /// Tag of `dest_addr_np_country`: country of the operator of the destination (SMPP 5.0 §4.8.4.20).
    DEST_ADDR_NP_COUNTRY = 0x0613, "dest_addr_np_country";
}

/// Displays a tag with its name when it has one: `0x0424 (message_payload)`.
pub(crate) struct DisplayTag(pub(crate) u16);

impl fmt::Display for DisplayTag {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:04X}", self.0)?;
        match Tlv::tag_name(self.0) {
            Some(name) => write!(f, " ({name})"),
            None => Ok(()),
        }
    }
}

/// The `sar_*` TLVs (§5.3.2.22 to §5.3.2.24): place of a part in a long message.
///
/// Read them with [`SubmitSm::sar`](super::SubmitSm::sar). To send them:
///
/// ```
/// use smppkit::codec::{Sar, SubmitSm};
///
/// let sar = Sar { msg_ref_num: 7, total_segments: 2, segment_seqnum: 1 };
/// let mut sm = SubmitSm::new("12345", "33600000000", b"first part, ");
/// sm.tlvs.extend(sar.to_tlvs());
/// assert_eq!(sm.sar(), Some(sar));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sar {
    /// Reference shared by all the parts of the message.
    pub msg_ref_num: u16,
    /// Number of parts of the message.
    pub total_segments: u8,
    /// Number of this part, from 1.
    pub segment_seqnum: u8,
}

impl Sar {
    /// The three TLVs to add to the message.
    pub fn to_tlvs(self) -> [Tlv; 3] {
        [
            Tlv {
                tag: Tlv::SAR_MSG_REF_NUM,
                value: self.msg_ref_num.to_be_bytes().to_vec(),
            },
            Tlv {
                tag: Tlv::SAR_TOTAL_SEGMENTS,
                value: vec![self.total_segments],
            },
            Tlv {
                tag: Tlv::SAR_SEGMENT_SEQNUM,
                value: vec![self.segment_seqnum],
            },
        ]
    }
}

/// Values of the common tags. For the others, set `tag` and `value`.
impl Tlv {
    /// `message_payload` (§5.3.2.32): the content of a message, instead of
    /// `short_message`.
    pub fn message_payload(content: impl Into<Vec<u8>>) -> Self {
        Self {
            tag: Self::MESSAGE_PAYLOAD,
            value: content.into(),
        }
    }

    /// `receipted_message_id` (§5.3.2.12): the message that a receipt is about.
    /// Adds the final NUL.
    pub fn receipted_message_id(message_id: &str) -> Self {
        Self {
            tag: Self::RECEIPTED_MESSAGE_ID,
            value: [message_id.as_bytes(), b"\0"].concat(),
        }
    }

    /// `sc_interface_version` (§5.3.2.25): the version that an SMSC supports, in
    /// its bind response.
    pub fn sc_interface_version(version: SmppVersion) -> Self {
        Self {
            tag: Self::SC_INTERFACE_VERSION,
            value: vec![version.interface_version()],
        }
    }

    /// `congestion_state` (SMPP 5.0 §4.8.4.18): load of the peer that answers, from
    /// 0 (idle) to 100 (congested). Best kept from 80 to 90. Only for a 5.0 peer.
    pub fn congestion_state(percentage: u8) -> Self {
        Self {
            tag: Self::CONGESTION_STATE,
            value: vec![percentage],
        }
    }
}

/// Values of all the TLVs with this tag.
pub(super) fn values(tlvs: &[Tlv], tag: u16) -> impl Iterator<Item = &[u8]> {
    tlvs.iter()
        .filter(move |tlv| tlv.tag == tag)
        .map(|tlv| tlv.value.as_slice())
}

/// Value of the `congestion_state` TLV.
pub(super) fn congestion_state(tlvs: &[Tlv]) -> Option<u8> {
    values(tlvs, Tlv::CONGESTION_STATE).next()?.first().copied()
}

impl Tlv {
    /// Decodes one TLV record from the start of `buf`.
    ///
    /// Returns `(tlv, remaining)` where `remaining` is the slice after the
    /// consumed TLV. Returns [`DecodeError::Tlv`] if the buffer is truncated.
    pub fn decode_one(buf: &[u8]) -> Result<(Self, &[u8]), DecodeError> {
        let (tag, rest) = buf
            .split_first_chunk::<2>()
            .ok_or(DecodeError::Tlv { tag: None })?;
        let tag = u16::from_be_bytes(*tag);
        let truncated = DecodeError::Tlv { tag: Some(tag) };
        let Some((len, rest)) = rest.split_first_chunk::<2>() else {
            return Err(truncated);
        };
        let len = usize::from(u16::from_be_bytes(*len));
        let Some((value, rest)) = rest.split_at_checked(len) else {
            return Err(truncated);
        };
        let value = value.to_vec();
        Ok((Self { tag, value }, rest))
    }

    /// Decodes all TLV records from `buf`, consuming every byte.
    ///
    /// Returns [`DecodeError::Tlv`] if any record is truncated or malformed.
    pub fn decode_all(mut buf: &[u8]) -> Result<Vec<Self>, DecodeError> {
        let mut tlvs = Vec::new();
        while !buf.is_empty() {
            let (tlv, rest) = Self::decode_one(buf)?;
            tlvs.push(tlv);
            buf = rest;
        }
        Ok(tlvs)
    }

    /// Appends this TLV to `out` in wire format.
    ///
    /// Returns [`EncodeError::TlvValueTooLong`] if `value` exceeds 65535 bytes.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let len = u16::try_from(self.value.len()).map_err(|_| EncodeError::TlvValueTooLong {
            tag: self.tag,
            actual: self.value.len(),
        })?;
        out.extend_from_slice(&self.tag.to_be_bytes());
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.value);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // tag=0x020B (destination_port), length=3, value=[0x41, 0x42, 0x43] ("ABC")
    const WIRE: &[u8] = &[
        0x02, 0x0B, // tag
        0x00, 0x03, // length
        0x41, 0x42, 0x43, // value
    ];

    fn sample() -> Tlv {
        Tlv {
            tag: 0x020B,
            value: vec![0x41, 0x42, 0x43],
        }
    }

    #[test]
    fn decode_one_wire() {
        let (tlv, rest) = Tlv::decode_one(WIRE).unwrap();
        assert_eq!(tlv, sample());
        assert!(rest.is_empty());
    }

    #[test]
    fn decode_one_returns_remaining() {
        let mut buf = WIRE.to_vec();
        buf.extend_from_slice(&[0xFF]); // extra byte after TLV
        let (tlv, rest) = Tlv::decode_one(&buf).unwrap();
        assert_eq!(tlv, sample());
        assert_eq!(rest, &[0xFF]);
    }

    #[test]
    fn encode_round_trip() {
        let mut out = Vec::new();
        sample().encode(&mut out).unwrap();
        assert_eq!(out, WIRE);
    }

    #[test]
    fn decode_all_two_tlvs() {
        let mut wire = WIRE.to_vec();
        wire.extend_from_slice(WIRE);
        let tlvs = Tlv::decode_all(&wire).unwrap();
        assert_eq!(tlvs, vec![sample(), sample()]);
    }

    #[test]
    fn decode_all_empty_buf() {
        assert_eq!(Tlv::decode_all(&[]).unwrap(), vec![]);
    }

    #[test]
    fn encode_zero_length_value() {
        let tlv = Tlv {
            tag: 0x0001,
            value: vec![],
        };
        let mut out = Vec::new();
        tlv.encode(&mut out).unwrap();
        assert_eq!(out, [0x00, 0x01, 0x00, 0x00]);
    }

    #[test]
    fn value_at_max_length_encodes_ok() {
        let tlv = Tlv {
            tag: 0x0001,
            value: vec![0u8; 65535],
        };
        let mut out = Vec::new();
        tlv.encode(&mut out).unwrap();
        assert_eq!(out.len(), 4 + 65535);
    }

    #[test]
    fn value_over_max_length_errors() {
        let tlv = Tlv {
            tag: 0x0001,
            value: vec![0u8; 65536],
        };
        let mut out = Vec::new();
        assert_eq!(
            tlv.encode(&mut out),
            Err(EncodeError::TlvValueTooLong {
                tag: 0x0001,
                actual: 65536
            })
        );
    }

    #[test]
    fn truncate_every_offset_no_panic() {
        // Every prefix shorter than the full wire must yield DecodeError::Tlv,
        // naming the tag as soon as its two bytes are there.
        for len in 0..WIRE.len() {
            let tag = (len >= 2).then_some(0x020B);
            assert_eq!(
                Tlv::decode_one(&WIRE[..len]),
                Err(DecodeError::Tlv { tag }),
                "expected Err at length {len}"
            );
        }
    }

    #[test]
    fn error_message_names_the_tag() {
        let err = Tlv::decode_all(&WIRE[..5]).unwrap_err();
        assert_eq!(
            err.to_string(),
            "TLV 0x020B (destination_port) is truncated"
        );
    }

    #[test]
    fn truncated_two_tlvs_no_panic() {
        let wire: Vec<u8> = WIRE.iter().chain(WIRE.iter()).copied().collect();
        for len in 0..wire.len() {
            // decode_one on a truncated second TLV propagates the error
            let _ = Tlv::decode_all(&wire[..len]);
        }
    }

    #[test]
    fn tag_names() {
        for (tag, name) in [
            (0x0005, "dest_addr_subunit"),
            (0x0424, "message_payload"),
            (0x1383, "its_session_info"),
            (0x0428, "congestion_state"),
            (0x0613, "dest_addr_np_country"),
        ] {
            assert_eq!(Tlv::tag_name(tag), Some(name));
        }
        // Skipped by SMPP 5.0, then vendor-specific (0x1400 to 0x3FFF).
        assert_eq!(Tlv::tag_name(0x060C), None);
        assert_eq!(Tlv::tag_name(0x1400), None);
    }

    #[test]
    fn unnamed_tag_is_displayed_as_a_number() {
        assert_eq!(DisplayTag(0x1400).to_string(), "0x1400");
    }
}
