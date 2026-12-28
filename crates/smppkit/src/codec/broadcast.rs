//! Broadcast to an area, new in SMPP 5.0: `broadcast_sm` (§4.4.1),
//! `query_broadcast_sm` (§4.6.1) and `cancel_broadcast_sm` (§4.6.2).
//!
//! All sections cited here are those of SMPP 5.0. `cancel_broadcast_sm_resp` is
//! header-only, see [`HeaderOnlyBody`](super::HeaderOnlyBody).

use super::{
    CommandId, CommandStatus, DataCoding, DecodeError, EncodeError, Tlv,
    buf::{Reader, write_cstr, write_tlvs},
    header::write_pdu,
    message_resp::message_resp,
    query_sm::{read_query, write_query},
    tlv,
};

// ── values ────────────────────────────────────────────────────────────────────

/// `broadcast_area_identifier` (SMPP 5.0 §4.8.4.4): where to broadcast.
///
/// ```
/// use smppkit::codec::BroadcastArea;
///
/// let area = BroadcastArea::name("Paris");
/// assert_eq!(area.format, BroadcastArea::NAME);
/// assert_eq!(area.details, b"Paris");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BroadcastArea {
    /// How `details` describes the area, for example [`BroadcastArea::NAME`].
    pub format: u8,
    /// The area itself, as it is on the wire. Max 100 bytes (§4.8.4.4.1).
    pub details: Vec<u8>,
}

impl BroadcastArea {
    /// Format: a name or an alias that the SMSC knows.
    pub const NAME: u8 = 0x00;
    /// Format: ellipsoid arc.
    pub const ELLIPSOID_ARC: u8 = 0x01;
    /// Format: polygon.
    pub const POLYGON: u8 = 0x02;

    /// An area that the SMSC knows by its name. Ask its operator for the names.
    pub fn name(name: impl Into<Vec<u8>>) -> Self {
        Self {
            format: Self::NAME,
            details: name.into(),
        }
    }

    /// An empty value gives an empty name: never lose an area, because other TLVs
    /// are matched with the areas by their order.
    fn from_value(value: &[u8]) -> Self {
        let (&format, details) = value.split_first().unwrap_or((&Self::NAME, &[]));
        Self {
            format,
            details: details.to_vec(),
        }
    }
}

/// `broadcast_content_type` (SMPP 5.0 §4.8.4.8): kind of content, for example
/// weather or an emergency.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BroadcastContentType {
    /// Type of network: 0 generic, 1 GSM, 2 TDMA, 3 CDMA. It says how to read
    /// `service`.
    pub network: u8,
    /// Kind of content. For a GSM network, the value comes from 3GPP TS 23.041.
    pub service: u16,
}

impl BroadcastContentType {
    /// Generic: index.
    pub const INDEX: Self = Self::generic(0x0000);
    /// Generic: emergency broadcast.
    pub const EMERGENCY: Self = Self::generic(0x0001);
    /// Generic: weather.
    pub const WEATHER: Self = Self::generic(0x0033);

    /// A value of the generic list of the spec.
    pub const fn generic(service: u16) -> Self {
        Self {
            network: 0,
            service,
        }
    }
}

/// `broadcast_frequency_interval` (SMPP 5.0 §4.8.4.11): time between two
/// broadcasts of a message.
///
/// ```
/// use smppkit::codec::BroadcastInterval;
///
/// let interval = BroadcastInterval::minutes(10);
/// assert_eq!((interval.unit, interval.value), (0x09, 10));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BroadcastInterval {
    /// Unit of `value`: `0x08` seconds, `0x09` minutes, `0x0A` hours, `0x0B` days,
    /// `0x0C` weeks, `0x0D` months, `0x0E` years. `0x00`: as often as possible.
    pub unit: u8,
    /// Number of units.
    pub value: u16,
}

impl BroadcastInterval {
    /// As often as possible.
    pub const AS_OFTEN_AS_POSSIBLE: Self = Self { unit: 0, value: 0 };

    /// Every `value` seconds.
    pub const fn seconds(value: u16) -> Self {
        Self { unit: 0x08, value }
    }

    /// Every `value` minutes.
    pub const fn minutes(value: u16) -> Self {
        Self { unit: 0x09, value }
    }

    /// Every `value` hours.
    pub const fn hours(value: u16) -> Self {
        Self { unit: 0x0A, value }
    }

    /// Every `value` days.
    pub const fn days(value: u16) -> Self {
        Self { unit: 0x0B, value }
    }
}

/// TLVs of the broadcast PDUs.
impl Tlv {
    /// `broadcast_area_identifier` (SMPP 5.0 §4.8.4.4).
    pub fn broadcast_area_identifier(area: &BroadcastArea) -> Self {
        Self {
            tag: Self::BROADCAST_AREA_IDENTIFIER,
            value: [&[area.format], area.details.as_slice()].concat(),
        }
    }

    /// `broadcast_content_type` (SMPP 5.0 §4.8.4.8).
    pub fn broadcast_content_type(content_type: BroadcastContentType) -> Self {
        let [high, low] = content_type.service.to_be_bytes();
        Self {
            tag: Self::BROADCAST_CONTENT_TYPE,
            value: vec![content_type.network, high, low],
        }
    }

    /// `broadcast_rep_num` (SMPP 5.0 §4.8.4.13): how many times to broadcast. `0`:
    /// until the end of the validity period, or without end if there is none.
    pub fn broadcast_rep_num(count: u16) -> Self {
        Self {
            tag: Self::BROADCAST_REP_NUM,
            value: count.to_be_bytes().to_vec(),
        }
    }

    /// `broadcast_frequency_interval` (SMPP 5.0 §4.8.4.11).
    pub fn broadcast_frequency_interval(interval: BroadcastInterval) -> Self {
        let [high, low] = interval.value.to_be_bytes();
        Self {
            tag: Self::BROADCAST_FREQUENCY_INTERVAL,
            value: vec![interval.unit, high, low],
        }
    }

    /// `broadcast_area_success` (SMPP 5.0 §4.8.4.5): percentage of the cells of an
    /// area that accepted the message, or `None` if it is not known.
    pub fn broadcast_area_success(percentage: Option<u8>) -> Self {
        Self {
            tag: Self::BROADCAST_AREA_SUCCESS,
            value: vec![percentage.unwrap_or(0xFF)],
        }
    }
}

/// Each area, with the TLV `tag` that has the same position.
fn areas_with(tlvs: &[Tlv], tag: u16) -> impl Iterator<Item = (BroadcastArea, Option<&[u8]>)> {
    let mut others = tlv::values(tlvs, tag);
    tlv::values(tlvs, Tlv::BROADCAST_AREA_IDENTIFIER)
        .map(move |area| (BroadcastArea::from_value(area), others.next()))
}

// ── broadcast_sm ──────────────────────────────────────────────────────────────

/// `broadcast_sm` PDU body (SMPP 5.0 §4.4.1.1): one message for all the phones of
/// one or several areas.
///
/// The areas, the repetition and the text are TLVs, which [`BroadcastSm::new`] adds.
///
/// ```
/// use smppkit::codec::{BroadcastArea, BroadcastContentType, BroadcastInterval, BroadcastSm};
///
/// let area = BroadcastArea::name("Paris");
/// let broadcast = BroadcastSm::new("12345", area, BroadcastContentType::WEATHER, "")
///     .text("Storm")
///     .area(BroadcastArea::name("Lyon"))
///     .repeat(6, BroadcastInterval::minutes(10));
/// assert_eq!(broadcast.areas().len(), 2);
/// assert_eq!(broadcast.content(), b"Storm");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BroadcastSm {
    /// SMSC-specific service type (§4.7.25). Max 5 chars. Empty means default.
    pub service_type: String,
    /// TON for the source address (§4.7.1).
    pub source_addr_ton: u8,
    /// NPI for the source address (§4.7.2).
    pub source_addr_npi: u8,
    /// Source address (§4.7.29). Max 20 chars.
    pub source_addr: String,
    /// Broadcast to replace (§4.4.4), with `replace_if_present_flag`. Empty for a
    /// new one. Max 64 chars.
    pub message_id: String,
    /// Message priority (§4.7.19). `1` is an immediate broadcast on GSM: the SMSC then
    /// ignores `broadcast_rep_num`.
    pub priority_flag: u8,
    /// Scheduled time (§4.7.23.1). Empty string means immediate.
    pub schedule_delivery_time: String,
    /// Validity period (§4.7.23.2). Empty string: it follows from the repetition.
    pub validity_period: String,
    /// Replace-if-present flag (§4.7.22).
    pub replace_if_present_flag: u8,
    /// Data coding scheme (§4.7.7).
    pub data_coding: DataCoding,
    /// Number of a message stored on the SMSC, to broadcast instead of a content
    /// (§4.7.27). `0` means not used.
    pub sm_default_msg_id: u8,
    /// TLV parameters (§4.4.2), including the areas and the content.
    pub tlvs: Vec<Tlv>,
}

impl BroadcastSm {
    /// Creates a message for the phones of `area`, broadcast once. `payload` is the
    /// content, already encoded: it goes in a `message_payload` TLV. For a text, leave
    /// it empty and call [`BroadcastSm::text`], which picks the encoding.
    ///
    /// Nothing is checked here: invalid values are reported on encode.
    pub fn new(
        source_addr: impl Into<String>,
        area: BroadcastArea,
        content_type: BroadcastContentType,
        payload: impl Into<Vec<u8>>,
    ) -> Self {
        Self {
            source_addr: source_addr.into(),
            tlvs: vec![
                Tlv::broadcast_area_identifier(&area),
                Tlv::broadcast_content_type(content_type),
                Tlv::broadcast_rep_num(1),
                Tlv::broadcast_frequency_interval(BroadcastInterval::AS_OFTEN_AS_POSSIBLE),
                Tlv::message_payload(payload),
            ],
            ..Self::default()
        }
    }

    /// Adds an area.
    #[must_use]
    pub fn area(mut self, area: BroadcastArea) -> Self {
        self.tlvs.push(Tlv::broadcast_area_identifier(&area));
        self
    }

    /// Sets how many times to broadcast the message, and how often. Default: once. See
    /// [`Tlv::broadcast_rep_num`] for a count of 0.
    #[must_use]
    pub fn repeat(mut self, count: u16, interval: BroadcastInterval) -> Self {
        for new in [
            Tlv::broadcast_rep_num(count),
            Tlv::broadcast_frequency_interval(interval),
        ] {
            match self.tlvs.iter_mut().find(|tlv| tlv.tag == new.tag) {
                Some(tlv) => *tlv = new,
                None => self.tlvs.push(new),
            }
        }
        self
    }

    /// Adds an optional parameter (§4.4.2).
    #[must_use]
    pub fn tlv(mut self, tag: u16, value: impl Into<Vec<u8>>) -> Self {
        self.tlvs.push(Tlv {
            tag,
            value: value.into(),
        });
        self
    }

    /// The areas, in their order.
    pub fn areas(&self) -> Vec<BroadcastArea> {
        tlv::values(&self.tlvs, Tlv::BROADCAST_AREA_IDENTIFIER)
            .map(BroadcastArea::from_value)
            .collect()
    }

    /// Kind of content. `None` if it is missing or invalid.
    pub fn content_type(&self) -> Option<BroadcastContentType> {
        let &[network, high, low] = self.tlv_value(Tlv::BROADCAST_CONTENT_TYPE)? else {
            return None;
        };
        Some(BroadcastContentType {
            network,
            service: u16::from_be_bytes([high, low]),
        })
    }

    /// How many times to broadcast the message. `None` if it is missing or invalid.
    ///
    /// The spec says two bytes (§4.8.4.13). One byte is read too: some implementations
    /// send that.
    pub fn rep_num(&self) -> Option<u16> {
        match *self.tlv_value(Tlv::BROADCAST_REP_NUM)? {
            [count] => Some(count.into()),
            [high, low] => Some(u16::from_be_bytes([high, low])),
            _ => None,
        }
    }

    /// Time between two broadcasts. `None` if it is missing or invalid.
    pub fn frequency_interval(&self) -> Option<BroadcastInterval> {
        let &[unit, high, low] = self.tlv_value(Tlv::BROADCAST_FREQUENCY_INTERVAL)? else {
            return None;
        };
        Some(BroadcastInterval {
            unit,
            value: u16::from_be_bytes([high, low]),
        })
    }

    /// Content of the message, as bytes: the `message_payload` TLV, or nothing. See
    /// [`BroadcastSm::decode_text`] for the text.
    pub fn content(&self) -> &[u8] {
        self.tlv_value(Tlv::MESSAGE_PAYLOAD).unwrap_or_default()
    }

    /// Raw value of the first TLV with this tag.
    pub fn tlv_value(&self, tag: u16) -> Option<&[u8]> {
        tlv::values(&self.tlvs, tag).next()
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
            message_id: r.read_cstr("message_id")?,
            priority_flag: r.read_u8("priority_flag")?,
            schedule_delivery_time: r.read_cstr("schedule_delivery_time")?,
            validity_period: r.read_cstr("validity_period")?,
            replace_if_present_flag: r.read_u8("replace_if_present_flag")?,
            data_coding: DataCoding(r.read_u8("data_coding")?),
            sm_default_msg_id: r.read_u8("sm_default_msg_id")?,
            tlvs: r.read_tlvs()?,
        })
    }

    /// Serialises the full PDU (header + body) into `out`.
    ///
    /// Returns [`EncodeError`] if any field fails validation. A missing TLV is not
    /// an error here: the SMSC checks them.
    pub fn encode(&self, sequence_number: u32, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut body = Vec::new();
        write_cstr(&mut body, "service_type", &self.service_type, 5)?;
        body.extend([self.source_addr_ton, self.source_addr_npi]);
        write_cstr(&mut body, "source_addr", &self.source_addr, 20)?;
        write_cstr(&mut body, "message_id", &self.message_id, 64)?;
        body.push(self.priority_flag);
        write_cstr(
            &mut body,
            "schedule_delivery_time",
            &self.schedule_delivery_time,
            16,
        )?;
        write_cstr(&mut body, "validity_period", &self.validity_period, 16)?;
        body.extend([
            self.replace_if_present_flag,
            self.data_coding.0,
            self.sm_default_msg_id,
        ]);
        write_tlvs(&mut body, &self.tlvs)?;
        write_pdu(
            out,
            CommandId::BroadcastSm,
            CommandStatus::ESME_ROK,
            sequence_number,
            &body,
        )
    }
}

/// `broadcast_sm_resp` PDU body (SMPP 5.0 §4.4.1.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BroadcastSmResp {
    /// SMSC-assigned message identifier (§4.7.14). Max 64 chars.
    pub message_id: String,
    /// Optional TLV parameters (§4.4.3), for example the areas that failed.
    pub tlvs: Vec<Tlv>,
}

message_resp!(BroadcastSmResp);

impl BroadcastSmResp {
    /// The areas that the SMSC refused (`failed_broadcast_area_identifier`), with
    /// the reason (`broadcast_error_status`, §4.8.4.10) if it is given.
    pub fn failed_areas(&self) -> Vec<(BroadcastArea, Option<CommandStatus>)> {
        areas_with(&self.tlvs, Tlv::BROADCAST_ERROR_STATUS)
            .map(|(area, status)| {
                let status = status.and_then(|value| <[u8; 4]>::try_from(value).ok());
                (area, status.map(u32::from_be_bytes).map(CommandStatus))
            })
            .collect()
    }
}

// ── query_broadcast_sm ────────────────────────────────────────────────────────

/// `query_broadcast_sm` PDU body (SMPP 5.0 §4.6.1.1): asks for the state of a
/// broadcast.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryBroadcastSm {
    /// Identifier given in the `broadcast_sm_resp` (§4.7.14). Max 64 chars. Empty
    /// to use a `user_message_reference` TLV instead.
    pub message_id: String,
    /// TON of the source address of the broadcast (§4.7.1).
    pub source_addr_ton: u8,
    /// NPI of the source address of the broadcast (§4.7.2).
    pub source_addr_npi: u8,
    /// Source address of the broadcast, as submitted (§4.7.29). Max 20 chars.
    pub source_addr: String,
    /// Optional TLV parameters (§4.6.1.2): `user_message_reference`.
    pub tlvs: Vec<Tlv>,
}

impl QueryBroadcastSm {
    /// Decodes the PDU body (the bytes after the 16-byte header). Never panics
    /// on untrusted input.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        let (message_id, source_addr_ton, source_addr_npi, source_addr) = read_query(&mut r)?;
        Ok(Self {
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            tlvs: r.read_tlvs()?,
        })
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
        write_tlvs(&mut body, &self.tlvs)?;
        write_pdu(
            out,
            CommandId::QueryBroadcastSm,
            CommandStatus::ESME_ROK,
            sequence_number,
            &body,
        )
    }
}

/// `query_broadcast_sm_resp` PDU body (SMPP 5.0 §4.6.1.3).
///
/// The state is in the TLVs: see [`QueryBroadcastSmResp::state`] and
/// [`QueryBroadcastSmResp::areas`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryBroadcastSmResp {
    /// Identifier of the broadcast (§4.7.14). Max 64 chars.
    pub message_id: String,
    /// TLV parameters (§4.6.1.4): `message_state`, then `broadcast_area_identifier`
    /// and `broadcast_area_success` for each area.
    pub tlvs: Vec<Tlv>,
}

message_resp!(QueryBroadcastSmResp);

impl QueryBroadcastSmResp {
    /// Each area, with the percentage of its cells that accepted the message, or
    /// `None` if it is not known.
    pub fn areas(&self) -> Vec<(BroadcastArea, Option<u8>)> {
        areas_with(&self.tlvs, Tlv::BROADCAST_AREA_SUCCESS)
            .map(|(area, success)| {
                let success = success.and_then(|value| value.first().copied());
                (area, success.filter(|&percentage| percentage <= 100))
            })
            .collect()
    }
}

// ── cancel_broadcast_sm ───────────────────────────────────────────────────────

/// `cancel_broadcast_sm` PDU body (SMPP 5.0 §4.6.2.1): stops a broadcast.
///
/// Its response has no body.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CancelBroadcastSm {
    /// Service type of the broadcasts to cancel (§4.7.25), to cancel a group of them.
    /// Max 5 chars.
    pub service_type: String,
    /// Identifier given in the `broadcast_sm_resp` (§4.7.14). Max 64 chars. Empty
    /// to use a `user_message_reference` TLV instead. Without any of them, all the
    /// pending broadcasts of this source address are cancelled (§4.6.2).
    pub message_id: String,
    /// TON of the source address of the broadcast (§4.7.1).
    pub source_addr_ton: u8,
    /// NPI of the source address of the broadcast (§4.7.2).
    pub source_addr_npi: u8,
    /// Source address of the broadcast, as submitted (§4.7.29). Max 20 chars.
    pub source_addr: String,
    /// Optional TLV parameters (§4.6.2.2): `user_message_reference` and
    /// `broadcast_content_type`.
    pub tlvs: Vec<Tlv>,
}

impl CancelBroadcastSm {
    /// Decodes the PDU body (the bytes after the 16-byte header). Never panics
    /// on untrusted input.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        let service_type = r.read_cstr("service_type")?;
        let (message_id, source_addr_ton, source_addr_npi, source_addr) = read_query(&mut r)?;
        Ok(Self {
            service_type,
            message_id,
            source_addr_ton,
            source_addr_npi,
            source_addr,
            tlvs: r.read_tlvs()?,
        })
    }

    /// Serialises the full PDU (header + body) into `out`.
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode(&self, sequence_number: u32, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut body = Vec::new();
        write_cstr(&mut body, "service_type", &self.service_type, 5)?;
        write_query(
            &mut body,
            &self.message_id,
            [self.source_addr_ton, self.source_addr_npi],
            &self.source_addr,
        )?;
        write_tlvs(&mut body, &self.tlvs)?;
        write_pdu(
            out,
            CommandId::CancelBroadcastSm,
            CommandStatus::ESME_ROK,
            sequence_number,
            &body,
        )
    }
}
