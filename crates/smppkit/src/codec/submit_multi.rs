//! `submit_multi` (§4.5.1) and `submit_multi_resp` (§4.5.2).

use super::{
    CommandId, CommandStatus, DataCoding, DecodeError, EncodeError, EsmClass, RegisteredDelivery,
    Tlv,
    buf::{Reader, write_cstr, write_short_message, write_tlvs},
    header::write_pdu,
};

/// Most destinations in one `submit_multi` (§4.5.1), so also most failures in its
/// response.
const MAX_DESTS: usize = 254;

/// Values of `dest_flag` (§5.2.25).
const SME_ADDRESS: u8 = 1;
const DISTRIBUTION_LIST: u8 = 2;

/// One destination of a [`SubmitMulti`] (§4.5.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    /// A phone number (`dest_flag` 1).
    Address {
        /// TON for the address (§5.2.5).
        ton: u8,
        /// NPI for the address (§5.2.6).
        npi: u8,
        /// Destination address (§5.2.9). Max 20 chars.
        addr: String,
    },
    /// The name of a distribution list kept by the SMSC (`dest_flag` 2,
    /// §5.2.27). Max 20 chars.
    DistributionList(String),
}

impl Destination {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match r.read_u8("dest_flag")? {
            SME_ADDRESS => Ok(Self::Address {
                ton: r.read_u8("dest_addr_ton")?,
                npi: r.read_u8("dest_addr_npi")?,
                addr: r.read_cstr("destination_addr")?,
            }),
            DISTRIBUTION_LIST => Ok(Self::DistributionList(r.read_cstr("dl_name")?)),
            value => Err(DecodeError::InvalidValue {
                field: "dest_flag",
                value,
            }),
        }
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        match self {
            Self::Address { ton, npi, addr } => {
                out.extend([SME_ADDRESS, *ton, *npi]);
                write_cstr(out, "destination_addr", addr, 20)
            }
            Self::DistributionList(name) => {
                out.push(DISTRIBUTION_LIST);
                write_cstr(out, "dl_name", name, 20)
            }
        }
    }
}

/// `submit_multi` PDU body (§4.5.1): one message for several destinations.
///
/// Same fields as [`SubmitSm`](super::SubmitSm), with a list of destinations.
///
/// ```
/// use smppkit::codec::{Destination, SubmitMulti};
///
/// let multi = SubmitMulti {
///     source_addr: "12345".into(),
///     destinations: vec![
///         Destination::Address { ton: 1, npi: 1, addr: "33600000000".into() },
///         Destination::DistributionList("staff".into()),
///     ],
///     short_message: b"hello".to_vec(),
///     ..Default::default()
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubmitMulti {
    /// SMSC-specific service type (§5.2.11). Max 5 chars. Empty means default.
    pub service_type: String,
    /// TON for the source address (§5.2.5).
    pub source_addr_ton: u8,
    /// NPI for the source address (§5.2.6).
    pub source_addr_npi: u8,
    /// Source address (§5.2.8). Max 20 chars.
    pub source_addr: String,
    /// Destinations, 1 to 254 (§5.2.24).
    pub destinations: Vec<Destination>,
    /// Encoding/delivery characteristics of the message (§5.2.12).
    pub esm_class: EsmClass,
    /// Protocol identifier (§5.2.13).
    pub protocol_id: u8,
    /// Message priority (§5.2.14).
    pub priority_flag: u8,
    /// Scheduled delivery time (§5.2.15). Empty string means immediate.
    pub schedule_delivery_time: String,
    /// Validity period (§5.2.16). Empty string means SMSC default.
    pub validity_period: String,
    /// Delivery receipt and acknowledgement request flags (§5.2.17).
    pub registered_delivery: RegisteredDelivery,
    /// Reserved in this PDU: leave it at 0 (§4.5.1).
    pub replace_if_present_flag: u8,
    /// Data coding scheme (§5.2.19).
    pub data_coding: DataCoding,
    /// Pre-defined message number. `0` means not used (§5.2.20).
    pub sm_default_msg_id: u8,
    /// Content of the short message (§5.2.22). Max 254 bytes.
    pub short_message: Vec<u8>,
    /// Optional TLV parameters (§5.3).
    pub tlvs: Vec<Tlv>,
}

impl SubmitMulti {
    /// Decodes the PDU body (the bytes after the 16-byte header). Never panics
    /// on untrusted input.
    ///
    /// Returns [`DecodeError::InvalidValue`] for an unknown `dest_flag`: the
    /// length of such a destination is unknown.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        // Struct fields are evaluated in the order written: the wire order.
        Ok(Self {
            service_type: r.read_cstr("service_type")?,
            source_addr_ton: r.read_u8("source_addr_ton")?,
            source_addr_npi: r.read_u8("source_addr_npi")?,
            source_addr: r.read_cstr("source_addr")?,
            destinations: (0..r.read_u8("number_of_dests")?)
                .map(|_| Destination::read(&mut r))
                .collect::<Result<_, _>>()?,
            esm_class: EsmClass(r.read_u8("esm_class")?),
            protocol_id: r.read_u8("protocol_id")?,
            priority_flag: r.read_u8("priority_flag")?,
            schedule_delivery_time: r.read_cstr("schedule_delivery_time")?,
            validity_period: r.read_cstr("validity_period")?,
            registered_delivery: RegisteredDelivery(r.read_u8("registered_delivery")?),
            replace_if_present_flag: r.read_u8("replace_if_present_flag")?,
            data_coding: DataCoding(r.read_u8("data_coding")?),
            sm_default_msg_id: r.read_u8("sm_default_msg_id")?,
            short_message: r.read_short_message()?,
            tlvs: r.read_tlvs()?,
        })
    }

    /// Serialises the full PDU (header + body) into `out`.
    ///
    /// Returns [`EncodeError`] if any field fails validation, or without 1 to 254
    /// destinations.
    pub fn encode(&self, sequence_number: u32, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut body = Vec::new();
        write_cstr(&mut body, "service_type", &self.service_type, 5)?;
        body.extend([self.source_addr_ton, self.source_addr_npi]);
        write_cstr(&mut body, "source_addr", &self.source_addr, 20)?;
        write_count(&mut body, "number_of_dests", 1, self.destinations.len())?;
        for destination in &self.destinations {
            destination.write(&mut body)?;
        }
        body.extend([self.esm_class.0, self.protocol_id, self.priority_flag]);
        write_cstr(
            &mut body,
            "schedule_delivery_time",
            &self.schedule_delivery_time,
            16,
        )?;
        write_cstr(&mut body, "validity_period", &self.validity_period, 16)?;
        body.extend([
            self.registered_delivery.0,
            self.replace_if_present_flag,
            self.data_coding.0,
            self.sm_default_msg_id,
        ]);
        write_short_message(&mut body, &self.short_message)?;
        write_tlvs(&mut body, &self.tlvs)?;
        write_pdu(
            out,
            CommandId::SubmitMulti,
            CommandStatus::ESME_ROK,
            sequence_number,
            &body,
        )
    }
}

/// A destination that the SMSC refused, in a [`SubmitMultiResp`] (§4.5.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsuccessfulSme {
    /// TON for the destination address (§5.2.5).
    pub dest_addr_ton: u8,
    /// NPI for the destination address (§5.2.6).
    pub dest_addr_npi: u8,
    /// Destination address (§5.2.9). Max 20 chars.
    pub destination_addr: String,
    /// Why it was refused (§5.1.3).
    pub error_status_code: CommandStatus,
}

impl UnsuccessfulSme {
    fn read(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            dest_addr_ton: r.read_u8("dest_addr_ton")?,
            dest_addr_npi: r.read_u8("dest_addr_npi")?,
            destination_addr: r.read_cstr("destination_addr")?,
            error_status_code: CommandStatus(r.read_u32("error_status_code")?),
        })
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        out.extend([self.dest_addr_ton, self.dest_addr_npi]);
        write_cstr(out, "destination_addr", &self.destination_addr, 20)?;
        out.extend(self.error_status_code.0.to_be_bytes());
        Ok(())
    }
}

/// `submit_multi_resp` PDU body (§4.5.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SubmitMultiResp {
    /// SMSC-assigned message identifier (§5.2.23). Max 64 chars.
    pub message_id: String,
    /// Destinations that the SMSC refused (§5.2.26). Max 254. Empty when all
    /// were accepted.
    pub unsuccessful: Vec<UnsuccessfulSme>,
    /// Optional TLV parameters, only in SMPP 5.0 (its §4.2.5): leave it empty for
    /// a 3.4 peer.
    pub tlvs: Vec<Tlv>,
}

impl SubmitMultiResp {
    /// Decodes the PDU body (the bytes after the 16-byte header). Never panics
    /// on untrusted input.
    ///
    /// An empty body (some SMSCs send this on error) is accepted: every
    /// field is then empty.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        if body.is_empty() {
            return Ok(Self::default());
        }
        let mut r = Reader::new(body);
        Ok(Self {
            message_id: r.read_cstr("message_id")?,
            unsuccessful: (0..r.read_u8("no_unsuccess")?)
                .map(|_| UnsuccessfulSme::read(&mut r))
                .collect::<Result<_, _>>()?,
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
        write_count(&mut body, "no_unsuccess", 0, self.unsuccessful.len())?;
        for sme in &self.unsuccessful {
            sme.write(&mut body)?;
        }
        write_tlvs(&mut body, &self.tlvs)?;
        write_pdu(
            out,
            CommandId::SubmitMultiResp,
            status,
            sequence_number,
            &body,
        )
    }
}

/// Appends the number of items of a list, from `min` to [`MAX_DESTS`].
fn write_count(
    out: &mut Vec<u8>,
    field: &'static str,
    min: usize,
    actual: usize,
) -> Result<(), EncodeError> {
    let count = u8::try_from(actual)
        .ok()
        .filter(|_| (min..=MAX_DESTS).contains(&actual))
        .ok_or(EncodeError::InvalidCount {
            field,
            min,
            max: MAX_DESTS,
            actual,
        })?;
    out.push(count);
    Ok(())
}
