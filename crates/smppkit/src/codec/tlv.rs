//! TLV (Tag-Length-Value) optional parameters (§5.3, §3.2.4).

use super::{DecodeError, EncodeError};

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

impl Tlv {
    /// Tag of `sc_interface_version`: SMPP version supported by the SMSC
    /// (§5.3.2.25).
    pub const SC_INTERFACE_VERSION: u16 = 0x0210;
    /// Tag of `receipted_message_id`: message a receipt is about (§5.3.2.12).
    pub const RECEIPTED_MESSAGE_ID: u16 = 0x001E;
    /// Tag of `sar_msg_ref_num`: reference shared by the parts of a long message
    /// (§5.3.2.22).
    pub const SAR_MSG_REF_NUM: u16 = 0x020C;
    /// Tag of `sar_total_segments`: number of parts of a long message
    /// (§5.3.2.23).
    pub const SAR_TOTAL_SEGMENTS: u16 = 0x020E;
    /// Tag of `sar_segment_seqnum`: number of this part, from 1 (§5.3.2.24).
    pub const SAR_SEGMENT_SEQNUM: u16 = 0x020F;
    /// Tag of `message_payload`: message text too long for `short_message`
    /// (§5.3.2.32).
    pub const MESSAGE_PAYLOAD: u16 = 0x0424;
    /// Tag of `message_state`: final state of a message (§5.3.2.35).
    pub const MESSAGE_STATE: u16 = 0x0427;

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

    // tag=0x020B (receipted_message_id), length=3, value=[0x41, 0x42, 0x43] ("ABC")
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
        assert_eq!(err.to_string(), "TLV 0x020B is truncated");
    }

    #[test]
    fn truncated_two_tlvs_no_panic() {
        let wire: Vec<u8> = WIRE.iter().chain(WIRE.iter()).copied().collect();
        for len in 0..wire.len() {
            // decode_one on a truncated second TLV propagates the error
            let _ = Tlv::decode_all(&wire[..len]);
        }
    }
}
