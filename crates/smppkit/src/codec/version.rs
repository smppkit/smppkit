//! Protocol version announced at bind time (§5.2.4, §5.3.2.25).

use std::fmt;

use super::{BindBody, BindResp, Tlv};

/// SMPP version spoken by a peer.
///
/// SMPP 3.3 uses the same wire format as 3.4 with fewer features: no optional
/// parameters (TLVs), no `bind_transceiver`, and a `message_id` of at most 8
/// characters (§3.4).
///
/// SMPP 5.0 adds the broadcast PDUs, TLVs in more responses, and new error codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum SmppVersion {
    /// SMPP 3.3 or earlier: any `interface_version` below `0x34`.
    V3_3,
    /// SMPP 3.4: `0x34`, up to `0x4F`.
    #[default]
    V3_4,
    /// SMPP 5.0 or later: `0x50` and above.
    V5_0,
}

impl SmppVersion {
    /// Value to put in `interface_version` or `sc_interface_version`.
    pub fn interface_version(self) -> u8 {
        match self {
            Self::V3_3 => 0x33,
            Self::V3_4 => 0x34,
            Self::V5_0 => 0x50,
        }
    }

    /// Reads an `interface_version` or `sc_interface_version` value. Values
    /// `0x00` to `0x33` mean 3.3 or earlier (§5.2.4).
    pub fn from_interface_version(value: u8) -> Self {
        match value {
            0x00..=0x33 => Self::V3_3,
            0x34..=0x4F => Self::V3_4,
            _ => Self::V5_0,
        }
    }

    /// True if optional parameters may be sent to this peer.
    pub fn supports_tlvs(self) -> bool {
        self >= Self::V3_4
    }

    /// True if this TLV may be sent to this peer. A tag that SMPP 5.0 added, such as
    /// `billing_identification`, needs a 5.0 peer. A vendor-specific one does not.
    pub fn supports_tlv(self, tag: u16) -> bool {
        self >= Self::required_by(tag)
    }

    /// The version that defines this tag, or that lets a vendor define it.
    pub(crate) fn required_by(tag: u16) -> Self {
        match tag {
            Tlv::CONGESTION_STATE
            | Tlv::BROADCAST_CHANNEL_INDICATOR..=Tlv::BILLING_IDENTIFICATION
            | Tlv::SOURCE_NETWORK_ID..=Tlv::DEST_ADDR_NP_COUNTRY => Self::V5_0,
            _ => Self::V3_4,
        }
    }

    /// True if this peer knows `broadcast_sm`, `query_broadcast_sm` and
    /// `cancel_broadcast_sm`.
    pub fn supports_broadcast(self) -> bool {
        self >= Self::V5_0
    }

    /// True if this peer knows `bind_transceiver`.
    pub fn supports_transceiver(self) -> bool {
        self >= Self::V3_4
    }
}

/// Displayed as `3.4`.
impl fmt::Display for SmppVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::V3_3 => "3.3",
            Self::V3_4 => "3.4",
            Self::V5_0 => "5.0",
        })
    }
}

impl BindBody {
    /// Version announced by the ESME.
    pub fn version(&self) -> SmppVersion {
        SmppVersion::from_interface_version(self.interface_version)
    }
}

impl BindResp {
    /// Version announced by the SMSC in the `sc_interface_version` TLV.
    ///
    /// Without that TLV, the ESME should assume that the SMSC does not support
    /// optional parameters (§3.4): this returns [`SmppVersion::V3_3`].
    pub fn version(&self) -> SmppVersion {
        self.sc_interface_version().unwrap_or(SmppVersion::V3_3)
    }

    /// Value of the `sc_interface_version` TLV (§5.3.2.25), or `None` if it is
    /// missing or empty. Unlike [`BindResp::version`], it assumes nothing.
    pub fn sc_interface_version(&self) -> Option<SmppVersion> {
        self.tlvs
            .iter()
            .find(|t| t.tag == Tlv::SC_INTERFACE_VERSION)
            .and_then(|t| t.value.first())
            .map(|&v| SmppVersion::from_interface_version(v))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interface_version_limit() {
        for v in [0x00, 0x33] {
            assert_eq!(SmppVersion::from_interface_version(v), SmppVersion::V3_3);
        }
        for v in [0x34, 0x4F] {
            assert_eq!(SmppVersion::from_interface_version(v), SmppVersion::V3_4);
        }
        for v in [0x50, 0xFF] {
            assert_eq!(SmppVersion::from_interface_version(v), SmppVersion::V5_0);
        }
    }

    #[test]
    fn tags_of_each_version() {
        use SmppVersion::{V3_3, V3_4, V5_0};
        for (tag, version) in [
            (Tlv::MESSAGE_STATE, V3_4),
            (Tlv::CONGESTION_STATE, V5_0),
            (0x0429, V3_4),
            (Tlv::USSD_SERVICE_OP, V3_4),
            (0x05FF, V3_4),
            (Tlv::BROADCAST_CHANNEL_INDICATOR, V5_0),
            (Tlv::BILLING_IDENTIFICATION, V5_0),
            (0x060C, V3_4), // skipped by the spec
            (Tlv::SOURCE_NETWORK_ID, V5_0),
            (Tlv::DEST_ADDR_NP_COUNTRY, V5_0),
            (0x0614, V3_4),
            (0x1400, V3_4), // vendor-specific
        ] {
            for peer in [V3_3, V3_4, V5_0] {
                assert_eq!(peer.supports_tlv(tag), peer >= version, "{tag:#06x} {peer}");
            }
        }
    }

    #[test]
    fn bind_resp_version() {
        let resp = |tlvs| BindResp {
            system_id: String::new(),
            tlvs,
        };
        let tlv = |value: &[u8]| Tlv {
            tag: 0x0210,
            value: value.to_vec(),
        };
        assert_eq!(resp(vec![]).version(), SmppVersion::V3_3);
        assert_eq!(resp(vec![tlv(&[])]).version(), SmppVersion::V3_3);
        assert_eq!(resp(vec![tlv(&[0x33])]).version(), SmppVersion::V3_3);
        assert_eq!(resp(vec![tlv(&[0x34])]).version(), SmppVersion::V3_4);

        assert_eq!(resp(vec![]).sc_interface_version(), None);
        for version in [SmppVersion::V3_3, SmppVersion::V3_4, SmppVersion::V5_0] {
            let resp = resp(vec![Tlv::sc_interface_version(version)]);
            assert_eq!(resp.sc_interface_version(), Some(version));
        }
    }
}
