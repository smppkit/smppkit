//! Protocol version announced at bind time (§5.2.4, §5.3.2.25).

use super::{BindBody, BindResp, Tlv};

/// SMPP version spoken by a peer.
///
/// SMPP 3.3 uses the same wire format as 3.4 with fewer features: no optional
/// parameters (TLVs), no `bind_transceiver`, and a `message_id` of at most 8
/// characters (§3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
#[non_exhaustive]
pub enum SmppVersion {
    /// SMPP 3.3 or earlier: any `interface_version` below `0x34`.
    V3_3,
    /// SMPP 3.4 or later.
    #[default]
    V3_4,
}

impl SmppVersion {
    /// Value to put in `interface_version` or `sc_interface_version`.
    pub fn interface_version(self) -> u8 {
        match self {
            Self::V3_3 => 0x33,
            Self::V3_4 => 0x34,
        }
    }

    /// Reads an `interface_version` or `sc_interface_version` value. Values
    /// `0x00` to `0x33` mean 3.3 or earlier (§5.2.4).
    pub fn from_interface_version(value: u8) -> Self {
        if value < 0x34 { Self::V3_3 } else { Self::V3_4 }
    }

    /// True if optional parameters may be sent to this peer.
    pub fn supports_tlvs(self) -> bool {
        self >= Self::V3_4
    }

    /// True if this peer knows `bind_transceiver`.
    pub fn supports_transceiver(self) -> bool {
        self >= Self::V3_4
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
        for v in [0x34, 0x50] {
            assert_eq!(SmppVersion::from_interface_version(v), SmppVersion::V3_4);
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
        for version in [SmppVersion::V3_3, SmppVersion::V3_4] {
            let resp = resp(vec![Tlv::sc_interface_version(version)]);
            assert_eq!(resp.sc_interface_version(), Some(version));
        }
    }
}
