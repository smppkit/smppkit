/// SMPP 3.4 `command_id` values (spec section 5.1.2.1).
///
/// Unknown values are kept as [`CommandId::Other`] so that the decoder never
/// fails on them; the session layer answers with `generic_nack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs)]
pub enum CommandId {
    GenericNack,
    BindReceiver,
    BindReceiverResp,
    BindTransmitter,
    BindTransmitterResp,
    QuerySm,
    QuerySmResp,
    SubmitSm,
    SubmitSmResp,
    DeliverSm,
    DeliverSmResp,
    Unbind,
    UnbindResp,
    ReplaceSm,
    ReplaceSmResp,
    CancelSm,
    CancelSmResp,
    BindTransceiver,
    BindTransceiverResp,
    Outbind,
    EnquireLink,
    EnquireLinkResp,
    SubmitMulti,
    SubmitMultiResp,
    AlertNotification,
    DataSm,
    DataSmResp,
    /// Any value not listed in the spec.
    Other(u32),
}

const TABLE: &[(CommandId, u32)] = &[
    (CommandId::GenericNack, 0x8000_0000),
    (CommandId::BindReceiver, 0x0000_0001),
    (CommandId::BindReceiverResp, 0x8000_0001),
    (CommandId::BindTransmitter, 0x0000_0002),
    (CommandId::BindTransmitterResp, 0x8000_0002),
    (CommandId::QuerySm, 0x0000_0003),
    (CommandId::QuerySmResp, 0x8000_0003),
    (CommandId::SubmitSm, 0x0000_0004),
    (CommandId::SubmitSmResp, 0x8000_0004),
    (CommandId::DeliverSm, 0x0000_0005),
    (CommandId::DeliverSmResp, 0x8000_0005),
    (CommandId::Unbind, 0x0000_0006),
    (CommandId::UnbindResp, 0x8000_0006),
    (CommandId::ReplaceSm, 0x0000_0007),
    (CommandId::ReplaceSmResp, 0x8000_0007),
    (CommandId::CancelSm, 0x0000_0008),
    (CommandId::CancelSmResp, 0x8000_0008),
    (CommandId::BindTransceiver, 0x0000_0009),
    (CommandId::BindTransceiverResp, 0x8000_0009),
    (CommandId::Outbind, 0x0000_000B),
    (CommandId::EnquireLink, 0x0000_0015),
    (CommandId::EnquireLinkResp, 0x8000_0015),
    (CommandId::SubmitMulti, 0x0000_0021),
    (CommandId::SubmitMultiResp, 0x8000_0021),
    (CommandId::AlertNotification, 0x0000_0102),
    (CommandId::DataSm, 0x0000_0103),
    (CommandId::DataSmResp, 0x8000_0103),
];

impl From<u32> for CommandId {
    fn from(value: u32) -> Self {
        TABLE
            .iter()
            .find(|(_, v)| *v == value)
            .map_or(CommandId::Other(value), |(id, _)| *id)
    }
}

impl From<CommandId> for u32 {
    fn from(id: CommandId) -> Self {
        match id {
            CommandId::Other(v) => v,
            known => TABLE
                .iter()
                .find(|(k, _)| *k == known)
                .map(|(_, v)| *v)
                .expect("every named CommandId is in TABLE"),
        }
    }
}

impl CommandId {
    /// True for response PDUs (high bit set).
    pub fn is_response(self) -> bool {
        u32::from(self) & 0x8000_0000 != 0
    }
}

/// SMPP `command_status` (spec section 5.1.3). Kept as a raw value with named
/// constants, because SMSCs use many vendor-specific codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommandStatus(pub u32);

#[allow(missing_docs)]
impl CommandStatus {
    pub const ESME_ROK: Self = Self(0x0000_0000);
    pub const ESME_RINVMSGLEN: Self = Self(0x0000_0001);
    pub const ESME_RINVCMDLEN: Self = Self(0x0000_0002);
    pub const ESME_RINVCMDID: Self = Self(0x0000_0003);
    pub const ESME_RINVBNDSTS: Self = Self(0x0000_0004);
    pub const ESME_RALYBND: Self = Self(0x0000_0005);
    pub const ESME_RSYSERR: Self = Self(0x0000_0008);
    pub const ESME_RINVSRCADR: Self = Self(0x0000_000A);
    pub const ESME_RINVDSTADR: Self = Self(0x0000_000B);
    pub const ESME_RBINDFAIL: Self = Self(0x0000_000D);
    pub const ESME_RINVPASWD: Self = Self(0x0000_000E);
    pub const ESME_RINVSYSID: Self = Self(0x0000_000F);
    pub const ESME_RMSGQFUL: Self = Self(0x0000_0014);
    pub const ESME_RTHROTTLED: Self = Self(0x0000_0058);

    /// True when the status is `ESME_ROK`.
    pub fn is_ok(self) -> bool {
        self == Self::ESME_ROK
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_known_id_round_trips() {
        for (id, raw) in TABLE {
            assert_eq!(CommandId::from(*raw), *id);
            assert_eq!(u32::from(*id), *raw);
        }
    }

    #[test]
    fn unknown_id_is_kept() {
        assert_eq!(CommandId::from(0x1234), CommandId::Other(0x1234));
        assert_eq!(u32::from(CommandId::Other(0x1234)), 0x1234);
    }

    #[test]
    fn response_bit() {
        assert!(CommandId::SubmitSmResp.is_response());
        assert!(!CommandId::SubmitSm.is_response());
    }
}
