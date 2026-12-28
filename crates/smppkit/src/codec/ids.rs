use std::fmt;

/// `command_id` values of SMPP 3.4 (§5.1.2.1) and 5.0 (its §4.7.5).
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
    BroadcastSm,
    BroadcastSmResp,
    QueryBroadcastSm,
    QueryBroadcastSmResp,
    CancelBroadcastSm,
    CancelBroadcastSmResp,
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
    (CommandId::BroadcastSm, 0x0000_0111),
    (CommandId::BroadcastSmResp, 0x8000_0111),
    (CommandId::QueryBroadcastSm, 0x0000_0112),
    (CommandId::QueryBroadcastSmResp, 0x8000_0112),
    (CommandId::CancelBroadcastSm, 0x0000_0113),
    (CommandId::CancelBroadcastSmResp, 0x8000_0113),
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

    /// True for the broadcast requests, which only exist in SMPP 5.0.
    #[cfg(any(feature = "client", feature = "server", feature = "testkit"))]
    pub(crate) fn is_broadcast_request(self) -> bool {
        matches!(
            self,
            Self::BroadcastSm | Self::QueryBroadcastSm | Self::CancelBroadcastSm
        )
    }
}

/// SMPP `command_status` (§5.1.3, and §4.7.6 of SMPP 5.0). Kept as a raw value with named
/// constants, because SMSCs use many vendor-specific codes.
///
/// Displayed with its name when it has one: `0x00000058 (ESME_RTHROTTLED)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CommandStatus(pub u32);

/// Defines the constants, [`CommandStatus::name`] and [`CommandStatus::from_name`]
/// from one list, so that they cannot diverge.
macro_rules! command_status {
    ($($(#[$doc:meta])* $name:ident = $value:literal;)*) => {
        impl CommandStatus {
            $($(#[$doc])* pub const $name: Self = Self($value);)*

            /// Name of the status in the spec, for example `ESME_RTHROTTLED`, or
            /// `None` for a reserved or vendor-specific code.
            pub fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($value => Some(stringify!($name)),)*
                    _ => None,
                }
            }

            /// Status with this name in the spec, for example `ESME_RTHROTTLED`.
            /// The reverse of [`CommandStatus::name`].
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $(stringify!($name) => Some(Self::$name),)*
                    _ => None,
                }
            }
        }
    };
}

command_status! {
    /// No error.
    ESME_ROK = 0x0000_0000;
    /// Invalid message length.
    ESME_RINVMSGLEN = 0x0000_0001;
    /// Invalid command length.
    ESME_RINVCMDLEN = 0x0000_0002;
    /// Invalid command ID.
    ESME_RINVCMDID = 0x0000_0003;
    /// Incorrect bind status for this command.
    ESME_RINVBNDSTS = 0x0000_0004;
    /// The ESME is already bound.
    ESME_RALYBND = 0x0000_0005;
    /// Invalid priority flag.
    ESME_RINVPRTFLG = 0x0000_0006;
    /// Invalid registered delivery flag.
    ESME_RINVREGDLVFLG = 0x0000_0007;
    /// System error.
    ESME_RSYSERR = 0x0000_0008;
    /// Invalid source address.
    ESME_RINVSRCADR = 0x0000_000A;
    /// Invalid destination address.
    ESME_RINVDSTADR = 0x0000_000B;
    /// Invalid message ID.
    ESME_RINVMSGID = 0x0000_000C;
    /// Bind failed.
    ESME_RBINDFAIL = 0x0000_000D;
    /// Invalid password.
    ESME_RINVPASWD = 0x0000_000E;
    /// Invalid system ID.
    ESME_RINVSYSID = 0x0000_000F;
    /// `cancel_sm` failed.
    ESME_RCANCELFAIL = 0x0000_0011;
    /// `replace_sm` failed.
    ESME_RREPLACEFAIL = 0x0000_0013;
    /// Message queue full.
    ESME_RMSGQFUL = 0x0000_0014;
    /// Invalid service type.
    ESME_RINVSERTYP = 0x0000_0015;
    /// Invalid number of destinations.
    ESME_RINVNUMDESTS = 0x0000_0033;
    /// Invalid distribution list name.
    ESME_RINVDLNAME = 0x0000_0034;
    /// Invalid destination flag (`submit_multi`).
    ESME_RINVDESTFLAG = 0x0000_0040;
    /// Invalid "submit with replace" request.
    ESME_RINVSUBREP = 0x0000_0042;
    /// Invalid `esm_class`.
    ESME_RINVESMCLASS = 0x0000_0043;
    /// Cannot submit to the distribution list.
    ESME_RCNTSUBDL = 0x0000_0044;
    /// `submit_sm` or `submit_multi` failed.
    ESME_RSUBMITFAIL = 0x0000_0045;
    /// Invalid source address TON.
    ESME_RINVSRCTON = 0x0000_0048;
    /// Invalid source address NPI.
    ESME_RINVSRCNPI = 0x0000_0049;
    /// Invalid destination address TON.
    ESME_RINVDSTTON = 0x0000_0050;
    /// Invalid destination address NPI.
    ESME_RINVDSTNPI = 0x0000_0051;
    /// Invalid `system_type`.
    ESME_RINVSYSTYP = 0x0000_0053;
    /// Invalid `replace_if_present` flag.
    ESME_RINVREPFLAG = 0x0000_0054;
    /// Invalid number of messages.
    ESME_RINVNUMMSGS = 0x0000_0055;
    /// Throttling error: the ESME exceeded its allowed message limits.
    ESME_RTHROTTLED = 0x0000_0058;
    /// Invalid scheduled delivery time.
    ESME_RINVSCHED = 0x0000_0061;
    /// Invalid validity period (expiry time).
    ESME_RINVEXPIRY = 0x0000_0062;
    /// Predefined message invalid or not found.
    ESME_RINVDFTMSGID = 0x0000_0063;
    /// ESME receiver temporary application error.
    ESME_RX_T_APPN = 0x0000_0064;
    /// ESME receiver permanent application error.
    ESME_RX_P_APPN = 0x0000_0065;
    /// ESME receiver rejected the message.
    ESME_RX_R_APPN = 0x0000_0066;
    /// `query_sm` failed.
    ESME_RQUERYFAIL = 0x0000_0067;
    /// Error in the optional part of the PDU body.
    ESME_RINVOPTPARSTREAM = 0x0000_00C0;
    /// Optional parameter not allowed.
    ESME_ROPTPARNOTALLWD = 0x0000_00C1;
    /// Invalid parameter length.
    ESME_RINVPARLEN = 0x0000_00C2;
    /// Expected optional parameter missing.
    ESME_RMISSINGOPTPARAM = 0x0000_00C3;
    /// Invalid optional parameter value.
    ESME_RINVOPTPARAMVAL = 0x0000_00C4;
    /// Delivery failure (`data_sm_resp`).
    ESME_RDELIVERYFAILURE = 0x0000_00FE;
    /// Unknown error.
    ESME_RUNKNOWNERR = 0x0000_00FF;
    /// The ESME may not use this `service_type`. New in SMPP 5.0.
    ESME_RSERTYPUNAUTH = 0x0000_0100;
    /// The ESME may not use this operation. New in SMPP 5.0.
    ESME_RPROHIBITED = 0x0000_0101;
    /// This `service_type` is unavailable. New in SMPP 5.0.
    ESME_RSERTYPUNAVAIL = 0x0000_0102;
    /// This `service_type` is denied, because of the content of the message. New in SMPP 5.0.
    ESME_RSERTYPDENIED = 0x0000_0103;
    /// Invalid `data_coding`, or one that the SMSC does not support. New in SMPP 5.0.
    ESME_RINVDCS = 0x0000_0104;
    /// Invalid source address subunit. New in SMPP 5.0.
    ESME_RINVSRCADDRSUBUNIT = 0x0000_0105;
    /// Invalid destination address subunit. New in SMPP 5.0.
    ESME_RINVDSTADDRSUBUNIT = 0x0000_0106;
    /// Invalid broadcast frequency interval. New in SMPP 5.0.
    ESME_RINVBCASTFREQINT = 0x0000_0107;
    /// Invalid broadcast alias name. New in SMPP 5.0.
    ESME_RINVBCASTALIAS_NAME = 0x0000_0108;
    /// Invalid broadcast area format. New in SMPP 5.0.
    ESME_RINVBCASTAREAFMT = 0x0000_0109;
    /// Invalid number of broadcast areas. New in SMPP 5.0.
    ESME_RINVNUMBCAST_AREAS = 0x0000_010A;
    /// Invalid broadcast content type. New in SMPP 5.0.
    ESME_RINVBCASTCNTTYPE = 0x0000_010B;
    /// Invalid broadcast message class. New in SMPP 5.0.
    ESME_RINVBCASTMSGCLASS = 0x0000_010C;
    /// `broadcast_sm` failed. New in SMPP 5.0.
    ESME_RBCASTFAIL = 0x0000_010D;
    /// `query_broadcast_sm` failed. New in SMPP 5.0.
    ESME_RBCASTQUERYFAIL = 0x0000_010E;
    /// `cancel_broadcast_sm` failed. New in SMPP 5.0.
    ESME_RBCASTCANCELFAIL = 0x0000_010F;
    /// Invalid number of repeated broadcasts. New in SMPP 5.0.
    ESME_RINVBCAST_REP = 0x0000_0110;
    /// Invalid broadcast service group. New in SMPP 5.0.
    ESME_RINVBCASTSRVGRP = 0x0000_0111;
    /// Invalid broadcast channel indicator. New in SMPP 5.0.
    ESME_RINVBCASTCHANIND = 0x0000_0112;
}

impl CommandStatus {
    /// True when the status is `ESME_ROK`.
    pub fn is_ok(self) -> bool {
        self == Self::ESME_ROK
    }

    /// True for a status that only exists since SMPP 5.0.
    #[cfg(feature = "server")]
    pub(crate) fn is_v5(self) -> bool {
        (Self::ESME_RSERTYPUNAUTH.0..=Self::ESME_RINVBCASTCHANIND.0).contains(&self.0)
    }
}

impl fmt::Display for CommandStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "0x{:08x}", self.0)?;
        match self.name() {
            Some(name) => write!(f, " ({name})"),
            None => Ok(()),
        }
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

    #[test]
    fn status_names() {
        for (raw, name) in [
            (0x0000_0000, "ESME_ROK"),
            (0x0000_0058, "ESME_RTHROTTLED"),
            (0x0000_00C4, "ESME_RINVOPTPARAMVAL"),
            (0x0000_00FF, "ESME_RUNKNOWNERR"),
            (0x0000_0100, "ESME_RSERTYPUNAUTH"),
            (0x0000_0112, "ESME_RINVBCASTCHANIND"),
        ] {
            assert_eq!(CommandStatus(raw).name(), Some(name));
            assert_eq!(CommandStatus::from_name(name), Some(CommandStatus(raw)));
        }
        // Reserved in the spec, then vendor-specific (0x0400 to 0x04FF).
        assert_eq!(CommandStatus(0x0000_0009).name(), None);
        assert_eq!(CommandStatus(0x0000_0113).name(), None);
        assert_eq!(CommandStatus(0x0000_0400).name(), None);
        assert_eq!(CommandStatus::from_name("ESME_RTHROTLED"), None);
    }

    #[test]
    fn status_display() {
        assert_eq!(
            CommandStatus::ESME_RTHROTTLED.to_string(),
            "0x00000058 (ESME_RTHROTTLED)"
        );
        assert_eq!(CommandStatus(0x0000_0400).to_string(), "0x00000400");
    }
}
