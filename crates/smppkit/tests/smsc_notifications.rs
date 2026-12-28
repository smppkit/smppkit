//! Tests on raw wire bytes of the PDUs that an SMSC sends without waiting for a
//! response: `outbind` (§4.1.7.1) and `alert_notification` (§4.12.1).

mod common;

use common::{check_text_limit, check_trailing_bytes, check_wire};
use smppkit::codec::{AlertNotification, CommandStatus, Outbind, Pdu, Tlv};

#[rustfmt::skip]
const OUTBIND: &[u8] = &[
    0x00, 0x00, 0x00, 0x18, // command_length  = 24
    0x00, 0x00, 0x00, 0x0B, // command_id      = outbind
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x53, 0x4D, 0x53, 0x43, 0x00, // system_id = "SMSC"
    0x70, 0x77, 0x00,       // password        = "pw"
];

#[rustfmt::skip]
const ALERT_NOTIFICATION: &[u8] = &[
    0x00, 0x00, 0x00, 0x20, // command_length  = 32
    0x00, 0x00, 0x01, 0x02, // command_id      = alert_notification
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x01,                   // source_addr_ton = 1
    0x02,                   // source_addr_npi = 2
    0x34, 0x35, 0x36, 0x00, // source_addr     = "456"
    0x03,                   // esme_addr_ton   = 3
    0x04,                   // esme_addr_npi   = 4
    0x31, 0x32, 0x00,       // esme_addr       = "12"
    0x04, 0x22,             // TLV tag         = ms_availability_status
    0x00, 0x01,             // TLV length      = 1
    0x00,                   // TLV value       = available
];

#[test]
fn outbind_wire() {
    let pdu = Pdu::Outbind(Outbind {
        system_id: "SMSC".into(),
        password: "pw".into(),
    });
    check_wire(OUTBIND, &pdu, CommandStatus::ESME_ROK, &[]);
    check_trailing_bytes(OUTBIND, &pdu);
}

#[test]
fn alert_notification_wire() {
    let pdu = Pdu::AlertNotification(AlertNotification {
        source_addr_ton: 1,
        source_addr_npi: 2,
        source_addr: "456".into(),
        esme_addr_ton: 3,
        esme_addr_npi: 4,
        esme_addr: "12".into(),
        tlvs: vec![Tlv {
            tag: Tlv::MS_AVAILABILITY_STATUS,
            value: vec![0],
        }],
    });
    check_wire(ALERT_NOTIFICATION, &pdu, CommandStatus::ESME_ROK, &[11]);
}

#[test]
fn text_limits() {
    check_text_limit("system_id", 15, |system_id| {
        Pdu::Outbind(Outbind {
            system_id,
            ..Default::default()
        })
    });
    check_text_limit("password", 8, |password| {
        Pdu::Outbind(Outbind {
            password,
            ..Default::default()
        })
    });
    check_text_limit("source_addr", 64, |source_addr| {
        Pdu::AlertNotification(AlertNotification {
            source_addr,
            ..Default::default()
        })
    });
    check_text_limit("esme_addr", 64, |esme_addr| {
        Pdu::AlertNotification(AlertNotification {
            esme_addr,
            ..Default::default()
        })
    });
}
