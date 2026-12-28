//! Tests of `data_sm` (§4.7.1) and `data_sm_resp` (§4.7.2) on raw wire bytes.

mod common;

use common::{check_text_limit, check_wire, with_body};
use smppkit::codec::{
    CommandStatus, DataCoding, DataSm, DataSmResp, EncodeError, EsmClass, Pdu, RegisteredDelivery,
    SubmitSm, Tlv,
};

#[rustfmt::skip]
const DATA_SM: &[u8] = &[
    0x00, 0x00, 0x00, 0x2D, // command_length  = 45
    0x00, 0x00, 0x01, 0x03, // command_id      = data_sm
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x43, 0x4D, 0x54, 0x00, // service_type        = "CMT"
    0x03,                   // source_addr_ton     = 3
    0x04,                   // source_addr_npi     = 4
    0x31, 0x32, 0x33, 0x00, // source_addr         = "123"
    0x01,                   // dest_addr_ton       = 1
    0x02,                   // dest_addr_npi       = 2
    0x34, 0x35, 0x36, 0x00, // destination_addr    = "456"
    0x40,                   // esm_class           = 0x40
    0x05,                   // registered_delivery = 5
    0x08,                   // data_coding         = 8
    0x04, 0x24,             // TLV tag             = message_payload
    0x00, 0x02,             // TLV length          = 2
    0x68, 0x69,             // TLV value           = "hi"
    0x04, 0x26,             // TLV tag             = more_messages_to_send
    0x00, 0x00,             // TLV length          = 0
];

#[rustfmt::skip]
const DATA_SM_RESP: &[u8] = &[
    0x00, 0x00, 0x00, 0x18, // command_length  = 24
    0x80, 0x00, 0x01, 0x03, // command_id      = data_sm_resp
    0x00, 0x00, 0x00, 0xFE, // command_status  = ESME_RDELIVERYFAILURE
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x37, 0x38, 0x00,       // message_id      = "78"
    0x04, 0x25,             // TLV tag         = delivery_failure_reason
    0x00, 0x01,             // TLV length      = 1
    0x02,                   // TLV value       = 2
];

fn tlv(tag: u16, value: &[u8]) -> Tlv {
    Tlv {
        tag,
        value: value.to_vec(),
    }
}

#[test]
fn data_sm_wire() {
    let pdu = Pdu::DataSm(DataSm {
        service_type: "CMT".into(),
        source_addr_ton: 3,
        source_addr_npi: 4,
        source_addr: "123".into(),
        dest_addr_ton: 1,
        dest_addr_npi: 2,
        destination_addr: "456".into(),
        esm_class: EsmClass(0x40),
        registered_delivery: RegisteredDelivery(5),
        data_coding: DataCoding(8),
        tlvs: vec![
            tlv(Tlv::MESSAGE_PAYLOAD, b"hi"),
            tlv(Tlv::MORE_MESSAGES_TO_SEND, b""),
        ],
    });
    // Whole without its TLVs, or with the first one only.
    check_wire(DATA_SM, &pdu, CommandStatus::ESME_ROK, &[19, 25]);
}

#[test]
fn data_sm_resp_wire() {
    let pdu = Pdu::DataSmResp(DataSmResp {
        message_id: "78".into(),
        tlvs: vec![tlv(Tlv::DELIVERY_FAILURE_REASON, &[2])],
    });
    let status = CommandStatus::ESME_RDELIVERYFAILURE;
    check_wire(DATA_SM_RESP, &pdu, status, &[0, 3]);
    assert_eq!(
        with_body(DATA_SM_RESP, &[]),
        Ok(Pdu::DataSmResp(DataSmResp::default()))
    );
}

#[test]
fn new_puts_the_content_in_message_payload() {
    let data = DataSm::new("123", "456", b"hi");
    assert_eq!(
        data,
        DataSm {
            source_addr: "123".into(),
            destination_addr: "456".into(),
            tlvs: vec![tlv(0x0424, b"hi")],
            ..Default::default()
        }
    );
}

#[test]
fn text_limits() {
    check_text_limit("service_type", 5, |service_type| {
        Pdu::DataSm(DataSm {
            service_type,
            ..Default::default()
        })
    });
    check_text_limit("source_addr", 64, |source_addr| {
        Pdu::DataSm(DataSm {
            source_addr,
            ..Default::default()
        })
    });
    check_text_limit("destination_addr", 64, |destination_addr| {
        Pdu::DataSm(DataSm {
            destination_addr,
            ..Default::default()
        })
    });
    check_text_limit("message_id", 64, |message_id| {
        Pdu::DataSmResp(DataSmResp {
            message_id,
            tlvs: vec![],
        })
    });
}

/// Every field of a `data_sm` is kept, and the others are at their default.
#[test]
fn converts_to_submit_sm() {
    let Ok((Pdu::DataSm(data), ..)) = Pdu::decode(DATA_SM) else {
        panic!("not a data_sm");
    };
    let sm = SubmitSm::from(data);
    assert_eq!(sm.content(), b"hi");
    assert_eq!(
        sm,
        SubmitSm {
            service_type: "CMT".into(),
            source_addr_ton: 3,
            source_addr_npi: 4,
            source_addr: "123".into(),
            dest_addr_ton: 1,
            dest_addr_npi: 2,
            destination_addr: "456".into(),
            esm_class: EsmClass(0x40),
            registered_delivery: RegisteredDelivery(5),
            data_coding: DataCoding(8),
            tlvs: vec![
                tlv(Tlv::MESSAGE_PAYLOAD, b"hi"),
                tlv(Tlv::MORE_MESSAGES_TO_SEND, b""),
            ],
            ..Default::default()
        }
    );
}

/// An address too long for a `submit_sm` is not cut.
#[test]
fn long_address_survives_the_conversion() {
    let sm = SubmitSm::from(DataSm::new("1".repeat(64), "2", "hi"));
    assert_eq!(sm.source_addr.len(), 64);
    assert_eq!(
        sm.encode(1, &mut Vec::new()),
        Err(EncodeError::FieldTooLong {
            field: "source_addr",
            max: 20,
            actual: 64
        })
    );
}
