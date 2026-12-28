//! Tests on raw wire bytes of the broadcast PDUs of SMPP 5.0: `broadcast_sm`
//! (§4.4.1), `query_broadcast_sm` (§4.6.1), `cancel_broadcast_sm` (§4.6.2) and their
//! responses.

mod common;

use common::{check_text_limit, check_wire, with_body};
use smppkit::codec::{
    BroadcastArea, BroadcastContentType, BroadcastInterval, BroadcastSm, BroadcastSmResp,
    CancelBroadcastSm, CommandStatus, DataCoding, HeaderOnlyBody, Pdu, QueryBroadcastSm,
    QueryBroadcastSmResp, Tlv,
};
use smppkit::receipt::MessageState;

const OK: CommandStatus = CommandStatus::ESME_ROK;

#[rustfmt::skip]
const BROADCAST_SM: &[u8] = &[
    0x00, 0x00, 0x00, 0x45, // command_length  = 69
    0x00, 0x00, 0x01, 0x11, // command_id      = broadcast_sm
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x43, 0x42, 0x53, 0x00, // service_type            = "CBS"
    0x03,                   // source_addr_ton         = 3
    0x04,                   // source_addr_npi         = 4
    0x31, 0x32, 0x33, 0x00, // source_addr             = "123"
    0x37, 0x38, 0x00,       // message_id              = "78"
    0x05,                   // priority_flag           = 5
    0x00,                   // schedule_delivery_time  = ""
    0x00,                   // validity_period         = ""
    0x01,                   // replace_if_present_flag = 1
    0x08,                   // data_coding             = 8
    0x09,                   // sm_default_msg_id       = 9
    0x06, 0x06, 0x00, 0x04, // broadcast_area_identifier, 4 bytes
    0x00, 0x4C, 0x79, 0x6F, //   format = name, "Lyo"
    0x06, 0x01, 0x00, 0x03, // broadcast_content_type, 3 bytes
    0x00, 0x00, 0x33,       //   network = generic, service = weather
    0x06, 0x04, 0x00, 0x02, // broadcast_rep_num, 2 bytes
    0x01, 0x02,             //   258
    0x06, 0x05, 0x00, 0x03, // broadcast_frequency_interval, 3 bytes
    0x09, 0x00, 0x0A,       //   every 10 minutes
    0x04, 0x24, 0x00, 0x02, // message_payload, 2 bytes
    0x68, 0x69,             //   "hi"
];

/// Body lengths of [`BROADCAST_SM`] that end before a TLV.
const BROADCAST_SM_CUTS: &[usize] = &[19, 27, 34, 40, 47];

#[rustfmt::skip]
const BROADCAST_SM_RESP: &[u8] = &[
    0x00, 0x00, 0x00, 0x20, // command_length  = 32
    0x80, 0x00, 0x01, 0x11, // command_id      = broadcast_sm_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x37, 0x38, 0x00,       // message_id      = "78"
    0x06, 0x07, 0x00, 0x04, // broadcast_error_status, 4 bytes
    0x00, 0x00, 0x01, 0x09, //   ESME_RINVBCASTAREAFMT
    0x04, 0x28, 0x00, 0x01, // congestion_state, 1 byte
    0x55,                   //   85
];

#[rustfmt::skip]
const QUERY_BROADCAST_SM: &[u8] = &[
    0x00, 0x00, 0x00, 0x1F, // command_length  = 31
    0x00, 0x00, 0x01, 0x12, // command_id      = query_broadcast_sm
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x37, 0x38, 0x00,       // message_id      = "78"
    0x03,                   // source_addr_ton = 3
    0x04,                   // source_addr_npi = 4
    0x31, 0x32, 0x33, 0x00, // source_addr     = "123"
    0x02, 0x04, 0x00, 0x02, // user_message_reference, 2 bytes
    0x00, 0x2A,             //   42
];

#[rustfmt::skip]
const QUERY_BROADCAST_SM_RESP: &[u8] = &[
    0x00, 0x00, 0x00, 0x29, // command_length  = 41
    0x80, 0x00, 0x01, 0x12, // command_id      = query_broadcast_sm_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x37, 0x38, 0x00,       // message_id      = "78"
    0x04, 0x27, 0x00, 0x01, // message_state, 1 byte
    0x01,                   //   ENROUTE
    0x06, 0x06, 0x00, 0x02, // broadcast_area_identifier, 2 bytes
    0x00, 0x41,             //   format = name, "A"
    0x06, 0x08, 0x00, 0x01, // broadcast_area_success, 1 byte
    0x64,                   //   100 %
    0x06, 0x06, 0x00, 0x02, // broadcast_area_identifier, 2 bytes
    0x02, 0x42,             //   format = polygon, 0x42
    // No success rate for the second area.
];

#[rustfmt::skip]
const CANCEL_BROADCAST_SM: &[u8] = &[
    0x00, 0x00, 0x00, 0x23, // command_length  = 35
    0x00, 0x00, 0x01, 0x13, // command_id      = cancel_broadcast_sm
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x43, 0x42, 0x53, 0x00, // service_type    = "CBS"
    0x37, 0x38, 0x00,       // message_id      = "78"
    0x03,                   // source_addr_ton = 3
    0x04,                   // source_addr_npi = 4
    0x31, 0x32, 0x33, 0x00, // source_addr     = "123"
    0x02, 0x04, 0x00, 0x02, // user_message_reference, 2 bytes
    0x00, 0x2A,             //   42
];

#[rustfmt::skip]
const CANCEL_BROADCAST_SM_RESP: &[u8] = &[
    0x00, 0x00, 0x00, 0x10, // command_length  = 16
    0x80, 0x00, 0x01, 0x13, // command_id      = cancel_broadcast_sm_resp
    0x00, 0x00, 0x01, 0x0F, // command_status  = ESME_RBCASTCANCELFAIL
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

fn reference() -> Vec<Tlv> {
    vec![Tlv {
        tag: Tlv::USER_MESSAGE_REFERENCE,
        value: vec![0x00, 0x2A],
    }]
}

fn broadcast() -> BroadcastSm {
    let area = BroadcastArea::name("Lyo");
    BroadcastSm {
        service_type: "CBS".into(),
        source_addr_ton: 3,
        source_addr_npi: 4,
        message_id: "78".into(),
        priority_flag: 5,
        replace_if_present_flag: 1,
        data_coding: DataCoding(8),
        sm_default_msg_id: 9,
        ..BroadcastSm::new("123", area, BroadcastContentType::WEATHER, "hi")
            .repeat(258, BroadcastInterval::minutes(10))
    }
}

#[test]
fn broadcast_sm_wire() {
    let sm = broadcast();
    assert_eq!(sm.areas(), [BroadcastArea::name("Lyo")]);
    assert_eq!(sm.content_type(), Some(BroadcastContentType::WEATHER));
    assert_eq!(sm.rep_num(), Some(258));
    assert_eq!(
        sm.frequency_interval(),
        Some(BroadcastInterval::minutes(10))
    );
    assert_eq!(sm.content(), b"hi");
    check_wire(BROADCAST_SM, &Pdu::BroadcastSm(sm), OK, BROADCAST_SM_CUTS);
}

/// Two bytes in the spec (§4.8.4.13), one in some implementations.
#[test]
fn rep_num_in_one_or_two_bytes() {
    for (value, expected) in [
        (&[][..], None),
        (&[7], Some(7)),
        (&[1, 2], Some(258)),
        (&[0, 0, 7], None),
    ] {
        let sm = BroadcastSm::default().tlv(Tlv::BROADCAST_REP_NUM, value);
        assert_eq!(sm.rep_num(), expected, "{value:?}");
    }
}

/// Without its TLVs, or with a wrong length: never a wrong value.
#[test]
fn missing_and_invalid_tlvs() {
    let empty = BroadcastSm::default();
    assert_eq!(empty.areas(), []);
    assert_eq!(empty.content(), b"");
    let short = BroadcastSm::default()
        .tlv(Tlv::BROADCAST_CONTENT_TYPE, [0, 1])
        .tlv(Tlv::BROADCAST_FREQUENCY_INTERVAL, [9, 0, 1, 0]);
    for sm in [empty, short] {
        assert_eq!(sm.content_type(), None);
        assert_eq!(sm.rep_num(), None);
        assert_eq!(sm.frequency_interval(), None);
    }
}

#[test]
fn builder() {
    let sm = BroadcastSm::new(
        "1",
        BroadcastArea::name("A"),
        BroadcastContentType::INDEX,
        "",
    )
    .area(BroadcastArea::name("B"));
    assert_eq!(sm.areas(), ["A", "B"].map(BroadcastArea::name));
    assert_eq!(sm.rep_num(), Some(1));
    let every = BroadcastInterval::AS_OFTEN_AS_POSSIBLE;
    assert_eq!(sm.frequency_interval(), Some(every));
    // Replaced, not added.
    let count = sm.tlvs.len();
    assert_eq!(sm.repeat(2, BroadcastInterval::days(1)).tlvs.len(), count);

    let sm = BroadcastSm::default().repeat(3, BroadcastInterval::hours(2));
    assert_eq!(sm.rep_num(), Some(3));
    assert_eq!(BroadcastInterval::seconds(1).unit, 0x08);
}

#[test]
fn text_in_the_right_encoding() {
    let area = BroadcastArea::name("A");
    let sm = BroadcastSm::new("1", area, BroadcastContentType::INDEX, "old");
    for (text, data_coding, content) in [
        ("10 €", DataCoding::DEFAULT, &b"10 \x1Be"[..]),
        ("ê", DataCoding::UCS2, &[0x00, 0xEA]),
        ("", DataCoding::DEFAULT, &[]),
    ] {
        let sm = sm.clone().text(text);
        assert_eq!((sm.data_coding, sm.content()), (data_coding, content));
        assert_eq!(sm.decode_text().unwrap(), text);
        // Replaced, not added.
        assert_eq!(sm.tlvs.len(), 5);
    }
    // Never split.
    let long = "ê".repeat(1000);
    let sm = BroadcastSm::default().text(&long);
    assert_eq!(sm.decode_text().unwrap(), long);

    let binary = BroadcastSm {
        data_coding: DataCoding(4),
        ..sm
    };
    assert_eq!(binary.decode_text(), None);
}

#[test]
fn broadcast_sm_resp_wire() {
    let resp = BroadcastSmResp {
        message_id: "78".into(),
        tlvs: vec![
            Tlv {
                tag: Tlv::BROADCAST_ERROR_STATUS,
                value: vec![0x00, 0x00, 0x01, 0x09],
            },
            Tlv::congestion_state(85),
        ],
    };
    assert_eq!(resp.congestion_state(), Some(85));
    let pdu = Pdu::BroadcastSmResp(resp);
    assert_eq!(pdu.congestion_state(), Some(85));
    check_wire(BROADCAST_SM_RESP, &pdu, OK, &[0, 3, 11]);
    assert_eq!(
        with_body(BROADCAST_SM_RESP, &[]),
        Ok(Pdu::BroadcastSmResp(BroadcastSmResp::default()))
    );
}

#[test]
fn failed_areas() {
    let status = |value: &[u8]| Tlv {
        tag: Tlv::BROADCAST_ERROR_STATUS,
        value: value.to_vec(),
    };
    let areas = ["A", "B", "C"].map(BroadcastArea::name);
    let resp = BroadcastSmResp {
        message_id: "1".into(),
        tlvs: areas
            .iter()
            .map(Tlv::broadcast_area_identifier)
            // The second one does not have the right length.
            .chain([status(&[0, 0, 1, 9]), status(&[1, 9])])
            .collect(),
    };
    let [a, b, c] = areas;
    let format = CommandStatus::ESME_RINVBCASTAREAFMT;
    assert_eq!(
        resp.failed_areas(),
        [(a, Some(format)), (b, None), (c, None)]
    );
    assert_eq!(BroadcastSmResp::default().failed_areas(), []);
}

#[test]
fn query_broadcast_sm_wire() {
    let pdu = Pdu::QueryBroadcastSm(QueryBroadcastSm {
        message_id: "78".into(),
        source_addr_ton: 3,
        source_addr_npi: 4,
        source_addr: "123".into(),
        tlvs: reference(),
    });
    check_wire(QUERY_BROADCAST_SM, &pdu, OK, &[9]);
}

#[test]
fn query_broadcast_sm_resp_wire() {
    let (a, b) = (
        BroadcastArea::name("A"),
        BroadcastArea {
            format: BroadcastArea::POLYGON,
            details: vec![0x42],
        },
    );
    let resp = QueryBroadcastSmResp {
        message_id: "78".into(),
        tlvs: vec![
            Tlv::message_state(&MessageState::Enroute).unwrap(),
            Tlv::broadcast_area_identifier(&a),
            Tlv::broadcast_area_success(Some(100)),
            Tlv::broadcast_area_identifier(&b),
        ],
    };
    assert_eq!(resp.state(), Some(MessageState::Enroute));
    assert_eq!(resp.areas(), [(a, Some(100)), (b, None)]);
    let pdu = Pdu::QueryBroadcastSmResp(resp);
    check_wire(QUERY_BROADCAST_SM_RESP, &pdu, OK, &[0, 3, 8, 14, 19]);
    assert_eq!(QueryBroadcastSmResp::default().state(), None);
}

#[test]
fn area_success_limit() {
    for (value, expected) in [(0, Some(0)), (100, Some(100)), (101, None), (255, None)] {
        let resp = QueryBroadcastSmResp {
            message_id: "1".into(),
            tlvs: vec![
                Tlv::broadcast_area_identifier(&BroadcastArea::name("")),
                Tlv::broadcast_area_success(Some(value)),
            ],
        };
        assert_eq!(resp.areas(), [(BroadcastArea::name(""), expected)]);
    }
    assert_eq!(Tlv::broadcast_area_success(None).value, [255]);
}

#[test]
fn cancel_broadcast_sm_wire() {
    let pdu = Pdu::CancelBroadcastSm(CancelBroadcastSm {
        service_type: "CBS".into(),
        message_id: "78".into(),
        source_addr_ton: 3,
        source_addr_npi: 4,
        source_addr: "123".into(),
        tlvs: reference(),
    });
    check_wire(CANCEL_BROADCAST_SM, &pdu, OK, &[13]);
}

/// Header-only: whatever follows the header is ignored.
#[test]
fn cancel_broadcast_sm_resp_wire() {
    let pdu = Pdu::CancelBroadcastSmResp(HeaderOnlyBody);
    let status = CommandStatus::ESME_RBCASTCANCELFAIL;
    check_wire(CANCEL_BROADCAST_SM_RESP, &pdu, status, &[]);
    assert_eq!(with_body(CANCEL_BROADCAST_SM_RESP, &[0xFF]), Ok(pdu));
}

#[test]
fn text_limits() {
    let broadcast = |set: fn(&mut BroadcastSm, String)| {
        move |value| {
            let mut pdu = BroadcastSm::default();
            set(&mut pdu, value);
            Pdu::BroadcastSm(pdu)
        }
    };
    check_text_limit("service_type", 5, broadcast(|p, v| p.service_type = v));
    check_text_limit("source_addr", 20, broadcast(|p, v| p.source_addr = v));
    check_text_limit("message_id", 64, broadcast(|p, v| p.message_id = v));
    check_text_limit(
        "schedule_delivery_time",
        16,
        broadcast(|p, v| p.schedule_delivery_time = v),
    );
    check_text_limit(
        "validity_period",
        16,
        broadcast(|p, v| p.validity_period = v),
    );

    check_text_limit("message_id", 64, |message_id| {
        Pdu::BroadcastSmResp(BroadcastSmResp {
            message_id,
            tlvs: vec![],
        })
    });
    check_text_limit("message_id", 64, |message_id| {
        Pdu::QueryBroadcastSm(QueryBroadcastSm {
            message_id,
            ..Default::default()
        })
    });
    check_text_limit("source_addr", 20, |source_addr| {
        Pdu::QueryBroadcastSm(QueryBroadcastSm {
            source_addr,
            ..Default::default()
        })
    });
    check_text_limit("message_id", 64, |message_id| {
        Pdu::QueryBroadcastSmResp(QueryBroadcastSmResp {
            message_id,
            tlvs: vec![],
        })
    });
    let cancel = |set: fn(&mut CancelBroadcastSm, String)| {
        move |value| {
            let mut pdu = CancelBroadcastSm::default();
            set(&mut pdu, value);
            Pdu::CancelBroadcastSm(pdu)
        }
    };
    check_text_limit("service_type", 5, cancel(|p, v| p.service_type = v));
    check_text_limit("message_id", 64, cancel(|p, v| p.message_id = v));
    check_text_limit("source_addr", 20, cancel(|p, v| p.source_addr = v));
}
