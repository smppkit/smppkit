//! Tests on raw wire bytes of the PDUs that act on a submitted message:
//! `query_sm` (§4.8), `cancel_sm` (§4.9), `replace_sm` (§4.10) and their
//! responses.

mod common;

use common::{check_optional_tlv, check_text_limit, check_trailing_bytes, check_wire, with_body};
use smppkit::codec::{
    CancelSm, CommandStatus, EncodeError, HeaderOnlyBody, Pdu, QuerySm, QuerySmResp,
    RegisteredDelivery, ReplaceSm, SubmitSm, Tlv,
};
use smppkit::receipt::MessageState;

const OK: CommandStatus = CommandStatus::ESME_ROK;

#[rustfmt::skip]
const QUERY_SM: &[u8] = &[
    0x00, 0x00, 0x00, 0x19, // command_length  = 25
    0x00, 0x00, 0x00, 0x03, // command_id      = query_sm
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x37, 0x38, 0x00,       // message_id      = "78"
    0x03,                   // source_addr_ton = 3
    0x04,                   // source_addr_npi = 4
    0x31, 0x32, 0x33, 0x00, // source_addr     = "123"
];

#[rustfmt::skip]
const QUERY_SM_RESP: &[u8] = &[
    0x00, 0x00, 0x00, 0x26, // command_length  = 38
    0x80, 0x00, 0x00, 0x03, // command_id      = query_sm_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x37, 0x38, 0x00,       // message_id      = "78"
    0x32, 0x36, 0x31, 0x32, 0x32, 0x38, 0x31, 0x30,
    0x33, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x2B,
    0x00,                   // final_date      = "261228103000000+"
    0x05,                   // message_state   = UNDELIVERABLE
    0x09,                   // error_code      = 9
];

#[rustfmt::skip]
const CANCEL_SM: &[u8] = &[
    0x00, 0x00, 0x00, 0x23, // command_length  = 35
    0x00, 0x00, 0x00, 0x08, // command_id      = cancel_sm
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x43, 0x4D, 0x54, 0x00, // service_type     = "CMT"
    0x37, 0x38, 0x00,       // message_id       = "78"
    0x03,                   // source_addr_ton  = 3
    0x04,                   // source_addr_npi  = 4
    0x31, 0x32, 0x33, 0x00, // source_addr      = "123"
    0x01,                   // dest_addr_ton    = 1
    0x02,                   // dest_addr_npi    = 2
    0x34, 0x35, 0x36, 0x00, // destination_addr = "456"
];

#[rustfmt::skip]
const CANCEL_SM_RESP: &[u8] = &[
    0x00, 0x00, 0x00, 0x10, // command_length  = 16
    0x80, 0x00, 0x00, 0x08, // command_id      = cancel_sm_resp
    0x00, 0x00, 0x00, 0x11, // command_status  = ESME_RCANCELFAIL
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

#[rustfmt::skip]
const REPLACE_SM: &[u8] = &[
    0x00, 0x00, 0x00, 0x32, // command_length  = 50
    0x00, 0x00, 0x00, 0x07, // command_id      = replace_sm
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x37, 0x38, 0x00,       // message_id             = "78"
    0x03,                   // source_addr_ton        = 3
    0x04,                   // source_addr_npi        = 4
    0x31, 0x32, 0x33, 0x00, // source_addr            = "123"
    0x00,                   // schedule_delivery_time = ""
    0x30, 0x30, 0x30, 0x30, 0x30, 0x31, 0x30, 0x30,
    0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x52,
    0x00,                   // validity_period        = "000001000000000R"
    0x01,                   // registered_delivery    = 1
    0x06,                   // sm_default_msg_id      = 6
    0x04,                   // sm_length              = 4
    0x62, 0x79, 0x65, 0x21, // short_message          = "bye!"
];

#[rustfmt::skip]
const REPLACE_SM_RESP: &[u8] = &[
    0x00, 0x00, 0x00, 0x10, // command_length  = 16
    0x80, 0x00, 0x00, 0x07, // command_id      = replace_sm_resp
    0x00, 0x00, 0x00, 0x13, // command_status  = ESME_RREPLACEFAIL
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

#[test]
fn query_sm_wire() {
    let pdu = Pdu::QuerySm(QuerySm {
        message_id: "78".into(),
        source_addr_ton: 3,
        source_addr_npi: 4,
        source_addr: "123".into(),
    });
    check_wire(QUERY_SM, &pdu, OK, &[]);
    check_trailing_bytes(QUERY_SM, &pdu);
}

#[test]
fn query_sm_resp_wire() {
    let resp = QuerySmResp {
        message_id: "78".into(),
        final_date: "261228103000000+".into(),
        message_state: 5,
        error_code: 9,
    };
    assert_eq!(resp.state(), MessageState::Undeliverable);
    let pdu = Pdu::QuerySmResp(resp);
    check_wire(QUERY_SM_RESP, &pdu, OK, &[0]);
    check_trailing_bytes(QUERY_SM_RESP, &pdu);
    assert_eq!(
        with_body(QUERY_SM_RESP, &[]),
        Ok(Pdu::QuerySmResp(QuerySmResp::default()))
    );
}

#[test]
fn cancel_sm_wire() {
    let pdu = Pdu::CancelSm(CancelSm {
        service_type: "CMT".into(),
        message_id: "78".into(),
        source_addr_ton: 3,
        source_addr_npi: 4,
        source_addr: "123".into(),
        dest_addr_ton: 1,
        dest_addr_npi: 2,
        destination_addr: "456".into(),
    });
    check_wire(CANCEL_SM, &pdu, OK, &[]);
    check_trailing_bytes(CANCEL_SM, &pdu);
}

#[test]
fn replace_sm_wire() {
    let with_tlvs = |tlvs| {
        Pdu::ReplaceSm(ReplaceSm {
            message_id: "78".into(),
            source_addr_ton: 3,
            source_addr_npi: 4,
            source_addr: "123".into(),
            schedule_delivery_time: String::new(),
            validity_period: "000001000000000R".into(),
            registered_delivery: RegisteredDelivery(1),
            sm_default_msg_id: 6,
            short_message: b"bye!".to_vec(),
            tlvs,
        })
    };
    check_wire(REPLACE_SM, &with_tlvs(vec![]), OK, &[]);
    check_optional_tlv(REPLACE_SM, with_tlvs);
}

/// Header-only: whatever follows the header is ignored.
#[test]
fn header_only_responses_wire() {
    let cancel = Pdu::CancelSmResp(HeaderOnlyBody);
    check_wire(
        CANCEL_SM_RESP,
        &cancel,
        CommandStatus::ESME_RCANCELFAIL,
        &[],
    );
    assert_eq!(with_body(CANCEL_SM_RESP, &[0xFF]), Ok(cancel));

    let replace = Pdu::ReplaceSmResp(HeaderOnlyBody);
    check_wire(
        REPLACE_SM_RESP,
        &replace,
        CommandStatus::ESME_RREPLACEFAIL,
        &[],
    );
    assert_eq!(with_body(REPLACE_SM_RESP, &[0xFF]), Ok(replace));
}

#[test]
fn query_text_limits() {
    let query = |set: fn(&mut QuerySm, String)| {
        move |value| {
            let mut pdu = QuerySm::default();
            set(&mut pdu, value);
            Pdu::QuerySm(pdu)
        }
    };
    check_text_limit("message_id", 64, query(|p, v| p.message_id = v));
    check_text_limit("source_addr", 20, query(|p, v| p.source_addr = v));

    let resp = |set: fn(&mut QuerySmResp, String)| {
        move |value| {
            let mut pdu = QuerySmResp::default();
            set(&mut pdu, value);
            Pdu::QuerySmResp(pdu)
        }
    };
    check_text_limit("message_id", 64, resp(|p, v| p.message_id = v));
    check_text_limit("final_date", 16, resp(|p, v| p.final_date = v));
}

#[test]
fn cancel_text_limits() {
    let cancel = |set: fn(&mut CancelSm, String)| {
        move |value| {
            let mut pdu = CancelSm::default();
            set(&mut pdu, value);
            Pdu::CancelSm(pdu)
        }
    };
    check_text_limit("service_type", 5, cancel(|p, v| p.service_type = v));
    check_text_limit("message_id", 64, cancel(|p, v| p.message_id = v));
    check_text_limit("source_addr", 20, cancel(|p, v| p.source_addr = v));
    check_text_limit(
        "destination_addr",
        20,
        cancel(|p, v| p.destination_addr = v),
    );
}

#[test]
fn replace_limits() {
    let replace = |set: fn(&mut ReplaceSm, String)| {
        move |value| {
            let mut pdu = ReplaceSm::default();
            set(&mut pdu, value);
            Pdu::ReplaceSm(pdu)
        }
    };
    check_text_limit("message_id", 64, replace(|p, v| p.message_id = v));
    check_text_limit("source_addr", 20, replace(|p, v| p.source_addr = v));
    check_text_limit(
        "schedule_delivery_time",
        16,
        replace(|p, v| p.schedule_delivery_time = v),
    );
    check_text_limit("validity_period", 16, replace(|p, v| p.validity_period = v));

    let text = |len| ReplaceSm {
        short_message: vec![b'a'; len],
        ..Default::default()
    };
    let mut out = Vec::new();
    text(254).encode(1, &mut out).unwrap();
    assert_eq!(Pdu::decode(&out).unwrap().0, Pdu::ReplaceSm(text(254)));
    for actual in [255, 256] {
        assert_eq!(
            text(actual).encode(1, &mut Vec::new()),
            Err(EncodeError::MessageTooLong { actual })
        );
    }
}

/// The SMSC compares the addresses, TON and NPI included.
#[test]
fn requests_about_a_message() {
    let message = SubmitSm::new("123", "456", "old")
        .source_ton_npi(1, 2)
        .dest_ton_npi(3, 4)
        .service_type("VMA")
        .registered_delivery(RegisteredDelivery::RECEIPT);
    assert_eq!(
        QuerySm::for_message("78", &message),
        QuerySm {
            message_id: "78".into(),
            source_addr_ton: 1,
            source_addr_npi: 2,
            source_addr: "123".into(),
        }
    );
    assert_eq!(
        CancelSm::for_message("78", &message),
        CancelSm {
            service_type: "VMA".into(),
            message_id: "78".into(),
            source_addr_ton: 1,
            source_addr_npi: 2,
            source_addr: "123".into(),
            dest_addr_ton: 3,
            dest_addr_npi: 4,
            destination_addr: "456".into(),
        }
    );
    let replace = ReplaceSm::for_message("78", &message, "new");
    assert_eq!(
        replace,
        ReplaceSm {
            message_id: "78".into(),
            source_addr_ton: 1,
            source_addr_npi: 2,
            source_addr: "123".into(),
            registered_delivery: RegisteredDelivery::RECEIPT,
            short_message: b"new".to_vec(),
            ..Default::default()
        }
    );
}

#[test]
fn content_of_a_replacement() {
    let mut replace = ReplaceSm::default();
    assert_eq!(replace.content(), b"");
    replace.tlvs.push(Tlv::message_payload("long"));
    assert_eq!(replace.content(), b"long");
    replace.short_message = b"short".to_vec();
    assert_eq!(replace.content(), b"short");
}

#[test]
fn query_response_of_a_state() {
    for (state, code) in [
        (MessageState::Scheduled, 0),
        (MessageState::Deleted, 4),
        (MessageState::Other("42".into()), 42),
        (MessageState::Other("BUFFRED".into()), 7),
    ] {
        assert_eq!(QuerySmResp::new("1", &state).message_state, code);
    }
}
