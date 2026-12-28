//! Wire-level tests for `deliver_sm` (§4.6.1) and `deliver_sm_resp` (§4.6.2).
//!
//! `deliver_sm` shares the wire body with `submit_sm`; `deliver_sm_resp` has
//! only a `message_id` field (always empty per spec) and no TLV parameters.

use smppkit::codec::{CommandStatus, DecodeError, DeliverSmResp, EncodeError, Pdu, SubmitSm, Tlv};

// ── wire fixtures ─────────────────────────────────────────────────────────────

// deliver_sm: same body layout as submit_sm, different command_id.
// service_type="", src=TON1/NPI1/"12345", dst=TON1/NPI1/"67890",
// all flags zero, sm_length=5, short_message="Hello"
// body: 32 bytes  total: 16+32 = 48 = 0x30
#[rustfmt::skip]
const DELIVER_SM: [u8; 48] = [
    // ── header ──────────────────────────────────────────────────────────────
    0x00, 0x00, 0x00, 0x30, // command_length  = 48
    0x00, 0x00, 0x00, 0x05, // command_id      = deliver_sm
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    // ── body ────────────────────────────────────────────────────────────────
    0x00,                   // service_type    = "" (NUL)
    0x01,                   // source_addr_ton = 1
    0x01,                   // source_addr_npi = 1
    0x31, 0x32, 0x33, 0x34, 0x35, 0x00, // source_addr     = "12345\0"
    0x01,                   // dest_addr_ton   = 1
    0x01,                   // dest_addr_npi   = 1
    0x36, 0x37, 0x38, 0x39, 0x30, 0x00, // destination_addr = "67890\0"
    0x00,                   // esm_class       = 0
    0x00,                   // protocol_id     = 0
    0x00,                   // priority_flag   = 0
    0x00,                   // schedule_delivery_time = "" (NUL)
    0x00,                   // validity_period = "" (NUL)
    0x00,                   // registered_delivery    = 0
    0x00,                   // replace_if_present_flag = 0
    0x00,                   // data_coding     = 0
    0x00,                   // sm_default_msg_id = 0
    0x05,                   // sm_length       = 5
    0x48, 0x65, 0x6C, 0x6C, 0x6F, // short_message   = "Hello"
];

// deliver_sm_resp: message_id="" (single NUL byte)
// body: 1 byte  total: 16+1 = 17 = 0x11
#[rustfmt::skip]
const DELIVER_SM_RESP: [u8; 17] = [
    // ── header ──────────────────────────────────────────────────────────────
    0x00, 0x00, 0x00, 0x11, // command_length  = 17
    0x80, 0x00, 0x00, 0x05, // command_id      = deliver_sm_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    // ── body ────────────────────────────────────────────────────────────────
    0x00,                   // message_id      = "" (NUL)
];

// ── deliver_sm decode ─────────────────────────────────────────────────────────

#[test]
fn deliver_sm_decode_header() {
    let (pdu, seq, status) = Pdu::decode(&DELIVER_SM).unwrap();
    assert!(matches!(pdu, Pdu::DeliverSm(_)));
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_ROK);
}

#[test]
fn deliver_sm_decode_body() {
    let body = SubmitSm::decode_body(&DELIVER_SM[16..]).unwrap();
    assert_eq!(body.service_type, "");
    assert_eq!(body.source_addr_ton, 1);
    assert_eq!(body.source_addr_npi, 1);
    assert_eq!(body.source_addr, "12345");
    assert_eq!(body.dest_addr_ton, 1);
    assert_eq!(body.dest_addr_npi, 1);
    assert_eq!(body.destination_addr, "67890");
    assert_eq!(body.short_message, b"Hello");
    assert!(body.tlvs.is_empty());
}

// ── deliver_sm encode ─────────────────────────────────────────────────────────

#[test]
fn deliver_sm_encode() {
    let body = SubmitSm::decode_body(&DELIVER_SM[16..]).unwrap();
    let mut out = Vec::new();
    body.encode_deliver_sm(1, &mut out).unwrap();
    assert_eq!(out, DELIVER_SM);
}

#[test]
fn deliver_sm_round_trip() {
    let (pdu, _, _) = Pdu::decode(&DELIVER_SM).unwrap();
    let mut out = Vec::new();
    pdu.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out, DELIVER_SM);
}

// ── deliver_sm_resp decode ────────────────────────────────────────────────────

#[test]
fn deliver_sm_resp_decode_header() {
    let (pdu, seq, status) = Pdu::decode(&DELIVER_SM_RESP).unwrap();
    assert!(matches!(pdu, Pdu::DeliverSmResp(_)));
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_ROK);
}

#[test]
fn deliver_sm_resp_decode_body() {
    let resp = DeliverSmResp::decode_body(&DELIVER_SM_RESP[16..]).unwrap();
    assert_eq!(resp.message_id, "");
}

#[test]
fn deliver_sm_resp_empty_body() {
    let resp = DeliverSmResp::decode_body(&[]).unwrap();
    assert_eq!(resp.message_id, "");
}

// ── deliver_sm_resp encode ────────────────────────────────────────────────────

#[test]
fn deliver_sm_resp_encode() {
    let resp = DeliverSmResp {
        message_id: String::new(),
        tlvs: vec![],
    };
    let mut out = Vec::new();
    resp.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out, DELIVER_SM_RESP);
}

#[test]
fn deliver_sm_resp_round_trip() {
    let (pdu, _, _) = Pdu::decode(&DELIVER_SM_RESP).unwrap();
    let mut out = Vec::new();
    pdu.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out, DELIVER_SM_RESP);
}

// ── limits ────────────────────────────────────────────────────────────────────

#[test]
fn deliver_sm_resp_message_id_at_max_len_ok() {
    let resp = DeliverSmResp {
        message_id: "A".repeat(64),
        tlvs: vec![],
    };
    let mut out = Vec::new();
    assert!(resp.encode(1, CommandStatus::ESME_ROK, &mut out).is_ok());
}

#[test]
fn deliver_sm_resp_message_id_over_max_len_errors() {
    let resp = DeliverSmResp {
        message_id: "A".repeat(65),
        tlvs: vec![],
    };
    let mut out = Vec::new();
    assert!(matches!(
        resp.encode(1, CommandStatus::ESME_ROK, &mut out),
        Err(EncodeError::FieldTooLong {
            field: "message_id",
            ..
        })
    ));
}

#[test]
fn deliver_sm_resp_nul_in_message_id_errors() {
    let resp = DeliverSmResp {
        message_id: "foo\0bar".to_owned(),
        tlvs: vec![],
    };
    let mut out = Vec::new();
    assert!(matches!(
        resp.encode(1, CommandStatus::ESME_ROK, &mut out),
        Err(EncodeError::NulInField {
            field: "message_id"
        })
    ));
}

// ── truncation safety ─────────────────────────────────────────────────────────

#[test]
fn truncate_deliver_sm_no_panic() {
    for len in 0..DELIVER_SM.len() {
        let _ = Pdu::decode(&DELIVER_SM[..len]);
    }
}

#[test]
fn truncate_deliver_sm_resp_no_panic() {
    for len in 0..DELIVER_SM_RESP.len() {
        let _ = Pdu::decode(&DELIVER_SM_RESP[..len]);
    }
}

/// `deliver_sm_resp` has no optional parameters before SMPP 5.0: well-formed TLVs are
/// accepted, other trailing bytes are an error.
#[test]
fn deliver_sm_resp_trailing_bytes() {
    let tlv = [
        0x00, // message_id = ""
        0x04, 0x25, // tag    = delivery_failure_reason
        0x00, 0x01, // length = 1
        0x00, // value
    ];
    let resp = DeliverSmResp::decode_body(&tlv).unwrap();
    assert_eq!(resp.tlvs[0].tag, Tlv::DELIVERY_FAILURE_REASON);
    assert_eq!(
        DeliverSmResp::decode_body(&tlv[..5]),
        Err(DecodeError::Tlv { tag: Some(0x0425) })
    );
}

// ── text that is not ASCII ────────────────────────────────────────────────────

// deliver_sm from an alphanumeric sender, "Café" in Latin-1.
// body: 28 bytes  total: 16+28 = 44 = 0x2C
#[rustfmt::skip]
const DELIVER_SM_LATIN1: [u8; 44] = [
    // ── header ──────────────────────────────────────────────────────────────
    0x00, 0x00, 0x00, 0x2C, // command_length  = 44
    0x00, 0x00, 0x00, 0x05, // command_id      = deliver_sm
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    // ── body ────────────────────────────────────────────────────────────────
    0x00,                   // service_type = ""
    0x05,                   // source_addr_ton = 5 (alphanumeric)
    0x00,                   // source_addr_npi = 0
    0x43, 0x61, 0x66, 0xE9, 0x00, // source_addr = "Café", é = 0xE9 in Latin-1
    0x01,                   // dest_addr_ton = 1
    0x01,                   // dest_addr_npi = 1
    0x36, 0x37, 0x38, 0x39, 0x30, 0x00, // destination_addr = "67890"
    0x00,                   // esm_class
    0x00,                   // protocol_id
    0x00,                   // priority_flag
    0x00,                   // schedule_delivery_time = ""
    0x00,                   // validity_period = ""
    0x00,                   // registered_delivery
    0x00,                   // replace_if_present_flag
    0x00,                   // data_coding
    0x00,                   // sm_default_msg_id
    0x02,                   // sm_length = 2
    0x48, 0x69,             // short_message = "Hi"
];

#[test]
fn latin1_sender() {
    let (pdu, _, _) = Pdu::decode(&DELIVER_SM_LATIN1).unwrap();
    let Pdu::DeliverSm(sm) = &pdu else {
        panic!("{pdu:?}")
    };
    assert_eq!(sm.source_addr, "Café");
    assert_eq!(sm.destination_addr, "67890");
    assert_eq!(sm.short_message, b"Hi");

    // Encoded again as UTF-8, and still read the same way.
    let mut out = Vec::new();
    pdu.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out.len(), DELIVER_SM_LATIN1.len() + 1);
    assert_eq!(Pdu::decode(&out).unwrap().0, pdu);
}

#[test]
fn truncate_latin1_sender_always_errors() {
    for len in 0..DELIVER_SM_LATIN1.len() {
        assert!(Pdu::decode(&DELIVER_SM_LATIN1[..len]).is_err(), "{len}");
    }
    let body = &DELIVER_SM_LATIN1[16..];
    for len in 0..body.len() {
        assert!(SubmitSm::decode_body(&body[..len]).is_err(), "{len}");
    }
}

/// No byte makes a C-Octet String unreadable. Valid UTF-8 is read as UTF-8,
/// anything else as Latin-1.
#[test]
fn any_byte_is_accepted_in_a_string() {
    for byte in 1..=u8::MAX {
        let resp = DeliverSmResp::decode_body(&[b'A', byte, 0x00]).unwrap();
        assert_eq!(resp.message_id, format!("A{}", char::from(byte)));
    }
    let utf8 = DeliverSmResp::decode_body(b"Caf\xC3\xA9\0").unwrap();
    assert_eq!(utf8.message_id, "Café");
    // Cut in the middle of a UTF-8 character.
    let cut = DeliverSmResp::decode_body(b"Caf\xC3\0").unwrap();
    assert_eq!(cut.message_id, "CafÃ");
}
