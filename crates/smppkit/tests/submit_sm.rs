//! submit_sm and submit_sm_resp tests on raw wire bytes.

use smppkit::codec::{
    CommandId, CommandStatus, DataCoding, DecodeError, EncodeError, EsmClass, Header,
    RegisteredDelivery, SubmitSm, SubmitSmResp, Tlv,
};

// submit_sm: service_type="", src=TON1/NPI1/"12345", dst=TON1/NPI1/"67890",
//            esm/prot/pri=0, sched="", valid="", regdel/repl/dc/defid=0,
//            sm_length=5, short_message="Hello"
//
// body size: 1+1+1+6+1+1+6+1+1+1+1+1+1+1+1+1+1+5 = 32 bytes
// total PDU:  16 + 32 = 48 = 0x30
#[rustfmt::skip]
const SUBMIT_SM: [u8; 48] = [
    // ── header ──────────────────────────────────────────────────────────────
    0x00, 0x00, 0x00, 0x30, // command_length  = 48
    0x00, 0x00, 0x00, 0x04, // command_id      = submit_sm
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    // ── body ────────────────────────────────────────────────────────────────
    0x00,                   // service_type    = "" (NUL)
    0x01,                   // source_addr_ton = 1
    0x01,                   // source_addr_npi = 1
    0x31, 0x32, 0x33, 0x34, 0x35, 0x00, // source_addr = "12345\0"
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
    0x48, 0x65, 0x6C, 0x6C, 0x6F, // short_message = "Hello"
];

// submit_sm_resp: message_id="1234567890"
// body size: 10 chars + NUL = 11 bytes
// total PDU:  16 + 11 = 27 = 0x1B
#[rustfmt::skip]
const SUBMIT_SM_RESP: [u8; 27] = [
    // ── header ──────────────────────────────────────────────────────────────
    0x00, 0x00, 0x00, 0x1B, // command_length  = 27
    0x80, 0x00, 0x00, 0x04, // command_id      = submit_sm_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    // ── body ────────────────────────────────────────────────────────────────
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x30,
    0x00, // message_id = "1234567890\0"
];

// ── submit_sm ─────────────────────────────────────────────────────────────────

#[test]
fn decodes_submit_sm_header() {
    let hdr = Header::decode(&SUBMIT_SM).unwrap();
    assert_eq!(hdr.command_length, 48);
    assert_eq!(hdr.command_id, CommandId::SubmitSm);
    assert_eq!(hdr.command_status, CommandStatus::ESME_ROK);
    assert_eq!(hdr.sequence_number, 1);
}

#[test]
fn decodes_submit_sm_body() {
    let body = &SUBMIT_SM[16..];
    let pdu = SubmitSm::decode_body(body).unwrap();
    assert_eq!(pdu.service_type, "");
    assert_eq!(pdu.source_addr_ton, 1);
    assert_eq!(pdu.source_addr_npi, 1);
    assert_eq!(pdu.source_addr, "12345");
    assert_eq!(pdu.dest_addr_ton, 1);
    assert_eq!(pdu.dest_addr_npi, 1);
    assert_eq!(pdu.destination_addr, "67890");
    assert_eq!(pdu.esm_class, EsmClass(0));
    assert_eq!(pdu.protocol_id, 0);
    assert_eq!(pdu.priority_flag, 0);
    assert_eq!(pdu.schedule_delivery_time, "");
    assert_eq!(pdu.validity_period, "");
    assert_eq!(pdu.registered_delivery, RegisteredDelivery(0));
    assert_eq!(pdu.replace_if_present_flag, 0);
    assert_eq!(pdu.data_coding, DataCoding(0));
    assert_eq!(pdu.sm_default_msg_id, 0);
    assert_eq!(pdu.short_message, b"Hello");
    assert_eq!(pdu.tlvs, vec![]);
}

#[test]
fn submit_sm_round_trip() {
    let pdu = SubmitSm::decode_body(&SUBMIT_SM[16..]).unwrap();
    let mut out = Vec::new();
    pdu.encode(1, &mut out).unwrap();
    assert_eq!(out.as_slice(), SUBMIT_SM.as_slice());
}

#[test]
fn submit_sm_missing_nul() {
    // body with no NUL at all — service_type field never ends
    assert!(matches!(
        SubmitSm::decode_body(b"no-nul-terminator"),
        Err(DecodeError::MissingNul { field: _ }),
    ));
}

#[test]
fn submit_sm_truncated_body() {
    // only the first byte of the body is present
    assert!(matches!(
        SubmitSm::decode_body(&[]),
        Err(DecodeError::MissingNul { field: _ }),
    ));
}

// ── submit_sm_resp ─────────────────────────────────────────────────────────────

#[test]
fn decodes_submit_sm_resp_header() {
    let hdr = Header::decode(&SUBMIT_SM_RESP).unwrap();
    assert_eq!(hdr.command_length, 27);
    assert_eq!(hdr.command_id, CommandId::SubmitSmResp);
    assert_eq!(hdr.command_status, CommandStatus::ESME_ROK);
    assert_eq!(hdr.sequence_number, 1);
}

#[test]
fn decodes_submit_sm_resp_body() {
    let body = &SUBMIT_SM_RESP[16..];
    let pdu = SubmitSmResp::decode_body(body).unwrap();
    assert_eq!(pdu.message_id, "1234567890");
}

#[test]
fn submit_sm_resp_round_trip() {
    let pdu = SubmitSmResp::decode_body(&SUBMIT_SM_RESP[16..]).unwrap();
    let mut out = Vec::new();
    pdu.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out.as_slice(), SUBMIT_SM_RESP.as_slice());
}

#[test]
fn submit_sm_resp_missing_nul() {
    assert!(matches!(
        SubmitSmResp::decode_body(b"no-nul"),
        Err(DecodeError::MissingNul { field: _ }),
    ));
}

#[test]
fn submit_sm_resp_empty_body() {
    let pdu = SubmitSmResp::decode_body(&[]).unwrap();
    assert_eq!(pdu.message_id, "");
}

#[test]
fn encode_rejects_message_too_long() {
    let pdu = SubmitSm {
        service_type: String::new(),
        source_addr_ton: 0,
        source_addr_npi: 0,
        source_addr: String::new(),
        dest_addr_ton: 0,
        dest_addr_npi: 0,
        destination_addr: String::new(),
        esm_class: EsmClass(0),
        protocol_id: 0,
        priority_flag: 0,
        schedule_delivery_time: String::new(),
        validity_period: String::new(),
        registered_delivery: RegisteredDelivery(0),
        replace_if_present_flag: 0,
        data_coding: DataCoding(0),
        sm_default_msg_id: 0,
        short_message: vec![0u8; 255],
        tlvs: vec![],
    };
    let mut out = Vec::new();
    assert!(matches!(
        pdu.encode(1, &mut out),
        Err(EncodeError::MessageTooLong { actual: 255 }),
    ));
}

/// Several PDUs can share a buffer: one that is invalid must not leave a part of
/// itself after the others.
#[test]
fn encode_error_keeps_the_buffer() {
    let mut out = SUBMIT_SM.to_vec();
    let long = SubmitSm::new("1", "2", vec![0; 255]);
    assert!(long.encode(1, &mut out).is_err());
    assert!(long.encode_deliver_sm(1, &mut out).is_err());
    let resp = SubmitSmResp {
        message_id: "x".repeat(65),
        tlvs: vec![],
    };
    assert!(resp.encode(1, CommandStatus::ESME_ROK, &mut out).is_err());
    assert_eq!(out, SUBMIT_SM);

    // The next one goes after what is already there.
    let valid = SubmitSm::new("1", "2", b"hi");
    valid.encode(1, &mut out).unwrap();
    let mut alone = Vec::new();
    valid.encode(1, &mut alone).unwrap();
    assert_eq!(out, [&SUBMIT_SM[..], &alone].concat());
}

#[test]
fn encode_accepts_message_max_len() {
    let pdu = SubmitSm {
        service_type: String::new(),
        source_addr_ton: 0,
        source_addr_npi: 0,
        source_addr: String::new(),
        dest_addr_ton: 0,
        dest_addr_npi: 0,
        destination_addr: String::new(),
        esm_class: EsmClass(0),
        protocol_id: 0,
        priority_flag: 0,
        schedule_delivery_time: String::new(),
        validity_period: String::new(),
        registered_delivery: RegisteredDelivery(0),
        replace_if_present_flag: 0,
        data_coding: DataCoding(0),
        sm_default_msg_id: 0,
        short_message: vec![0u8; 254],
        tlvs: vec![],
    };
    let mut out = Vec::new();
    assert!(pdu.encode(1, &mut out).is_ok());
}

#[test]
fn truncate_submit_sm_at_every_offset() {
    // For every proper prefix of the submit_sm body, decode_body must return
    // an error — never panic.
    let body = &SUBMIT_SM[16..];
    for len in 0..body.len() {
        let result = SubmitSm::decode_body(&body[..len]);
        assert!(
            result.is_err(),
            "expected error for prefix length {len}, got Ok"
        );
    }
}

// ── TLV integration ───────────────────────────────────────────────────────────

// submit_sm_resp with one TLV: tag=0x001D (additional_status_info_text),
// length=2, value=[0x4F, 0x4B] ("OK")
// body: "msgid\0" + TLV(4 header + 2 value) = 6 + 6 = 12 bytes
// total: 16 + 12 = 28 = 0x1C
#[rustfmt::skip]
const SUBMIT_SM_RESP_WITH_TLV: [u8; 28] = [
    // ── header ──────────────────────────────────────────────────────────────
    0x00, 0x00, 0x00, 0x1C, // command_length  = 28
    0x80, 0x00, 0x00, 0x04, // command_id      = submit_sm_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    // ── body ────────────────────────────────────────────────────────────────
    0x6D, 0x73, 0x67, 0x69, 0x64, 0x00, // message_id = "msgid\0"
    // ── TLV: additional_status_info_text ────────────────────────────────────
    0x00, 0x1D, // tag    = 0x001D
    0x00, 0x02, // length = 2
    0x4F, 0x4B, // value  = "OK"
];

/// Only in SMPP 5.0 (its §4.2.5). Some 3.4 SMSCs send them too.
#[test]
fn submit_sm_resp_keeps_tlvs() {
    let pdu = SubmitSmResp::decode_body(&SUBMIT_SM_RESP_WITH_TLV[16..]).unwrap();
    assert_eq!(pdu.message_id, "msgid");
    assert_eq!(
        pdu.tlvs,
        [Tlv {
            tag: Tlv::ADDITIONAL_STATUS_INFO_TEXT,
            value: b"OK".to_vec(),
        }]
    );
    assert_eq!(pdu.congestion_state(), None);
    let mut out = Vec::new();
    pdu.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out, SUBMIT_SM_RESP_WITH_TLV);
}

/// `submit_sm` does have optional parameters: they are kept.
#[test]
fn submit_sm_tlv_round_trip() {
    let pdu = SubmitSm {
        destination_addr: "33600000000".into(),
        tlvs: vec![Tlv {
            tag: 0x0204, // user_message_reference (§5.3.2.17)
            value: vec![0x00, 0x2A],
        }],
        ..Default::default()
    };
    let mut out = Vec::new();
    pdu.encode(1, &mut out).unwrap();
    assert_eq!(out[out.len() - 6..], [0x02, 0x04, 0x00, 0x02, 0x00, 0x2A]);
    assert_eq!(SubmitSm::decode_body(&out[16..]).unwrap(), pdu);
}

#[test]
fn submit_sm_resp_truncated_tlv_errors() {
    let body = &SUBMIT_SM_RESP_WITH_TLV[16..];
    // Truncate inside the TLV section (after "msgid\0" = 6 bytes in body)
    for len in 7..body.len() {
        let tag = (len >= 8).then_some(0x001D);
        assert_eq!(
            SubmitSmResp::decode_body(&body[..len]),
            Err(DecodeError::Tlv { tag }),
            "expected Tlv error at body length {len}"
        );
    }
}

// ── builder ───────────────────────────────────────────────────────────────────

/// The builder gives the same message as the fields written by hand.
#[test]
fn builder_sets_the_right_fields() {
    let built = SubmitSm::new("12345", "33600000000", b"hello")
        .source_ton_npi(3, 4)
        .dest_ton_npi(1, 2)
        .registered_delivery(1)
        .service_type("CMT")
        .validity_period("000001000000000R")
        .tlv(0x0204, [0x00, 0x01])
        .tlv(0x0424, "x");
    let by_hand = SubmitSm {
        service_type: "CMT".into(),
        source_addr_ton: 3,
        source_addr_npi: 4,
        source_addr: "12345".into(),
        dest_addr_ton: 1,
        dest_addr_npi: 2,
        destination_addr: "33600000000".into(),
        validity_period: "000001000000000R".into(),
        registered_delivery: RegisteredDelivery(1),
        short_message: b"hello".to_vec(),
        tlvs: vec![
            Tlv {
                tag: 0x0204,
                value: vec![0x00, 0x01],
            },
            Tlv {
                tag: 0x0424,
                value: b"x".to_vec(),
            },
        ],
        ..Default::default()
    };
    assert_eq!(built, by_hand);
}

/// `new` leaves everything else at zero or empty, and encodes as is.
#[test]
fn new_message_wire_bytes() {
    let mut out = Vec::new();
    SubmitSm::new("1", "2", b"hi").encode(1, &mut out).unwrap();
    #[rustfmt::skip]
    assert_eq!(out[16..], [
        0x00,             // service_type            = ""
        0x00, 0x00,       // source_addr_ton, npi    = 0
        0x31, 0x00,       // source_addr             = "1"
        0x00, 0x00,       // dest_addr_ton, npi      = 0
        0x32, 0x00,       // destination_addr        = "2"
        0x00,             // esm_class               = 0
        0x00,             // protocol_id             = 0
        0x00,             // priority_flag           = 0
        0x00,             // schedule_delivery_time  = ""
        0x00,             // validity_period         = ""
        0x00,             // registered_delivery     = 0
        0x00,             // replace_if_present_flag = 0
        0x00,             // data_coding             = 0
        0x00,             // sm_default_msg_id       = 0
        0x02,             // sm_length               = 2
        0x68, 0x69,       // short_message           = "hi"
    ]);
}
