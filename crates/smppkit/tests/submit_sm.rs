//! submit_sm and submit_sm_resp tests on raw wire bytes.

use smppkit::codec::{
    CommandId, CommandStatus, DecodeError, EncodeError, Header, SubmitSm, SubmitSmResp, Tlv,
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
    assert_eq!(pdu.esm_class, 0);
    assert_eq!(pdu.protocol_id, 0);
    assert_eq!(pdu.priority_flag, 0);
    assert_eq!(pdu.schedule_delivery_time, "");
    assert_eq!(pdu.validity_period, "");
    assert_eq!(pdu.registered_delivery, 0);
    assert_eq!(pdu.replace_if_present_flag, 0);
    assert_eq!(pdu.data_coding, 0);
    assert_eq!(pdu.sm_default_msg_id, 0);
    assert_eq!(pdu.short_message, b"Hello");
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
    assert_eq!(
        SubmitSm::decode_body(b"no-nul-terminator"),
        Err(DecodeError::MissingNul),
    );
}

#[test]
fn submit_sm_truncated_body() {
    // only the first byte of the body is present
    assert!(matches!(
        SubmitSm::decode_body(&[]),
        Err(DecodeError::MissingNul),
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
    assert_eq!(
        SubmitSmResp::decode_body(b"no-nul"),
        Err(DecodeError::MissingNul),
    );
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

#[test]
fn decodes_submit_sm_resp_with_tlv() {
    let pdu = SubmitSmResp::decode_body(&SUBMIT_SM_RESP_WITH_TLV[16..]).unwrap();
    assert_eq!(pdu.message_id, "msgid");
    assert_eq!(
        pdu.tlvs,
        vec![Tlv {
            tag: 0x001D,
            value: vec![0x4F, 0x4B]
        }]
    );
}

#[test]
fn submit_sm_resp_tlv_round_trip() {
    let pdu = SubmitSmResp::decode_body(&SUBMIT_SM_RESP_WITH_TLV[16..]).unwrap();
    let mut out = Vec::new();
    pdu.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out.as_slice(), SUBMIT_SM_RESP_WITH_TLV.as_slice());
}

#[test]
fn submit_sm_resp_truncated_tlv_errors() {
    let body = &SUBMIT_SM_RESP_WITH_TLV[16..];
    // Truncate inside the TLV section (after "msgid\0" = 6 bytes in body)
    for len in 7..body.len() {
        assert_eq!(
            SubmitSmResp::decode_body(&body[..len]),
            Err(DecodeError::Tlv),
            "expected Tlv error at body length {len}"
        );
    }
}

#[test]
fn submit_sm_message_too_long_errors() {
    let mut pdu = SubmitSm::decode_body(&SUBMIT_SM[16..]).unwrap();
    pdu.short_message = vec![0u8; 255];
    let mut out = Vec::new();
    assert_eq!(
        pdu.encode(1, &mut out),
        Err(EncodeError::MessageTooLong { actual: 255 })
    );
}

#[test]
fn submit_sm_message_at_max_length_ok() {
    let mut pdu = SubmitSm::decode_body(&SUBMIT_SM[16..]).unwrap();
    pdu.short_message = vec![0u8; 254];
    let mut out = Vec::new();
    pdu.encode(1, &mut out).unwrap();
}
