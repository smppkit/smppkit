//! Wire-level tests for header-only PDUs: `unbind` (§4.2), `generic_nack` (§4.3),
//! `enquire_link` (§4.11).

use smppkit::codec::{CommandStatus, HeaderOnlyBody, Pdu};

// ── wire fixtures ─────────────────────────────────────────────────────────────

// unbind (§4.2.1) — no body
#[rustfmt::skip]
const UNBIND: [u8; 16] = [
    0x00, 0x00, 0x00, 0x10, // command_length  = 16
    0x00, 0x00, 0x00, 0x06, // command_id      = unbind
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

// unbind_resp (§4.2.2) — no body
#[rustfmt::skip]
const UNBIND_RESP: [u8; 16] = [
    0x00, 0x00, 0x00, 0x10, // command_length  = 16
    0x80, 0x00, 0x00, 0x06, // command_id      = unbind_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

// generic_nack (§4.3) — no body, non-zero command_status
#[rustfmt::skip]
const GENERIC_NACK: [u8; 16] = [
    0x00, 0x00, 0x00, 0x10, // command_length  = 16
    0x80, 0x00, 0x00, 0x00, // command_id      = generic_nack
    0x00, 0x00, 0x00, 0x03, // command_status  = ESME_RINVCMDID
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

// enquire_link (§4.11.1) — no body
#[rustfmt::skip]
const ENQUIRE_LINK: [u8; 16] = [
    0x00, 0x00, 0x00, 0x10, // command_length  = 16
    0x00, 0x00, 0x00, 0x15, // command_id      = enquire_link
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

// enquire_link_resp (§4.11.2) — no body
#[rustfmt::skip]
const ENQUIRE_LINK_RESP: [u8; 16] = [
    0x00, 0x00, 0x00, 0x10, // command_length  = 16
    0x80, 0x00, 0x00, 0x15, // command_id      = enquire_link_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

// ── decode tests ──────────────────────────────────────────────────────────────

#[test]
fn unbind_decode() {
    let (pdu, seq, status) = Pdu::decode(&UNBIND).unwrap();
    assert!(matches!(pdu, Pdu::Unbind(_)));
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_ROK);
}

#[test]
fn unbind_resp_decode() {
    let (pdu, seq, status) = Pdu::decode(&UNBIND_RESP).unwrap();
    assert!(matches!(pdu, Pdu::UnbindResp(_)));
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_ROK);
}

#[test]
fn generic_nack_decode() {
    let (pdu, seq, status) = Pdu::decode(&GENERIC_NACK).unwrap();
    assert!(matches!(pdu, Pdu::GenericNack(_)));
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_RINVCMDID);
}

#[test]
fn enquire_link_decode() {
    let (pdu, seq, status) = Pdu::decode(&ENQUIRE_LINK).unwrap();
    assert!(matches!(pdu, Pdu::EnquireLink(_)));
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_ROK);
}

#[test]
fn enquire_link_resp_decode() {
    let (pdu, seq, status) = Pdu::decode(&ENQUIRE_LINK_RESP).unwrap();
    assert!(matches!(pdu, Pdu::EnquireLinkResp(_)));
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_ROK);
}

// ── encode tests ──────────────────────────────────────────────────────────────

#[test]
fn unbind_encode() {
    let body = HeaderOnlyBody::default();
    let mut out = Vec::new();
    body.encode_unbind(1, &mut out).unwrap();
    assert_eq!(out, UNBIND);
}

#[test]
fn unbind_resp_encode() {
    let body = HeaderOnlyBody::default();
    let mut out = Vec::new();
    body.encode_unbind_resp(1, CommandStatus::ESME_ROK, &mut out)
        .unwrap();
    assert_eq!(out, UNBIND_RESP);
}

#[test]
fn generic_nack_encode() {
    let body = HeaderOnlyBody::default();
    let mut out = Vec::new();
    body.encode_generic_nack(1, CommandStatus::ESME_RINVCMDID, &mut out)
        .unwrap();
    assert_eq!(out, GENERIC_NACK);
}

#[test]
fn enquire_link_encode() {
    let body = HeaderOnlyBody::default();
    let mut out = Vec::new();
    body.encode_enquire_link(1, &mut out).unwrap();
    assert_eq!(out, ENQUIRE_LINK);
}

#[test]
fn enquire_link_resp_encode() {
    let body = HeaderOnlyBody::default();
    let mut out = Vec::new();
    body.encode_enquire_link_resp(1, CommandStatus::ESME_ROK, &mut out)
        .unwrap();
    assert_eq!(out, ENQUIRE_LINK_RESP);
}

// ── round-trip tests ──────────────────────────────────────────────────────────

#[test]
fn unbind_round_trip() {
    let (pdu, _, _) = Pdu::decode(&UNBIND).unwrap();
    let mut out = Vec::new();
    pdu.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out, UNBIND);
}

#[test]
fn unbind_resp_round_trip() {
    let (pdu, _, _) = Pdu::decode(&UNBIND_RESP).unwrap();
    let mut out = Vec::new();
    pdu.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out, UNBIND_RESP);
}

#[test]
fn generic_nack_round_trip() {
    let (pdu, _, status) = Pdu::decode(&GENERIC_NACK).unwrap();
    let mut out = Vec::new();
    pdu.encode(1, status, &mut out).unwrap();
    assert_eq!(out, GENERIC_NACK);
}

#[test]
fn enquire_link_round_trip() {
    let (pdu, _, _) = Pdu::decode(&ENQUIRE_LINK).unwrap();
    let mut out = Vec::new();
    pdu.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out, ENQUIRE_LINK);
}

#[test]
fn enquire_link_resp_round_trip() {
    let (pdu, _, _) = Pdu::decode(&ENQUIRE_LINK_RESP).unwrap();
    let mut out = Vec::new();
    pdu.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out, ENQUIRE_LINK_RESP);
}

// ── truncation safety ─────────────────────────────────────────────────────────

#[test]
fn truncate_every_offset_no_panic() {
    for fixture in [
        UNBIND.as_slice(),
        UNBIND_RESP.as_slice(),
        GENERIC_NACK.as_slice(),
        ENQUIRE_LINK.as_slice(),
        ENQUIRE_LINK_RESP.as_slice(),
    ] {
        for len in 0..fixture.len() {
            let _ = Pdu::decode(&fixture[..len]);
        }
    }
}

// ── round-trip with TLV ───────────────────────────────────────────────────────

// enquire_link_resp with one TLV: tag=0x0001, length=1, value=[0x42]
// body: 5 bytes  total: 16+5 = 21 = 0x15
#[rustfmt::skip]
const ENQUIRE_LINK_RESP_WITH_TLV: [u8; 21] = [
    0x00, 0x00, 0x00, 0x15, // command_length  = 21
    0x80, 0x00, 0x00, 0x15, // command_id      = enquire_link_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x00, 0x01,             // TLV tag         = 0x0001
    0x00, 0x01,             // TLV length      = 1
    0x42,                   // TLV value       = [0x42]
];

#[test]
fn enquire_link_resp_round_trip_with_tlv() {
    let (pdu, _, _) = Pdu::decode(&ENQUIRE_LINK_RESP_WITH_TLV).unwrap();
    let Pdu::EnquireLinkResp(ref body) = pdu else {
        panic!("expected EnquireLinkResp");
    };
    assert_eq!(body.tlvs.len(), 1);
    assert_eq!(body.tlvs[0].tag, 0x0001);
    assert_eq!(body.tlvs[0].value, vec![0x42]);
    let mut out = Vec::new();
    pdu.encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out, ENQUIRE_LINK_RESP_WITH_TLV);
}

// ── body-decode unit tests ────────────────────────────────────────────────────

#[test]
fn decode_body_empty() {
    let body = HeaderOnlyBody::decode_body(&[]).unwrap();
    assert_eq!(body, HeaderOnlyBody::default());
}

#[test]
fn decode_body_with_tlv() {
    // tag=0x0001, length=1, value=[0xFF]
    let wire = [0x00, 0x01, 0x00, 0x01, 0xFF];
    let body = HeaderOnlyBody::decode_body(&wire).unwrap();
    assert_eq!(body.tlvs.len(), 1);
    assert_eq!(body.tlvs[0].tag, 0x0001);
    assert_eq!(body.tlvs[0].value, vec![0xFF]);
}

#[test]
fn decode_body_truncated_tlv_errors() {
    // 3 bytes — not enough for a full TLV header (needs 4)
    assert!(HeaderOnlyBody::decode_body(&[0x00, 0x01, 0x00]).is_err());
}
