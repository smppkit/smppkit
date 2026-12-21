//! Wire-level tests for header-only PDUs: `unbind` (§4.2), `generic_nack` (§4.3),
//! `enquire_link` (§4.11).
//!
//! Per SMPP 3.4, these PDUs consist of the 16-byte header only — no body, no TLVs.

use smppkit::codec::{CommandStatus, HEADER_LEN, HeaderOnlyBody, Pdu};

// ── wire fixtures ─────────────────────────────────────────────────────────────

// unbind (§4.2.1) — header only
#[rustfmt::skip]
const UNBIND: [u8; 16] = [
    0x00, 0x00, 0x00, 0x10, // command_length  = 16
    0x00, 0x00, 0x00, 0x06, // command_id      = unbind
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

// unbind_resp (§4.2.2) — header only
#[rustfmt::skip]
const UNBIND_RESP: [u8; 16] = [
    0x00, 0x00, 0x00, 0x10, // command_length  = 16
    0x80, 0x00, 0x00, 0x06, // command_id      = unbind_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

// generic_nack (§4.3) — header only, non-zero command_status
#[rustfmt::skip]
const GENERIC_NACK: [u8; 16] = [
    0x00, 0x00, 0x00, 0x10, // command_length  = 16
    0x80, 0x00, 0x00, 0x00, // command_id      = generic_nack
    0x00, 0x00, 0x00, 0x03, // command_status  = ESME_RINVCMDID
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

// enquire_link (§4.11.1) — header only
#[rustfmt::skip]
const ENQUIRE_LINK: [u8; 16] = [
    0x00, 0x00, 0x00, 0x10, // command_length  = 16
    0x00, 0x00, 0x00, 0x15, // command_id      = enquire_link
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

// enquire_link_resp (§4.11.2) — header only
#[rustfmt::skip]
const ENQUIRE_LINK_RESP: [u8; 16] = [
    0x00, 0x00, 0x00, 0x10, // command_length  = 16
    0x80, 0x00, 0x00, 0x15, // command_id      = enquire_link_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

// ── encode produces exactly 16 bytes ─────────────────────────────────────────

#[test]
fn unbind_encodes_to_16_bytes() {
    let mut out = Vec::new();
    HeaderOnlyBody.encode_unbind(1, &mut out).unwrap();
    assert_eq!(out.len(), HEADER_LEN);
    assert_eq!(out, UNBIND);
}

#[test]
fn unbind_resp_encodes_to_16_bytes() {
    let mut out = Vec::new();
    HeaderOnlyBody
        .encode_unbind_resp(1, CommandStatus::ESME_ROK, &mut out)
        .unwrap();
    assert_eq!(out.len(), HEADER_LEN);
    assert_eq!(out, UNBIND_RESP);
}

#[test]
fn generic_nack_encodes_to_16_bytes() {
    let mut out = Vec::new();
    HeaderOnlyBody
        .encode_generic_nack(1, CommandStatus::ESME_RINVCMDID, &mut out)
        .unwrap();
    assert_eq!(out.len(), HEADER_LEN);
    assert_eq!(out, GENERIC_NACK);
}

#[test]
fn enquire_link_encodes_to_16_bytes() {
    let mut out = Vec::new();
    HeaderOnlyBody.encode_enquire_link(1, &mut out).unwrap();
    assert_eq!(out.len(), HEADER_LEN);
    assert_eq!(out, ENQUIRE_LINK);
}

#[test]
fn enquire_link_resp_encodes_to_16_bytes() {
    let mut out = Vec::new();
    HeaderOnlyBody
        .encode_enquire_link_resp(1, CommandStatus::ESME_ROK, &mut out)
        .unwrap();
    assert_eq!(out.len(), HEADER_LEN);
    assert_eq!(out, ENQUIRE_LINK_RESP);
}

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

// ── extra bytes in body are silently ignored ──────────────────────────────────

#[test]
fn extra_body_bytes_ignored_on_decode() {
    // Build an enquire_link with 4 spurious bytes appended (non-conforming peer).
    let mut wire = ENQUIRE_LINK.to_vec();
    // Adjust command_length to include the extra bytes.
    let new_len = (wire.len() as u32) + 4;
    wire[0..4].copy_from_slice(&new_len.to_be_bytes());
    wire.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

    let (pdu, seq, status) = Pdu::decode(&wire).unwrap();
    assert!(matches!(pdu, Pdu::EnquireLink(_)));
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_ROK);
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

// ── HeaderOnlyBody::decode_body unit tests ────────────────────────────────────

#[test]
fn decode_body_empty() {
    assert_eq!(HeaderOnlyBody::decode_body(&[]).unwrap(), HeaderOnlyBody);
}

#[test]
fn decode_body_ignores_extra_bytes() {
    // Any non-empty body is silently discarded.
    assert_eq!(
        HeaderOnlyBody::decode_body(&[0x00, 0x01, 0x00, 0x01, 0xFF]).unwrap(),
        HeaderOnlyBody
    );
}
