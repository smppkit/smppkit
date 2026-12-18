//! Bind request and response tests on raw wire bytes.
//!
//! All three request variants share the same body — one golden fixture covers
//! decode correctness; variant-specific round-trips verify the right
//! command_id is emitted for each.

use smppkit::codec::{BindBody, BindResp, CommandId, CommandStatus, DecodeError, Header};

// bind_transmitter: system_id="ESME1", password="secret", system_type="",
//                   interface_version=0x34, addr_ton=0, addr_npi=0,
//                   address_range=""
//
// body: 6+7+1+1+1+1+1 = 18 bytes   total: 16+18 = 34 = 0x22
#[rustfmt::skip]
const BIND_TRANSMITTER: [u8; 34] = [
    // ── header ──────────────────────────────────────────────────────────────
    0x00, 0x00, 0x00, 0x22, // command_length  = 34
    0x00, 0x00, 0x00, 0x02, // command_id      = bind_transmitter
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    // ── body ────────────────────────────────────────────────────────────────
    0x45, 0x53, 0x4D, 0x45, 0x31, 0x00, // system_id        = "ESME1\0"
    0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x00, // password   = "secret\0"
    0x00,                   // system_type      = "" (NUL)
    0x34,                   // interface_version = 0x34
    0x00,                   // addr_ton         = 0
    0x00,                   // addr_npi         = 0
    0x00,                   // address_range    = "" (NUL)
];

// bind_receiver: same body, different command_id  total: 34 = 0x22
#[rustfmt::skip]
const BIND_RECEIVER: [u8; 34] = [
    0x00, 0x00, 0x00, 0x22, // command_length  = 34
    0x00, 0x00, 0x00, 0x01, // command_id      = bind_receiver
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x45, 0x53, 0x4D, 0x45, 0x31, 0x00,
    0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x00,
    0x00, 0x34, 0x00, 0x00, 0x00,
];

// bind_transceiver: same body, different command_id  total: 34 = 0x22
#[rustfmt::skip]
const BIND_TRANSCEIVER: [u8; 34] = [
    0x00, 0x00, 0x00, 0x22, // command_length  = 34
    0x00, 0x00, 0x00, 0x09, // command_id      = bind_transceiver
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x45, 0x53, 0x4D, 0x45, 0x31, 0x00,
    0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x00,
    0x00, 0x34, 0x00, 0x00, 0x00,
];

// bind_transmitter_resp: system_id="SMSC1"
// body: 6 bytes   total: 16+6 = 22 = 0x16
#[rustfmt::skip]
const BIND_TRANSMITTER_RESP: [u8; 22] = [
    // ── header ──────────────────────────────────────────────────────────────
    0x00, 0x00, 0x00, 0x16, // command_length  = 22
    0x80, 0x00, 0x00, 0x02, // command_id      = bind_transmitter_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    // ── body ────────────────────────────────────────────────────────────────
    0x53, 0x4D, 0x53, 0x43, 0x31, 0x00, // system_id = "SMSC1\0"
];

// bind_receiver_resp
#[rustfmt::skip]
const BIND_RECEIVER_RESP: [u8; 22] = [
    0x00, 0x00, 0x00, 0x16, // command_length  = 22
    0x80, 0x00, 0x00, 0x01, // command_id      = bind_receiver_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x53, 0x4D, 0x53, 0x43, 0x31, 0x00,
];

// bind_transceiver_resp
#[rustfmt::skip]
const BIND_TRANSCEIVER_RESP: [u8; 22] = [
    0x00, 0x00, 0x00, 0x16, // command_length  = 22
    0x80, 0x00, 0x00, 0x09, // command_id      = bind_transceiver_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x53, 0x4D, 0x53, 0x43, 0x31, 0x00,
];

// ── bind request ─────────────────────────────────────────────────────────────

#[test]
fn decodes_bind_transmitter_header() {
    let hdr = Header::decode(&BIND_TRANSMITTER).unwrap();
    assert_eq!(hdr.command_id, CommandId::BindTransmitter);
    assert_eq!(hdr.command_length, 34);
    assert_eq!(hdr.command_status, CommandStatus::ESME_ROK);
    assert_eq!(hdr.sequence_number, 1);
}

#[test]
fn decodes_bind_body() {
    let b = BindBody::decode_body(&BIND_TRANSMITTER[16..]).unwrap();
    assert_eq!(b.system_id, "ESME1");
    assert_eq!(b.password, "secret");
    assert_eq!(b.system_type, "");
    assert_eq!(b.interface_version, 0x34);
    assert_eq!(b.addr_ton, 0);
    assert_eq!(b.addr_npi, 0);
    assert_eq!(b.address_range, "");
}

#[test]
fn bind_transmitter_round_trip() {
    let b = BindBody::decode_body(&BIND_TRANSMITTER[16..]).unwrap();
    let mut out = Vec::new();
    b.encode_transmitter(1, &mut out).unwrap();
    assert_eq!(out.as_slice(), BIND_TRANSMITTER.as_slice());
}

#[test]
fn bind_receiver_round_trip() {
    let b = BindBody::decode_body(&BIND_RECEIVER[16..]).unwrap();
    let mut out = Vec::new();
    b.encode_receiver(1, &mut out).unwrap();
    assert_eq!(out.as_slice(), BIND_RECEIVER.as_slice());
}

#[test]
fn bind_transceiver_round_trip() {
    let b = BindBody::decode_body(&BIND_TRANSCEIVER[16..]).unwrap();
    let mut out = Vec::new();
    b.encode_transceiver(1, &mut out).unwrap();
    assert_eq!(out.as_slice(), BIND_TRANSCEIVER.as_slice());
}

#[test]
fn bind_body_missing_nul() {
    assert_eq!(
        BindBody::decode_body(b"no-nul"),
        Err(DecodeError::MissingNul),
    );
}

// ── bind response ─────────────────────────────────────────────────────────────

#[test]
fn decodes_bind_resp_body() {
    let r = BindResp::decode_body(&BIND_TRANSMITTER_RESP[16..]).unwrap();
    assert_eq!(r.system_id, "SMSC1");
}

#[test]
fn bind_transmitter_resp_round_trip() {
    let r = BindResp::decode_body(&BIND_TRANSMITTER_RESP[16..]).unwrap();
    let mut out = Vec::new();
    r.encode_transmitter_resp(1, CommandStatus::ESME_ROK, &mut out)
        .unwrap();
    assert_eq!(out.as_slice(), BIND_TRANSMITTER_RESP.as_slice());
}

#[test]
fn bind_receiver_resp_round_trip() {
    let r = BindResp::decode_body(&BIND_RECEIVER_RESP[16..]).unwrap();
    let mut out = Vec::new();
    r.encode_receiver_resp(1, CommandStatus::ESME_ROK, &mut out)
        .unwrap();
    assert_eq!(out.as_slice(), BIND_RECEIVER_RESP.as_slice());
}

#[test]
fn bind_transceiver_resp_round_trip() {
    let r = BindResp::decode_body(&BIND_TRANSCEIVER_RESP[16..]).unwrap();
    let mut out = Vec::new();
    r.encode_transceiver_resp(1, CommandStatus::ESME_ROK, &mut out)
        .unwrap();
    assert_eq!(out.as_slice(), BIND_TRANSCEIVER_RESP.as_slice());
}

#[test]
fn bind_resp_missing_nul() {
    assert_eq!(
        BindResp::decode_body(b"no-nul"),
        Err(DecodeError::MissingNul),
    );
}
