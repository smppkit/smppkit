//! Bind request and response tests on raw wire bytes.
//!
//! All three request variants share the same body — one golden fixture covers
//! decode correctness; variant-specific round-trips verify the right
//! command_id is emitted for each.

use smppkit::codec::{
    BindBody, BindResp, CommandId, CommandStatus, DecodeError, EncodeError, Header, Tlv,
};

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
    assert!(matches!(
        BindBody::decode_body(b"no-nul"),
        Err(DecodeError::MissingNul { field: _ }),
    ));
}

// ── bind response ─────────────────────────────────────────────────────────────

#[test]
fn decodes_bind_resp_body() {
    let r = BindResp::decode_body(&BIND_TRANSMITTER_RESP[16..]).unwrap();
    assert_eq!(r.system_id, "SMSC1");
    assert_eq!(r.tlvs, vec![]);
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
    assert!(matches!(
        BindResp::decode_body(b"no-nul"),
        Err(DecodeError::MissingNul { field: _ }),
    ));
}

#[test]
fn encode_rejects_system_id_too_long() {
    let b = BindBody {
        system_id: "a".repeat(16), // 16 chars > max 15
        password: String::new(),
        system_type: String::new(),
        interface_version: 0x34,
        addr_ton: 0,
        addr_npi: 0,
        address_range: String::new(),
    };
    let mut out = Vec::new();
    assert!(matches!(
        b.encode_transmitter(1, &mut out),
        Err(EncodeError::FieldTooLong {
            field: "system_id",
            ..
        }),
    ));
}

#[test]
fn encode_accepts_system_id_max_len() {
    let b = BindBody {
        system_id: "a".repeat(15), // exactly 15 chars — at the limit
        password: String::new(),
        system_type: String::new(),
        interface_version: 0x34,
        addr_ton: 0,
        addr_npi: 0,
        address_range: String::new(),
    };
    let mut out = Vec::new();
    assert!(b.encode_transmitter(1, &mut out).is_ok());
}

#[test]
fn truncate_bind_at_every_offset() {
    // For every proper prefix of the bind_transmitter body, decode_body must
    // return an error — never panic.
    let body = &BIND_TRANSMITTER[16..];
    for len in 0..body.len() {
        let result = BindBody::decode_body(&body[..len]);
        assert!(
            result.is_err(),
            "expected error for prefix length {len}, got Ok"
        );
    }
}

/// Bind requests have no optional parameters: well-formed TLVs are ignored
/// (§3.3), other trailing bytes are an error.
#[test]
fn bind_request_trailing_bytes() {
    let mut body = BIND_TRANSMITTER[16..].to_vec();
    let expected = BindBody::decode_body(&body).unwrap();

    body.extend_from_slice(&[
        0x02, 0x10, // tag    = sc_interface_version
        0x00, 0x01, // length = 1
        0x34, // value
    ]);
    assert_eq!(BindBody::decode_body(&body), Ok(expected));

    body.pop();
    assert_eq!(
        BindBody::decode_body(&body),
        Err(DecodeError::Tlv { tag: Some(0x0210) })
    );
}

/// Bind responses do have one: it is kept.
#[test]
fn bind_resp_tlv_round_trip() {
    let resp = BindResp {
        system_id: "SMSC1".into(),
        tlvs: vec![Tlv {
            tag: 0x0210, // sc_interface_version (§5.3.2.25)
            value: vec![0x34],
        }],
    };
    let mut out = Vec::new();
    resp.encode_transceiver_resp(1, CommandStatus::ESME_ROK, &mut out)
        .unwrap();
    assert_eq!(out[22..], [0x02, 0x10, 0x00, 0x01, 0x34]);
    assert_eq!(BindResp::decode_body(&out[16..]), Ok(resp));
}
