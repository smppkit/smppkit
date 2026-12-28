//! `Pdu::decode` and `Pdu::encode` round-trip tests.

use smppkit::codec::{
    AlertNotification, BindResp, CommandId, CommandStatus, DataSm, DataSmResp, DecodeError,
    Destination, EncodeError, HEADER_LEN, Header, MAX_PDU_LEN, Pdu, SubmitMulti, SubmitSm, Tlv,
};

// ── fixtures ─────────────────────────────────────────────────────────────────

// bind_transmitter: system_id="ESME1", password="secret", system_type="",
//                   interface_version=0x34, addr_ton=0, addr_npi=0,
//                   address_range=""
// body: 18 bytes  total: 16+18 = 34 = 0x22
#[rustfmt::skip]
const BIND_TX: [u8; 34] = [
    0x00, 0x00, 0x00, 0x22, // command_length  = 34
    0x00, 0x00, 0x00, 0x02, // command_id      = bind_transmitter
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x45, 0x53, 0x4D, 0x45, 0x31, 0x00, // system_id        = "ESME1\0"
    0x73, 0x65, 0x63, 0x72, 0x65, 0x74, 0x00, // password   = "secret\0"
    0x00,                   // system_type      = "" (NUL)
    0x34,                   // interface_version = 0x34
    0x00,                   // addr_ton         = 0
    0x00,                   // addr_npi         = 0
    0x00,                   // address_range    = "" (NUL)
];

// bind_transmitter_resp: system_id="SMSC1"
// body: 6 bytes  total: 16+6 = 22 = 0x16
#[rustfmt::skip]
const BIND_TX_RESP: [u8; 22] = [
    0x00, 0x00, 0x00, 0x16, // command_length  = 22
    0x80, 0x00, 0x00, 0x02, // command_id      = bind_transmitter_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x53, 0x4D, 0x53, 0x43, 0x31, 0x00, // system_id = "SMSC1\0"
];

// submit_sm: service_type="", src=TON1/NPI1/"12345", dst=TON1/NPI1/"67890",
//            all flags zero, sm_length=5, short_message="Hello"
// body: 32 bytes  total: 16+32 = 48 = 0x30
#[rustfmt::skip]
const SUBMIT_SM: [u8; 48] = [
    0x00, 0x00, 0x00, 0x30, // command_length  = 48
    0x00, 0x00, 0x00, 0x04, // command_id      = submit_sm
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x00,                   // service_type    = "" (NUL)
    0x01,                   // source_addr_ton = 1
    0x01,                   // source_addr_npi = 1
    0x31, 0x32, 0x33, 0x34, 0x35, 0x00, // source_addr     = "12345\0"
    0x01,                   // dest_addr_ton   = 1
    0x01,                   // dest_addr_npi   = 1
    0x36, 0x37, 0x38, 0x39, 0x30, 0x00, // destination_addr = "67890\0"
    0x00, 0x00, 0x00,       // esm_class, protocol_id, priority_flag
    0x00,                   // schedule_delivery_time = "" (NUL)
    0x00,                   // validity_period = "" (NUL)
    0x00, 0x00, 0x00, 0x00, // registered_delivery, replace, data_coding, sm_default_msg_id
    0x05,                   // sm_length       = 5
    0x48, 0x65, 0x6C, 0x6C, 0x6F, // short_message = "Hello"
];

// A PDU with an unknown command_id (0x0000_00FF) and a 4-byte body.
// total: 16+4 = 20 = 0x14
#[rustfmt::skip]
const UNKNOWN: [u8; 20] = [
    0x00, 0x00, 0x00, 0x14, // command_length  = 20
    0x00, 0x00, 0x00, 0xFF, // command_id      = 0xFF (unknown)
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x05, // sequence_number = 5
    0xDE, 0xAD, 0xBE, 0xEF, // body            = 4 bytes
];

// ── decode ────────────────────────────────────────────────────────────────────

#[test]
fn decode_bind_transmitter() {
    let (pdu, seq, status) = Pdu::decode(&BIND_TX).unwrap();
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_ROK);
    let Pdu::BindTransmitter(b) = pdu else {
        panic!("wrong variant");
    };
    assert_eq!(b.system_id, "ESME1");
    assert_eq!(b.password, "secret");
    assert_eq!(b.interface_version, 0x34);
}

#[test]
fn decode_bind_transmitter_resp() {
    let (pdu, seq, status) = Pdu::decode(&BIND_TX_RESP).unwrap();
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_ROK);
    let Pdu::BindTransmitterResp(r) = pdu else {
        panic!("wrong variant");
    };
    assert_eq!(r.system_id, "SMSC1");
}

#[test]
fn decode_submit_sm() {
    let (pdu, seq, status) = Pdu::decode(&SUBMIT_SM).unwrap();
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_ROK);
    let Pdu::SubmitSm(p) = pdu else {
        panic!("wrong variant");
    };
    assert_eq!(p.short_message, b"Hello");
}

#[test]
fn decode_unknown_command_id() {
    let (pdu, seq, _) = Pdu::decode(&UNKNOWN).unwrap();
    assert_eq!(seq, 5);
    let Pdu::Unknown { header, body } = pdu else {
        panic!("wrong variant");
    };
    assert_eq!(header.command_id, CommandId::Other(0xFF));
    assert_eq!(body, [0xDE, 0xAD, 0xBE, 0xEF]);
}

#[test]
fn decode_ignores_bytes_beyond_command_length() {
    let mut buf = BIND_TX.to_vec();
    buf.extend_from_slice(&[0xFF; 16]); // extra bytes from a second PDU
    let (pdu, seq, _) = Pdu::decode(&buf).unwrap();
    assert_eq!(seq, 1);
    assert!(matches!(pdu, Pdu::BindTransmitter(_)));
}

// ── encode round-trips ────────────────────────────────────────────────────────

#[test]
fn bind_transmitter_round_trip() {
    let (pdu, seq, _) = Pdu::decode(&BIND_TX).unwrap();
    let mut out = Vec::new();
    pdu.encode(seq, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out, BIND_TX);
}

#[test]
fn bind_transmitter_resp_round_trip() {
    let (pdu, seq, _) = Pdu::decode(&BIND_TX_RESP).unwrap();
    let mut out = Vec::new();
    pdu.encode(seq, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out, BIND_TX_RESP);
}

#[test]
fn submit_sm_round_trip() {
    let (pdu, seq, _) = Pdu::decode(&SUBMIT_SM).unwrap();
    let mut out = Vec::new();
    pdu.encode(seq, CommandStatus::ESME_ROK, &mut out).unwrap();
    assert_eq!(out, SUBMIT_SM);
}

#[test]
fn unknown_round_trip() {
    let (pdu, seq, status) = Pdu::decode(&UNKNOWN).unwrap();
    let mut out = Vec::new();
    pdu.encode(seq, status, &mut out).unwrap();
    assert_eq!(out, UNKNOWN);
}

// ── truncation ────────────────────────────────────────────────────────────────

#[test]
fn truncated_header_is_incomplete() {
    // Any prefix shorter than 16 bytes: Incomplete { needed: 16 }.
    for len in 0..16 {
        assert_eq!(
            Pdu::decode(&BIND_TX[..len]),
            Err(DecodeError::Incomplete { needed: 16 }),
            "expected Incomplete{{needed:16}} at len={len}"
        );
    }
}

#[test]
fn truncated_body_is_incomplete() {
    // Any prefix with the header but incomplete body: Incomplete { needed: 34 }.
    for len in 16..BIND_TX.len() {
        assert_eq!(
            Pdu::decode(&BIND_TX[..len]),
            Err(DecodeError::Incomplete { needed: 34 }),
            "expected Incomplete{{needed:34}} at len={len}"
        );
    }
}

#[test]
fn truncate_every_offset_no_panic() {
    for len in 0..SUBMIT_SM.len() {
        let _ = Pdu::decode(&SUBMIT_SM[..len]);
    }
}

// ── Unknown body size limits ──────────────────────────────────────────────────

fn unknown_pdu(body_len: usize) -> Pdu {
    Pdu::Unknown {
        header: Header {
            command_length: 0,
            command_id: CommandId::Other(0xFF),
            command_status: CommandStatus::ESME_ROK,
            sequence_number: 1,
        },
        body: vec![0u8; body_len],
    }
}

#[test]
fn unknown_body_at_max_encodes_ok() {
    let max_body = (MAX_PDU_LEN as usize) - HEADER_LEN;
    let mut out = Vec::new();
    assert!(
        unknown_pdu(max_body)
            .encode(1, CommandStatus::ESME_ROK, &mut out)
            .is_ok()
    );
}

#[test]
fn unknown_body_over_max_errors() {
    let over_body = (MAX_PDU_LEN as usize) - HEADER_LEN + 1;
    let mut out = Vec::new();
    assert_eq!(
        unknown_pdu(over_body).encode(1, CommandStatus::ESME_ROK, &mut out),
        Err(EncodeError::PduTooLong {
            max: MAX_PDU_LEN,
            actual: MAX_PDU_LEN as usize + 1
        }),
    );
}

/// Every PDU that carries TLVs has the same limit when encoded and decoded.
#[test]
fn pdus_with_tlvs_respect_the_max_length() {
    let max = MAX_PDU_LEN as usize;
    let tlvs = |n| {
        vec![Tlv {
            tag: Tlv::MESSAGE_PAYLOAD,
            value: vec![0; n],
        }]
    };
    let sm = |n| SubmitSm {
        tlvs: tlvs(n),
        ..SubmitSm::new("12345", "33600000000", "")
    };
    let resp = |n| BindResp {
        system_id: "smsc".into(),
        tlvs: tlvs(n),
    };
    let pdus: [&dyn Fn(usize) -> Pdu; 9] = [
        &|n| Pdu::SubmitSm(sm(n)),
        &|n| Pdu::DeliverSm(sm(n)),
        &|n| Pdu::BindTransmitterResp(resp(n)),
        &|n| Pdu::BindReceiverResp(resp(n)),
        &|n| Pdu::BindTransceiverResp(resp(n)),
        &|n| {
            Pdu::DataSm(DataSm {
                tlvs: tlvs(n),
                ..Default::default()
            })
        },
        &|n| {
            Pdu::DataSmResp(DataSmResp {
                message_id: "1".into(),
                tlvs: tlvs(n),
            })
        },
        &|n| {
            Pdu::SubmitMulti(SubmitMulti {
                destinations: vec![Destination::DistributionList("staff".into())],
                tlvs: tlvs(n),
                ..Default::default()
            })
        },
        &|n| {
            Pdu::AlertNotification(AlertNotification {
                tlvs: tlvs(n),
                ..Default::default()
            })
        },
    ];
    for pdu in pdus {
        let mut out = Vec::new();
        pdu(0).encode(1, CommandStatus::ESME_ROK, &mut out).unwrap();
        let room = max - out.len();

        out.clear();
        pdu(room)
            .encode(1, CommandStatus::ESME_ROK, &mut out)
            .unwrap();
        assert_eq!(out.len(), max);
        assert_eq!(Pdu::decode(&out).unwrap().0, pdu(room));

        out.clear();
        assert_eq!(
            pdu(room + 1).encode(1, CommandStatus::ESME_ROK, &mut out),
            Err(EncodeError::PduTooLong {
                max: MAX_PDU_LEN,
                actual: max + 1
            }),
        );
        assert!(out.is_empty(), "nothing is written on error");
    }
}

#[test]
fn command_id_is_the_one_on_the_wire() {
    for bytes in [&BIND_TX[..], &BIND_TX_RESP, &SUBMIT_SM] {
        let (pdu, ..) = Pdu::decode(bytes).unwrap();
        let id = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
        assert_eq!(u32::from(pdu.command_id()), id);
    }
    // Unknown commands keep their value.
    let mut bytes = SUBMIT_SM;
    bytes[4..8].copy_from_slice(&0x0999u32.to_be_bytes());
    let (pdu, ..) = Pdu::decode(&bytes).unwrap();
    assert_eq!(pdu.command_id(), CommandId::Other(0x0999));
}
