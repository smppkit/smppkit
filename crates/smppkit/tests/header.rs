//! Header tests on raw bytes, as they appear on the wire.

use smppkit::codec::{CommandId, CommandStatus, DecodeError, HEADER_LEN, Header};

/// enquire_link, sequence_number 1: the smallest valid PDU.
const ENQUIRE_LINK: [u8; 16] = [
    0x00, 0x00, 0x00, 0x10, // command_length = 16
    0x00, 0x00, 0x00, 0x15, // command_id = enquire_link
    0x00, 0x00, 0x00, 0x00, // command_status = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
];

#[test]
fn decodes_enquire_link() {
    let header = Header::decode(&ENQUIRE_LINK).unwrap();
    assert_eq!(header.command_length, 16);
    assert_eq!(header.command_id, CommandId::EnquireLink);
    assert_eq!(header.command_status, CommandStatus::ESME_ROK);
    assert_eq!(header.sequence_number, 1);
}

#[test]
fn round_trip_gives_same_bytes() {
    let header = Header::decode(&ENQUIRE_LINK).unwrap();
    let mut out = Vec::new();
    header.encode(&mut out);
    assert_eq!(out, ENQUIRE_LINK);
}

#[test]
fn short_input_is_incomplete() {
    for len in 0..HEADER_LEN {
        assert_eq!(
            Header::decode(&ENQUIRE_LINK[..len]),
            Err(DecodeError::Incomplete { needed: HEADER_LEN })
        );
    }
}

#[test]
fn rejects_length_below_header() {
    let mut bytes = ENQUIRE_LINK;
    bytes[3] = 0x0F;
    assert_eq!(Header::decode(&bytes), Err(DecodeError::InvalidLength(15)));
}

#[test]
fn rejects_huge_length() {
    let mut bytes = ENQUIRE_LINK;
    bytes[0] = 0xFF;
    assert!(matches!(
        Header::decode(&bytes),
        Err(DecodeError::InvalidLength(_))
    ));
}
