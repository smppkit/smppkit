//! Checks shared by the PDU tests.

use smppkit::codec::{CommandStatus, DecodeError, EncodeError, HEADER_LEN, Pdu, Tlv};

/// Checks that `wire` decodes to `pdu`, that `pdu` encodes to `wire`, and that a
/// body cut anywhere is an error.
///
/// `complete` lists the body lengths where a cut still leaves a whole PDU: before
/// a TLV, or an empty body for a response.
pub fn check_wire(wire: &[u8], pdu: &Pdu, status: CommandStatus, complete: &[usize]) {
    let decoded = Pdu::decode(wire).unwrap();
    assert_eq!(decoded, (pdu.clone(), 1, status));

    let mut out = Vec::new();
    pdu.encode(1, status, &mut out).unwrap();
    assert_eq!(out, wire);

    for len in 0..wire.len() - HEADER_LEN {
        let result = with_body(wire, &wire[HEADER_LEN..HEADER_LEN + len]);
        assert_eq!(
            result.is_ok(),
            complete.contains(&len),
            "body cut at {len}: {result:?}"
        );
        assert!(!matches!(result, Err(DecodeError::Incomplete { .. })));
    }
}

/// Decodes the header of `wire` with another body.
pub fn with_body(wire: &[u8], body: &[u8]) -> Result<Pdu, DecodeError> {
    let mut bytes = wire[..HEADER_LEN].to_vec();
    bytes.extend_from_slice(body);
    let len = u32::try_from(bytes.len()).unwrap();
    bytes[..4].copy_from_slice(&len.to_be_bytes());
    Pdu::decode(&bytes).map(|(pdu, ..)| pdu)
}

/// For a PDU without optional parameters: a TLV after the body is ignored
/// (§3.3), other trailing bytes are an error.
#[allow(dead_code)] // Each test file compiles its own copy of this module.
pub fn check_trailing_bytes(wire: &[u8], pdu: &Pdu) {
    let body = &wire[HEADER_LEN..];
    let tlv = [body, &[0x14, 0x00, 0x00, 0x01, 0xFF]].concat();
    assert_eq!(with_body(wire, &tlv).as_ref(), Ok(pdu));
    let garbage = [body, &[0xFF]].concat();
    assert_eq!(
        with_body(wire, &garbage),
        Err(DecodeError::Tlv { tag: None })
    );
}

/// For a PDU that only has optional parameters in SMPP 5.0: `pdu` gives it with
/// some. They are kept and written again, and other trailing bytes are an error.
#[allow(dead_code)]
pub fn check_optional_tlv(wire: &[u8], pdu: impl Fn(Vec<Tlv>) -> Pdu) {
    let body = &wire[HEADER_LEN..];
    let bytes = [body, &[0x04, 0x28, 0x00, 0x01, 0x55]].concat();
    let decoded = with_body(wire, &bytes).unwrap();
    assert_eq!(decoded, pdu(vec![Tlv::congestion_state(85)]));
    let mut out = Vec::new();
    decoded
        .encode(1, CommandStatus::ESME_ROK, &mut out)
        .unwrap();
    assert_eq!(out[HEADER_LEN..], bytes);
    let garbage = [body, &[0xFF]].concat();
    assert_eq!(
        with_body(wire, &garbage),
        Err(DecodeError::Tlv { tag: None })
    );
}

/// Checks the limit of a text field: `max` characters pass, one more is refused,
/// and so is a NUL. Nothing is written on error.
#[allow(dead_code)]
pub fn check_text_limit(field: &'static str, max: usize, pdu: impl Fn(String) -> Pdu) {
    let encode = |value: String| {
        let mut out = Vec::new();
        let result = pdu(value).encode(1, CommandStatus::ESME_ROK, &mut out);
        assert_eq!(result.is_err(), out.is_empty());
        result.map(|()| out)
    };
    let out = encode("1".repeat(max)).unwrap();
    assert_eq!(Pdu::decode(&out).unwrap().0, pdu("1".repeat(max)));
    let actual = max + 1;
    assert_eq!(
        encode("1".repeat(actual)),
        Err(EncodeError::FieldTooLong { field, max, actual })
    );
    assert_eq!(
        encode("\0".to_owned()),
        Err(EncodeError::NulInField { field })
    );
}
