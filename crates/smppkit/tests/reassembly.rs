//! Reassembly of long incoming messages.

use smppkit::codec::{DataCoding, EsmClass, SubmitSm, Tlv};
use smppkit::reassembly::{Reassembled, Reassembler};
use smppkit::text::Encoding;

/// A `deliver_sm` whose `short_message` starts with a header.
fn with_udh(short_message: &[u8]) -> SubmitSm {
    let mut sm = SubmitSm::new("33600000000", "12345", short_message);
    sm.esm_class = EsmClass(0x40);
    sm
}

fn with_sar(reference: u16, total: u8, number: u8, text: &[u8]) -> SubmitSm {
    SubmitSm::new("33600000000", "12345", text)
        .tlv(Tlv::SAR_MSG_REF_NUM, reference.to_be_bytes())
        .tlv(Tlv::SAR_TOTAL_SEGMENTS, [total])
        .tlv(Tlv::SAR_SEGMENT_SEQNUM, [number])
}

/// Pushes all parts: only the last one may give something, a whole message.
fn join(parts: impl IntoIterator<Item = SubmitSm>) -> SubmitSm {
    let mut reassembler = Reassembler::new();
    let mut out = Vec::new();
    for part in parts {
        assert!(out.is_empty(), "ready before the last part");
        out = reassembler.push(part);
    }
    assert!(reassembler.drain().is_empty());
    match <[_; 1]>::try_from(out) {
        Ok([Reassembled::Complete(sm)]) => sm,
        other => panic!("expected one whole message, got {other:?}"),
    }
}

/// `sm` must come out at once and unchanged.
fn assert_unchanged(sm: SubmitSm) {
    let mut reassembler = Reassembler::new();
    assert_eq!(
        reassembler.push(sm.clone()),
        [Reassembled::Complete(sm)],
        "not a part"
    );
    assert!(reassembler.drain().is_empty());
}

#[test]
fn udh_with_8_bit_reference() {
    let sm = join([
        with_udh(&[
            0x05, // header length
            0x00, // concatenation, 8-bit reference
            0x03, // element length
            0x2A, // reference
            0x02, // number of parts
            0x01, // number of this part
            b'a', b'b',
        ]),
        with_udh(&[0x05, 0x00, 0x03, 0x2A, 0x02, 0x02, b'c']),
    ]);
    assert_eq!(sm, SubmitSm::new("33600000000", "12345", b"abc"));
}

#[test]
fn udh_with_16_bit_reference() {
    let sm = join([
        with_udh(&[
            0x06, // header length
            0x08, // concatenation, 16-bit reference
            0x04, // element length
            0x01, 0x2A, // reference
            0x02, // number of parts
            0x01, // number of this part
            b'a', b'b',
        ]),
        with_udh(&[0x06, 0x08, 0x04, 0x01, 0x2A, 0x02, 0x02, b'c']),
    ]);
    assert_eq!(sm, SubmitSm::new("33600000000", "12345", b"abc"));
}

#[test]
fn sar_tlvs() {
    let sm = join([
        with_sar(0x012A, 2, 1, b"ab").tlv(0x1400, [7]),
        with_sar(0x012A, 2, 2, b"c"),
    ]);
    // Other TLVs of the first part are kept.
    let expected = SubmitSm::new("33600000000", "12345", b"abc").tlv(0x1400, [7]);
    assert_eq!(sm, expected);
}

#[test]
fn text_in_message_payload() {
    let in_payload =
        |number, text: &[u8]| with_sar(1, 2, number, b"").tlv(Tlv::MESSAGE_PAYLOAD, text);
    let expected = SubmitSm::new("33600000000", "12345", b"abc");
    assert_eq!(join([in_payload(1, b"ab"), in_payload(2, b"c")]), expected);

    let in_payload = |udh: &[u8]| with_udh(b"").tlv(Tlv::MESSAGE_PAYLOAD, udh);
    let sm = join([
        in_payload(&[0x05, 0x00, 0x03, 0x2A, 0x02, 0x01, b'a', b'b']),
        in_payload(&[0x05, 0x00, 0x03, 0x2A, 0x02, 0x02, b'c']),
    ]);
    assert_eq!(sm, expected);
}

#[test]
fn any_order_and_duplicates() {
    for text in ["Hello € ".repeat(60), "ê🎉 ".repeat(60)] {
        let parts = SubmitSm::new("33600000000", "12345", "")
            .split_text(&text, 9)
            .unwrap();
        assert!(parts.len() > 2);
        let twice = parts.iter().rev().flat_map(|p| [p.clone(), p.clone()]);
        let sm = join(twice.take(2 * parts.len() - 1));
        let encoding = Encoding::from_data_coding(sm.data_coding).unwrap();
        assert_eq!(encoding.decode(&sm.short_message), text);
        assert_eq!(sm.esm_class, EsmClass(0));
    }
}

/// Some senders cut a character in two: bytes are joined before decoding.
#[test]
fn surrogate_pair_cut_between_parts() {
    let mut parts = [
        with_udh(&[0x05, 0x00, 0x03, 0x01, 0x02, 0x01, 0xD8, 0x3C]),
        with_udh(&[0x05, 0x00, 0x03, 0x01, 0x02, 0x02, 0xDF, 0x89]),
    ];
    for part in &mut parts {
        part.data_coding = DataCoding(8);
    }
    assert_eq!(Encoding::Ucs2.decode(&join(parts).short_message), "🎉");
}

#[test]
fn the_largest_message() {
    let parts = (1..=255).map(|n| with_sar(1, 255, n, &[n]));
    let expected: Vec<u8> = (1..=255).collect();
    assert_eq!(join(parts).short_message, expected);
}

#[test]
fn messages_are_not_mixed_up() {
    let part = |number| with_udh(&[0x05, 0x00, 0x03, 0x01, 0x02, number, number]);
    let mut other_source = part(2);
    other_source.source_addr = "33600000001".into();
    let mut other_destination = part(2);
    other_destination.destination_addr = "54321".into();
    let mut other_encoding = part(2);
    other_encoding.data_coding = DataCoding(8);

    let mut reassembler = Reassembler::new();
    let others = [
        other_source,
        other_destination,
        other_encoding,
        // Other reference.
        with_udh(&[0x05, 0x00, 0x03, 0x02, 0x02, 0x02, b'x']),
        // Same number, but in another form.
        with_udh(&[0x06, 0x08, 0x04, 0x00, 0x01, 0x02, 0x02, b'x']),
        with_sar(1, 2, 2, b"x"),
        // Other number of parts.
        with_udh(&[0x05, 0x00, 0x03, 0x01, 0x03, 0x02, b'x']),
    ];
    let count = others.len();
    assert!(reassembler.push(part(1)).is_empty());
    for other in others {
        assert!(reassembler.push(other).is_empty());
    }
    let out = reassembler.push(part(2));
    assert!(matches!(&out[..], [Reassembled::Complete(sm)] if sm.short_message == [1, 2]));
    assert_eq!(reassembler.drain().len(), count);
}

#[test]
fn reused_reference_starts_a_new_message() {
    let old = with_sar(1, 2, 1, b"old");
    let mut reassembler = Reassembler::new();
    assert!(reassembler.push(old.clone()).is_empty());

    let out = reassembler.push(with_sar(1, 2, 1, b"new "));
    let [Reassembled::Incomplete(message)] = &out[..] else {
        panic!("expected the old message, got {out:?}");
    };
    assert_eq!((&message.parts[..], message.total), (&[old][..], 2));

    let out = reassembler.push(with_sar(1, 2, 2, b"message"));
    assert!(matches!(&out[..], [Reassembled::Complete(sm)] if sm.short_message == b"new message"));
}

#[test]
fn other_header_elements_are_kept() {
    let sm = join([
        with_udh(&[
            0x0B, // header length
            0x05, 0x04, 0x0B, 0x84, 0x23, 0xF0, // application ports
            0x00, 0x03, 0x01, 0x02, 0x01, // concatenation
            b'a',
        ]),
        with_udh(&[
            0x0B, 0x05, 0x04, 0x0B, 0x84, 0x23, 0xF0, 0x00, 0x03, 0x01, 0x02, 0x02, b'b',
        ]),
    ]);
    assert_eq!(
        sm,
        with_udh(&[0x06, 0x05, 0x04, 0x0B, 0x84, 0x23, 0xF0, b'a', b'b'])
    );
}

#[test]
fn what_is_not_a_part_is_unchanged() {
    assert_unchanged(SubmitSm::new("33600000000", "12345", b"hello"));
    // Looks like a header, but `esm_class` does not say so.
    assert_unchanged(SubmitSm::new("1", "2", [0x05, 0x00, 0x03, 1, 2, 1, b'a']));
    // Header without concatenation.
    assert_unchanged(with_udh(&[0x06, 0x05, 0x04, 0x0B, 0x84, 0x23, 0xF0, b'a']));
    // Receipt that repeats the fields of the message it is about.
    let mut receipt = with_sar(1, 2, 1, b"id:42 stat:DELIVRD");
    receipt.esm_class = EsmClass(0x04);
    assert_unchanged(receipt);
}

#[test]
fn part_numbers_at_their_limits() {
    // Alone in its message: complete at once.
    assert_eq!(join([with_sar(1, 1, 1, b"a")]).tlvs, []);
    for (total, number) in [(0, 0), (0, 1), (2, 0), (2, 3)] {
        assert_unchanged(with_sar(1, total, number, b"a"));
        assert_unchanged(with_udh(&[0x05, 0x00, 0x03, 0x01, total, number, b'a']));
    }
    assert!(Reassembler::new().push(with_sar(1, 2, 2, b"a")).is_empty());
}

#[test]
fn truncated_header_is_not_a_part() {
    let header = [0x06, 0x08, 0x04, 0x01, 0x2A, 0x02, 0x01];
    for len in 0..header.len() {
        // The header says it is longer than the message.
        assert_unchanged(with_udh(&header[..len]));
        // The header is consistent, but the element is cut.
        if len > 0 {
            let mut cut = header[..len].to_vec();
            cut[0] = u8::try_from(len - 1).unwrap();
            assert_unchanged(with_udh(&cut));
        }
    }
}

#[test]
fn malformed_sar_tlvs_are_not_a_part() {
    let part = with_sar(1, 2, 1, b"a");
    for index in 0..part.tlvs.len() {
        let mut missing = part.clone();
        missing.tlvs.remove(index);
        assert_unchanged(missing);
        let mut empty = part.clone();
        empty.tlvs[index].value.clear();
        assert_unchanged(empty);
        let mut long = part.clone();
        long.tlvs[index].value.push(0);
        assert_unchanged(long);
    }
}
