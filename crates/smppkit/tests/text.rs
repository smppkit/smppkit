//! Text encoding and long message splitting.

use smppkit::codec::{DataCoding, EsmClass, RegisteredDelivery, SubmitSm};
use smppkit::text::{Encoding, TextError, split};

/// Joins the parts back, checking every header on the way.
fn join(text: &str) -> (usize, String) {
    let parts = split(text, 0xAB).unwrap();
    let total = parts.len();
    let mut out = String::new();
    for (i, part) in parts.iter().enumerate() {
        let body = if total == 1 {
            assert_eq!(part.esm_class, EsmClass(0));
            &part.short_message[..]
        } else {
            assert_eq!(part.esm_class, EsmClass(0x40));
            let header = [0x05, 0x00, 0x03, 0xAB, total as u8, i as u8 + 1];
            assert_eq!(part.short_message[..6], header);
            &part.short_message[6..]
        };
        // Decoded on its own: a character cut in two would show.
        let decoded = Encoding::from_data_coding(part.data_coding)
            .unwrap()
            .decode(body);
        assert!(!decoded.contains('\u{FFFD}'), "part {i}: {decoded:?}");
        out += &decoded;
    }
    (total, out)
}

#[test]
fn gsm_wire_bytes() {
    let parts = split("é@à €[", 0).unwrap();
    assert_eq!(parts.len(), 1);
    assert_eq!(parts[0].data_coding, DataCoding(0x00));
    #[rustfmt::skip]
    assert_eq!(parts[0].short_message, [
        0x05,       // é
        0x00,       // @
        0x7F,       // à
        0x20,       // space
        0x1B, 0x65, // €
        0x1B, 0x3C, // [
    ]);
}

#[test]
fn ucs2_wire_bytes() {
    let parts = split("ê😀", 0).unwrap();
    assert_eq!(parts[0].data_coding, DataCoding(0x08));
    #[rustfmt::skip]
    assert_eq!(parts[0].short_message, [
        0x00, 0xEA,             // ê
        0xD8, 0x3D, 0xDE, 0x00, // 😀, surrogate pair
    ]);
}

#[test]
fn encoding_choice() {
    assert_eq!(Encoding::for_text(""), Encoding::Gsm7);
    assert_eq!(Encoding::for_text("Café menu: 5 €"), Encoding::Gsm7);
    // Only the capital cedilla is in the GSM alphabet.
    assert_eq!(Encoding::for_text("Ça"), Encoding::Gsm7);
    assert_eq!(Encoding::for_text("ça"), Encoding::Ucs2);
}

#[test]
fn single_message_limits() {
    for (text, parts) in [
        (String::new(), 1),
        ("a".repeat(160), 1),
        ("a".repeat(161), 2),
        ("€".repeat(80), 1), // counts twice
        ("€".repeat(81), 2),
        ("ê".repeat(70), 1),
        ("ê".repeat(71), 2),
        ("😀".repeat(35), 1),
        ("😀".repeat(36), 2),
    ] {
        assert_eq!(join(&text), (parts, text));
    }
}

#[test]
fn part_limits() {
    for (text, parts) in [
        ("a".repeat(153 * 2), 2),
        ("a".repeat(153 * 2 + 1), 3),
        ("ê".repeat(67 * 2), 2),
        ("ê".repeat(67 * 2 + 1), 3),
        // 153 and 67 are odd: a two-unit character does not fit in the last slot.
        ("€".repeat(76 * 2), 2),
        ("€".repeat(76 * 2 + 1), 3),
        ("😀".repeat(33 * 2), 2),
        ("😀".repeat(33 * 2 + 1), 3),
    ] {
        assert_eq!(join(&text), (parts, text));
    }
}

#[test]
fn at_most_255_parts() {
    assert_eq!(split(&"a".repeat(153 * 255), 0).unwrap().len(), 255);
    assert_eq!(
        split(&"a".repeat(153 * 255 + 1), 0),
        Err(TextError::TooManyParts { parts: 256 })
    );
}

#[test]
fn decode_never_fails() {
    // Byte above 7 bits, escape at the end, unknown extension.
    assert_eq!(Encoding::Gsm7.decode(&[0x80, 0x1B]), "\u{FFFD}\u{FFFD}");
    assert_eq!(Encoding::Gsm7.decode(&[0x1B, 0x41]), "A");
    // Lone surrogate, odd length.
    assert_eq!(
        Encoding::Ucs2.decode(&[0xD8, 0x3D, 0x00, 0x41, 0x00]),
        "\u{FFFD}A\u{FFFD}"
    );
}

#[test]
fn split_text_keeps_the_other_fields() {
    let template = SubmitSm {
        destination_addr: "33600000000".into(),
        registered_delivery: RegisteredDelivery(1),
        esm_class: EsmClass(0x03),
        ..Default::default()
    };
    let one = template.split_text("hi", 7).unwrap();
    assert_eq!(one.len(), 1);
    assert_eq!(
        (one[0].esm_class, one[0].data_coding),
        (EsmClass(0x03), DataCoding(0x00))
    );

    let two = template.split_text(&"ê".repeat(80), 7).unwrap();
    assert_eq!(two.len(), 2);
    for part in &two {
        assert_eq!(
            (part.esm_class, part.data_coding),
            (EsmClass(0x43), DataCoding(0x08))
        );
        assert_eq!(part.destination_addr, "33600000000");
        assert_eq!(part.registered_delivery, RegisteredDelivery(1));
        part.encode(1, &mut Vec::new()).unwrap();
    }
}
