//! Delivery receipt parsing, on the text and TLV variants SMSCs send.

use smppkit::codec::{EsmClass, SubmitSm, Tlv};
use smppkit::receipt::{DeliveryReceipt, MessageState};

const TEXT: &[u8] = b"id:0123456789 sub:001 dlvrd:001 submit date:2612271502 \
done date:2612271503 stat:DELIVRD err:000 text:Hello id:9 stat:EXPIRED";

fn deliver(esm_class: u8, text: &[u8], tlvs: Vec<Tlv>) -> SubmitSm {
    SubmitSm {
        esm_class: EsmClass(esm_class),
        short_message: text.to_vec(),
        tlvs,
        ..Default::default()
    }
}

fn tlv(tag: u16, value: &[u8]) -> Tlv {
    Tlv {
        tag,
        value: value.to_vec(),
    }
}

#[test]
fn appendix_b_format() {
    let r = deliver(0x04, TEXT, vec![]).delivery_receipt().unwrap();
    assert_eq!(r.message_id, "0123456789");
    assert_eq!(r.state, Some(MessageState::Delivered));
    assert_eq!((r.submitted, r.delivered), (Some(1), Some(1)));
    assert_eq!(r.submit_date.as_deref(), Some("2612271502"));
    assert_eq!(r.done_date.as_deref(), Some("2612271503"));
    assert_eq!(r.error.as_deref(), Some("000"));
    // Keys inside the message text are text.
    assert_eq!(
        r.text.as_deref(),
        Some(b"Hello id:9 stat:EXPIRED".as_slice())
    );
}

#[test]
fn real_world_variants() {
    // Other order, upper case, space after the colon, seconds in the dates, no text.
    let r = DeliveryReceipt::parse_text(
        b"ID: a1b2-c3 STAT: undeliv Submit Date: 261227150201 ERR: 0x1F",
    )
    .unwrap();
    assert_eq!(r.message_id, "a1b2-c3");
    assert_eq!(r.state, Some(MessageState::Undeliverable));
    assert_eq!(r.submit_date.as_deref(), Some("261227150201"));
    assert_eq!(r.done_date, None);
    assert_eq!(r.error.as_deref(), Some("0x1F"));
    assert_eq!(r.text, None);

    // Empty values, unparsable count, text that is not UTF-8.
    let r =
        DeliveryReceipt::parse_text(b"id:7 sub: dlvrd:x stat:WEIRD err: text:\xE9\x00").unwrap();
    assert_eq!((r.submitted, r.delivered), (None, None));
    assert_eq!(r.state, Some(MessageState::Other("WEIRD".into())));
    assert_eq!(r.error, None);
    assert_eq!(r.text.as_deref(), Some([0xE9, 0x00].as_slice()));

    // A key only counts at the start of a word.
    let r = DeliveryReceipt::parse_text(b"msgid:1 id:2").unwrap();
    assert_eq!(r.message_id, "2");
}

#[test]
fn every_state() {
    use MessageState::*;
    for (text, code, state) in [
        ("ENROUTE", 1, Enroute),
        ("DELIVRD", 2, Delivered),
        ("EXPIRED", 3, Expired),
        ("DELETED", 4, Deleted),
        ("UNDELIV", 5, Undeliverable),
        ("ACCEPTD", 6, Accepted),
        ("UNKNOWN", 7, Unknown),
        ("REJECTD", 8, Rejected),
    ] {
        let from_text = DeliveryReceipt::parse_text(format!("id:1 stat:{text}").as_bytes());
        assert_eq!(from_text.unwrap().state, Some(state.clone()));
        let from_tlv = deliver(0x04, b"id:1", vec![tlv(0x0427, &[code])]).delivery_receipt();
        assert_eq!(from_tlv.unwrap().state, Some(state));
    }
}

#[test]
fn tlvs_win_over_the_text() {
    let tlvs = vec![tlv(0x001E, b"tlv-id\0"), tlv(0x0427, &[3])];
    let r = deliver(0x04, TEXT, tlvs.clone())
        .delivery_receipt()
        .unwrap();
    assert_eq!(r.message_id, "tlv-id");
    assert_eq!(r.state, Some(MessageState::Expired));
    assert_eq!(r.error.as_deref(), Some("000"));

    // TLVs alone are enough, even without the esm_class flag.
    let r = deliver(0x00, b"", tlvs).delivery_receipt().unwrap();
    assert_eq!(r.message_id, "tlv-id");

    // Empty TLVs do not hide the text.
    let r = deliver(0x04, TEXT, vec![tlv(0x001E, b"\0"), tlv(0x0427, &[])])
        .delivery_receipt()
        .unwrap();
    assert_eq!(r.message_id, "0123456789");
    assert_eq!(r.state, Some(MessageState::Delivered));
}

#[test]
fn text_in_message_payload() {
    let r = deliver(0x04, b"", vec![tlv(0x0424, TEXT)])
        .delivery_receipt()
        .unwrap();
    assert_eq!(r.message_id, "0123456789");
}

#[test]
fn what_is_a_receipt() {
    assert!(deliver(0x04, TEXT, vec![]).delivery_receipt().is_some());
    // Intermediate notification, and a receipt with other flags set.
    assert!(deliver(0x20, TEXT, vec![]).delivery_receipt().is_some());
    assert!(deliver(0xC7, TEXT, vec![]).delivery_receipt().is_some());
    // Regular message that looks like one, and user acknowledgement (0x10).
    assert!(deliver(0x00, TEXT, vec![]).delivery_receipt().is_none());
    assert!(deliver(0x10, TEXT, vec![]).delivery_receipt().is_none());
    // Flagged, but no id.
    assert!(
        deliver(0x04, b"stat:DELIVRD", vec![])
            .delivery_receipt()
            .is_none()
    );
}

/// Truncated and corrupted texts never panic.
#[test]
fn never_panics() {
    for len in 0..TEXT.len() {
        let _ = DeliveryReceipt::parse_text(&TEXT[..len]);
        let mut bytes = TEXT.to_vec();
        bytes[len] = 0xFF;
        let _ = DeliveryReceipt::parse_text(&bytes);
    }
}

/// What an SMSC writes, a client reads.
#[test]
fn written_receipt() {
    use MessageState::*;
    let message = SubmitSm::new("12345", "33600000000", "Hello")
        .source_ton_npi(5, 0)
        .dest_ton_npi(1, 1);
    let mut receipt = DeliveryReceipt::new("0123456789", Delivered);
    receipt.submit_date = Some("2612271502".into());
    receipt.done_date = Some("2612271503".into());
    receipt.text = Some(b"Hello id:9 stat:EXPIRED".to_vec());
    assert_eq!(receipt.to_text(), TEXT);

    let sm = receipt.to_deliver_sm(&message);
    assert_eq!(sm.esm_class, EsmClass(0x04));
    assert_eq!((sm.source_addr_ton, sm.source_addr_npi), (1, 1));
    assert_eq!(sm.source_addr, "33600000000");
    assert_eq!((sm.dest_addr_ton, sm.dest_addr_npi), (5, 0));
    assert_eq!(sm.destination_addr, "12345");
    assert_eq!(sm.tlvs, [tlv(0x001E, b"0123456789\0"), tlv(0x0427, &[2])]);
    assert_eq!(sm.delivery_receipt(), Some(receipt));

    for (state, tlvs) in [
        (Enroute, 2),
        (Expired, 2),
        (Deleted, 2),
        (Undeliverable, 2),
        (Accepted, 2),
        (Unknown, 2),
        (Rejected, 2),
        (Scheduled, 2),
        (Skipped, 2),
        (Other("10".into()), 2),
        // No number for the TLV: the text says it.
        (Other("PENDING".into()), 1),
    ] {
        let receipt = DeliveryReceipt::new("1", state);
        assert_eq!(receipt.delivered, Some(0));
        assert_eq!(
            DeliveryReceipt::parse_text(&receipt.to_text()),
            Some(receipt.clone())
        );
        let sm = receipt.to_deliver_sm(&message);
        assert_eq!(sm.tlvs.len(), tlvs);
        assert_eq!(sm.delivery_receipt(), Some(receipt));
    }
}
