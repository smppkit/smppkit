//! Typed fields and TLVs: values of the spec, and unknown values kept as received.

use smppkit::codec::{
    BindResp, DataCoding, EsmClass, RegisteredDelivery, Sar, SmppVersion, SubmitSm, Tlv,
};
use smppkit::receipt::MessageState;
use smppkit::text::Encoding;

#[test]
fn esm_class_parts() {
    // Raw value, mode, type, header, reply path (§5.2.12).
    for (raw, mode, message_type, udh, reply_path) in [
        (0x00, EsmClass::DEFAULT, EsmClass::DEFAULT, false, false),
        (0x01, EsmClass::DATAGRAM, EsmClass::DEFAULT, false, false),
        (0x02, EsmClass::FORWARD, EsmClass::DEFAULT, false, false),
        (
            0x43,
            EsmClass::STORE_AND_FORWARD,
            EsmClass::DEFAULT,
            true,
            false,
        ),
        (
            0x04,
            EsmClass::DEFAULT,
            EsmClass::DELIVERY_RECEIPT,
            false,
            false,
        ),
        (
            0x08,
            EsmClass::DEFAULT,
            EsmClass::DELIVERY_ACK,
            false,
            false,
        ),
        (0x10, EsmClass::DEFAULT, EsmClass::USER_ACK, false, false),
        (
            0x18,
            EsmClass::DEFAULT,
            EsmClass::CONVERSATION_ABORT,
            false,
            false,
        ),
        (
            0xA0,
            EsmClass::DEFAULT,
            EsmClass::INTERMEDIATE_NOTIFICATION,
            false,
            true,
        ),
        // A type that the spec does not define.
        (
            0xFF,
            EsmClass::STORE_AND_FORWARD,
            EsmClass(0x3C),
            true,
            true,
        ),
    ] {
        let esm_class = EsmClass(raw);
        assert_eq!(esm_class.mode(), mode, "{raw:#x}");
        assert_eq!(esm_class.message_type(), message_type, "{raw:#x}");
        assert_eq!(esm_class.has_udh(), udh, "{raw:#x}");
        assert_eq!(esm_class.has_reply_path(), reply_path, "{raw:#x}");
    }
}

#[test]
fn registered_delivery_parts() {
    // 3 is reserved in SMPP 3.4, "on success only" in 5.0.
    for (raw, receipt, wants_receipt) in [
        (0x00, RegisteredDelivery::NONE, false),
        (0x01, RegisteredDelivery::RECEIPT, true),
        (0x02, RegisteredDelivery::RECEIPT_ON_FAILURE, true),
        (0x03, RegisteredDelivery(3), true),
        // Acknowledgements and notifications, without a receipt.
        (0x1C, RegisteredDelivery::NONE, false),
        (0xFD, RegisteredDelivery::RECEIPT, true),
    ] {
        let value = RegisteredDelivery(raw);
        assert_eq!(value.receipt(), receipt, "{raw:#x}");
        assert_eq!(value.wants_receipt(), wants_receipt, "{raw:#x}");
    }
    let all = RegisteredDelivery::DELIVERY_ACK
        | RegisteredDelivery::USER_ACK
        | RegisteredDelivery::INTERMEDIATE_NOTIFICATION;
    assert_eq!(all, RegisteredDelivery(0x1C));
}

/// The builder takes the type or the raw byte.
#[test]
fn registered_delivery_builder() {
    let sm = SubmitSm::default();
    assert_eq!(
        sm.clone().registered_delivery(1),
        sm.registered_delivery(RegisteredDelivery::RECEIPT)
    );
}

#[test]
fn data_coding_and_encoding() {
    for encoding in [Encoding::Gsm7, Encoding::Ucs2] {
        let data_coding = encoding.data_coding();
        assert_eq!(Encoding::from_data_coding(data_coding), Some(encoding));
    }
    for other in [DataCoding::LATIN_1, DataCoding::BINARY, DataCoding(0xF0)] {
        assert_eq!(Encoding::from_data_coding(other), None);
    }
}

/// No value is refused or changed, whatever it is.
#[test]
fn every_value_round_trips() {
    for raw in 0..=u8::MAX {
        assert_eq!(u8::from(EsmClass::from(raw)), raw);
        assert_eq!(u8::from(RegisteredDelivery::from(raw)), raw);
        assert_eq!(u8::from(DataCoding::from(raw)), raw);

        let sm = SubmitSm {
            esm_class: EsmClass(raw),
            registered_delivery: RegisteredDelivery(raw),
            data_coding: DataCoding(raw),
            ..SubmitSm::new("1", "2", "")
        };
        let mut wire = Vec::new();
        sm.encode(1, &mut wire).unwrap();
        // After the header: service_type (1), source (4), destination (4).
        assert_eq!(wire[16 + 9], raw); // esm_class
        assert_eq!(wire[16 + 14], raw); // registered_delivery
        assert_eq!(wire[16 + 16], raw); // data_coding
        assert_eq!(SubmitSm::decode_body(&wire[16..]), Ok(sm));
    }
}

#[test]
fn tlv_wire_bytes() {
    let sar = Sar {
        msg_ref_num: 0x012A,
        total_segments: 3,
        segment_seqnum: 2,
    };
    let [reference, total, number] = sar.to_tlvs();
    let state = Tlv::message_state(&MessageState::Delivered).unwrap();
    for (tlv, expected) in [
        // tag, length, value
        (
            Tlv::message_payload("hi"),
            &[0x04, 0x24, 0x00, 0x02, b'h', b'i'][..],
        ),
        (
            Tlv::receipted_message_id("7"),
            &[0x00, 0x1E, 0x00, 0x02, b'7', 0x00],
        ),
        (state, &[0x04, 0x27, 0x00, 0x01, 0x02]),
        (
            Tlv::sc_interface_version(SmppVersion::V3_4),
            &[0x02, 0x10, 0x00, 0x01, 0x34],
        ),
        (reference, &[0x02, 0x0C, 0x00, 0x02, 0x01, 0x2A]),
        (total, &[0x02, 0x0E, 0x00, 0x01, 0x03]),
        (number, &[0x02, 0x0F, 0x00, 0x01, 0x02]),
    ] {
        let mut wire = Vec::new();
        tlv.encode(&mut wire).unwrap();
        assert_eq!(wire, expected);
    }
}

#[test]
fn tlv_accessors() {
    let mut sm = SubmitSm::default();
    assert_eq!(sm.receipted_message_id(), None);
    assert_eq!(sm.message_state(), None);
    assert_eq!(sm.sar(), None);
    assert_eq!(sm.tlv_value(0x1400), None);

    let sar = Sar {
        msg_ref_num: 0xFFFF,
        total_segments: 255,
        segment_seqnum: 255,
    };
    sm.tlvs.extend(sar.to_tlvs());
    sm.tlvs.push(Tlv::receipted_message_id("42"));
    sm.tlvs.extend(Tlv::message_state(&MessageState::Rejected));
    let sm = sm.tlv(0x1400, [7]);
    assert_eq!(sm.sar(), Some(sar));
    assert_eq!(sm.receipted_message_id().as_deref(), Some("42"));
    assert_eq!(sm.message_state(), Some(MessageState::Rejected));
    assert_eq!(sm.tlv_value(0x1400), Some(&[7][..]));
}

#[test]
fn malformed_tlvs_give_nothing() {
    let sm = SubmitSm::default()
        .tlv(Tlv::MESSAGE_STATE, [])
        .tlv(Tlv::RECEIPTED_MESSAGE_ID, [0]);
    assert_eq!(sm.message_state(), None);
    assert_eq!(sm.receipted_message_id(), None);

    let sar = Sar {
        msg_ref_num: 1,
        total_segments: 2,
        segment_seqnum: 1,
    };
    for i in 0..3 {
        let mut missing = SubmitSm::default();
        missing.tlvs.extend(sar.to_tlvs());
        let (mut short, mut long) = (missing.clone(), missing.clone());
        missing.tlvs.remove(i);
        short.tlvs[i].value.pop();
        long.tlvs[i].value.push(0);
        for sm in [missing, short, long] {
            assert_eq!(sm.sar(), None);
        }
    }

    let resp = BindResp {
        system_id: String::new(),
        tlvs: vec![Tlv {
            tag: Tlv::SC_INTERFACE_VERSION,
            value: vec![],
        }],
    };
    assert_eq!(resp.sc_interface_version(), None);
}

/// A state that the spec does not define keeps its number.
#[test]
fn message_state_codes() {
    for code in 0..=u8::MAX {
        let state = MessageState::from_code(code);
        assert_eq!(state.code(), Some(code));
        assert_eq!(
            matches!(state, MessageState::Other(_)),
            !(1..=8).contains(&code)
        );
    }
    assert_eq!(
        Tlv::message_state(&MessageState::Other("SKIPPED".into())),
        None
    );
}
