//! Tests of `submit_multi` (§4.5.1) and `submit_multi_resp` (§4.5.2) on raw wire
//! bytes.

mod common;

use common::{check_optional_tlv, check_text_limit, check_wire, with_body};
use smppkit::codec::{
    CommandStatus, DataCoding, DecodeError, Destination, EncodeError, EsmClass, HEADER_LEN, Pdu,
    RegisteredDelivery, SubmitMulti, SubmitMultiResp, SubmitSm, Tlv, UnsuccessfulSme,
};

const OK: CommandStatus = CommandStatus::ESME_ROK;

/// Offset of the first `dest_flag` in the body of [`SUBMIT_MULTI`].
const DEST_FLAG: usize = 8;

#[rustfmt::skip]
const SUBMIT_MULTI: &[u8] = &[
    0x00, 0x00, 0x00, 0x35, // command_length  = 53
    0x00, 0x00, 0x00, 0x21, // command_id      = submit_multi
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x00,                   // service_type            = ""
    0x03,                   // source_addr_ton         = 3
    0x04,                   // source_addr_npi         = 4
    0x31, 0x32, 0x33, 0x00, // source_addr             = "123"
    0x02,                   // number_of_dests         = 2
    0x01,                   // dest_flag               = SME address
    0x01,                   // dest_addr_ton           = 1
    0x02,                   // dest_addr_npi           = 2
    0x34, 0x35, 0x36, 0x00, // destination_addr        = "456"
    0x02,                   // dest_flag               = distribution list
    0x61, 0x62, 0x00,       // dl_name                 = "ab"
    0x40,                   // esm_class               = 0x40
    0x05,                   // protocol_id             = 5
    0x06,                   // priority_flag           = 6
    0x00,                   // schedule_delivery_time  = ""
    0x00,                   // validity_period         = ""
    0x01,                   // registered_delivery     = 1
    0x00,                   // replace_if_present_flag = 0
    0x08,                   // data_coding             = 8
    0x09,                   // sm_default_msg_id       = 9
    0x02,                   // sm_length               = 2
    0x68, 0x69,             // short_message           = "hi"
    0x02, 0x04,             // TLV tag                 = user_message_reference
    0x00, 0x02,             // TLV length              = 2
    0x00, 0x2A,             // TLV value               = 42
];

#[rustfmt::skip]
const SUBMIT_MULTI_RESP: &[u8] = &[
    0x00, 0x00, 0x00, 0x25, // command_length  = 37
    0x80, 0x00, 0x00, 0x21, // command_id      = submit_multi_resp
    0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
    0x00, 0x00, 0x00, 0x01, // sequence_number = 1
    0x37, 0x38, 0x00,       // message_id        = "78"
    0x02,                   // no_unsuccess      = 2
    0x01,                   // dest_addr_ton     = 1
    0x02,                   // dest_addr_npi     = 2
    0x34, 0x35, 0x00,       // destination_addr  = "45"
    0x00, 0x00, 0x00, 0x0B, // error_status_code = ESME_RINVDSTADR
    0x03,                   // dest_addr_ton     = 3
    0x04,                   // dest_addr_npi     = 4
    0x36, 0x00,             // destination_addr  = "6"
    0x00, 0x00, 0x04, 0x01, // error_status_code = 0x0401 (vendor-specific)
];

fn address(addr: &str) -> Destination {
    Destination::Address {
        ton: 1,
        npi: 2,
        addr: addr.into(),
    }
}

fn refused(ton: u8, npi: u8, addr: &str, status: u32) -> UnsuccessfulSme {
    UnsuccessfulSme {
        dest_addr_ton: ton,
        dest_addr_npi: npi,
        destination_addr: addr.into(),
        error_status_code: CommandStatus(status),
    }
}

/// A valid message with these destinations.
fn multi(destinations: Vec<Destination>) -> SubmitMulti {
    SubmitMulti {
        destinations,
        ..Default::default()
    }
}

#[test]
fn submit_multi_wire() {
    let pdu = Pdu::SubmitMulti(SubmitMulti {
        service_type: String::new(),
        source_addr_ton: 3,
        source_addr_npi: 4,
        source_addr: "123".into(),
        destinations: vec![address("456"), Destination::DistributionList("ab".into())],
        esm_class: EsmClass(0x40),
        protocol_id: 5,
        priority_flag: 6,
        schedule_delivery_time: String::new(),
        validity_period: String::new(),
        registered_delivery: RegisteredDelivery(1),
        replace_if_present_flag: 0,
        data_coding: DataCoding(8),
        sm_default_msg_id: 9,
        short_message: b"hi".to_vec(),
        tlvs: vec![Tlv {
            tag: Tlv::USER_MESSAGE_REFERENCE,
            value: vec![0x00, 0x2A],
        }],
    });
    let before_tlv = SUBMIT_MULTI.len() - HEADER_LEN - 6;
    check_wire(SUBMIT_MULTI, &pdu, OK, &[before_tlv]);
}

#[test]
fn submit_multi_resp_wire() {
    let pdu = Pdu::SubmitMultiResp(SubmitMultiResp {
        message_id: "78".into(),
        unsuccessful: vec![refused(1, 2, "45", 0x0B), refused(3, 4, "6", 0x0401)],
        tlvs: vec![],
    });
    check_wire(SUBMIT_MULTI_RESP, &pdu, OK, &[0]);
    check_optional_tlv(SUBMIT_MULTI_RESP, |tlvs| {
        let Pdu::SubmitMultiResp(resp) = pdu.clone() else {
            unreachable!()
        };
        Pdu::SubmitMultiResp(SubmitMultiResp { tlvs, ..resp })
    });
    assert_eq!(
        with_body(SUBMIT_MULTI_RESP, &[]),
        Ok(Pdu::SubmitMultiResp(SubmitMultiResp::default()))
    );
}

#[test]
fn unknown_dest_flag_is_an_error() {
    for value in [0, 3, 0xFF] {
        let mut body = SUBMIT_MULTI[HEADER_LEN..].to_vec();
        body[DEST_FLAG] = value;
        let error = with_body(SUBMIT_MULTI, &body).unwrap_err();
        assert_eq!(
            error,
            DecodeError::InvalidValue {
                field: "dest_flag",
                value
            }
        );
        assert_eq!(
            error.to_string(),
            format!("field `dest_flag` has an invalid value: {value}")
        );
    }
}

#[test]
fn number_of_destinations_limits() {
    for count in [1, 254] {
        let pdu = multi(vec![address("1"); count]);
        let mut out = Vec::new();
        pdu.encode(1, &mut out).unwrap();
        assert_eq!(Pdu::decode(&out).unwrap().0, Pdu::SubmitMulti(pdu));
    }
    for actual in [0, 255, 256] {
        let mut out = Vec::new();
        let error = multi(vec![address("1"); actual])
            .encode(1, &mut out)
            .unwrap_err();
        assert_eq!(
            error,
            EncodeError::InvalidCount {
                field: "number_of_dests",
                min: 1,
                max: 254,
                actual
            }
        );
        assert_eq!(
            error.to_string(),
            format!("`number_of_dests` must be 1 to 254, got {actual}")
        );
        assert!(out.is_empty());
    }
}

#[test]
fn number_of_failures_limits() {
    let resp = |count| SubmitMultiResp {
        message_id: "1".into(),
        unsuccessful: vec![refused(1, 1, "1", 0x0B); count],
        tlvs: vec![],
    };
    for count in [0, 254] {
        let mut out = Vec::new();
        resp(count).encode(1, OK, &mut out).unwrap();
        assert_eq!(
            Pdu::decode(&out).unwrap().0,
            Pdu::SubmitMultiResp(resp(count))
        );
    }
    assert_eq!(
        resp(255).encode(1, OK, &mut Vec::new()),
        Err(EncodeError::InvalidCount {
            field: "no_unsuccess",
            min: 0,
            max: 254,
            actual: 255
        })
    );
}

#[test]
fn text_limits() {
    let field = |set: fn(&mut SubmitMulti, String)| {
        move |value| {
            let mut pdu = multi(vec![address("1")]);
            set(&mut pdu, value);
            Pdu::SubmitMulti(pdu)
        }
    };
    check_text_limit("service_type", 5, field(|p, v| p.service_type = v));
    check_text_limit("source_addr", 20, field(|p, v| p.source_addr = v));
    check_text_limit(
        "schedule_delivery_time",
        16,
        field(|p, v| p.schedule_delivery_time = v),
    );
    check_text_limit("validity_period", 16, field(|p, v| p.validity_period = v));
    check_text_limit("destination_addr", 20, |addr| {
        Pdu::SubmitMulti(multi(vec![address(&addr)]))
    });
    check_text_limit("dl_name", 20, |name| {
        Pdu::SubmitMulti(multi(vec![Destination::DistributionList(name)]))
    });
    check_text_limit("message_id", 64, |message_id| {
        Pdu::SubmitMultiResp(SubmitMultiResp {
            message_id,
            unsuccessful: vec![],
            tlvs: vec![],
        })
    });
    check_text_limit("destination_addr", 20, |addr| {
        Pdu::SubmitMultiResp(SubmitMultiResp {
            message_id: String::new(),
            unsuccessful: vec![refused(1, 1, &addr, 0x0B)],
            tlvs: vec![],
        })
    });
}

#[test]
fn short_message_limit() {
    let text = |len| SubmitMulti {
        short_message: vec![b'a'; len],
        ..multi(vec![address("1")])
    };
    let mut out = Vec::new();
    text(254).encode(1, &mut out).unwrap();
    assert_eq!(Pdu::decode(&out).unwrap().0, Pdu::SubmitMulti(text(254)));
    assert_eq!(
        text(255).encode(1, &mut Vec::new()),
        Err(EncodeError::MessageTooLong { actual: 255 })
    );
}

/// Every field goes from one PDU to the other.
#[test]
fn from_and_to_a_message() {
    let message = SubmitSm {
        service_type: "VMA".into(),
        source_addr_ton: 1,
        source_addr_npi: 2,
        source_addr: "123".into(),
        dest_addr_ton: 3,
        dest_addr_npi: 4,
        destination_addr: "456".into(),
        esm_class: EsmClass(5),
        protocol_id: 6,
        priority_flag: 7,
        schedule_delivery_time: "8".into(),
        validity_period: "9".into(),
        registered_delivery: RegisteredDelivery(10),
        replace_if_present_flag: 0,
        data_coding: DataCoding(11),
        sm_default_msg_id: 12,
        short_message: b"hi".to_vec(),
        tlvs: vec![Tlv::message_payload("x")],
    };
    let multi = SubmitMulti::from_message(message.clone(), ["456"]);
    let destination = Destination::Address {
        ton: 3,
        npi: 4,
        addr: "456".into(),
    };
    assert_eq!(multi.destinations, std::slice::from_ref(&destination));
    assert_eq!(multi.to_message(&destination), message);

    // Reserved in `submit_multi`.
    let replacing = SubmitSm {
        replace_if_present_flag: 1,
        ..message
    };
    let multi = SubmitMulti::from_message(replacing, ["456"]);
    assert_eq!(multi.replace_if_present_flag, 0);

    let status = CommandStatus::ESME_RINVDSTADR;
    assert_eq!(
        destination.refused(status),
        Some(UnsuccessfulSme {
            dest_addr_ton: 3,
            dest_addr_npi: 4,
            destination_addr: "456".into(),
            error_status_code: status,
        })
    );
    let list = Destination::DistributionList("staff".into());
    assert_eq!(list.refused(status), None);
    assert_eq!(multi.to_message(&list).destination_addr, "staff");
}
