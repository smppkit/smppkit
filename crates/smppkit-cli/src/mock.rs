//! `smppkit mock` — logging mock SMSC with interactive stdin commands.
//!
//! The SMSC itself is [`MockSmsc`] from the `testkit` feature; this module only
//! prints its events and forwards the stdin commands.
//!
//! Stdin commands:
//! - `receipt <message_id>` — send a receipt to the ESME that submitted
//!   the message, now or after its next bind.
//! - `congestion <0-100|off>` — give this load to the SMPP 5.0 ESMEs, in the
//!   responses to their messages.
//! - `help`                 — list commands.

use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, BufReader};

use smppkit::codec::{
    BroadcastArea, DataCoding, DataSmResp, Pdu, SubmitMultiResp, SubmitSm, SubmitSmResp,
};
use smppkit::privacy::{mask_number, mask_receipt_text};
use smppkit::receipt::DeliveryReceipt;
use smppkit::testkit::{MockEvent, MockSmsc};
use smppkit::text::Encoding;
use smppkit::tokio_rustls::rustls::ServerConfig;

use crate::script::Script;
use crate::send::describe_area;

/// What to hide in the log.
#[derive(Debug, Clone, Copy, Default)]
pub struct Mask {
    /// How many digits at the end of phone numbers.
    pub digits: usize,
    /// Message texts, also in the receipts sent to the ESME.
    pub text: bool,
}

pub async fn run(
    host: &str,
    port: u16,
    tls: Option<Arc<ServerConfig>>,
    mask: Mask,
    script: Option<Script>,
) -> Result<(), Box<dyn std::error::Error>> {
    let addr = format!("{host}:{port}");
    let (smsc, security) = match tls {
        Some(config) => (MockSmsc::start_tls_on(addr, config).await?, " (TLS)"),
        None => (MockSmsc::start_on(addr).await?, ""),
    };
    smsc.mask_receipt_text(mask.text);
    if let Some(script) = &script {
        script.apply(&smsc);
    }
    let mut events = smsc.events();
    println!("mock SMSC listening on {}{security}", smsc.addr());
    if let Some(script) = &script {
        println!("script: {} rule(s)", script.len());
    }
    println!("stdin commands: receipt <message_id> | congestion <0-100|off> | help");

    let mut lines = BufReader::new(tokio::io::stdin()).lines();

    loop {
        tokio::select! {
            line = lines.next_line() => match line {
                Ok(Some(line)) => handle_stdin(&line, &smsc).await,
                _ => return Ok(()), // stdin closed
            },
            Some(event) = events.recv() => println!("{}", describe(&event, mask)),
        }
    }
}

async fn handle_stdin(line: &str, smsc: &MockSmsc) {
    let mut parts = line.split_whitespace();
    match parts.next() {
        Some("receipt") => {
            let Some(id) = parts.next() else {
                eprintln!("usage: receipt <message_id>");
                return;
            };
            if let Err(e) = smsc.deliver_receipt(id).await {
                eprintln!("[mock] receipt: {e}");
            }
        }
        Some("congestion") => match parse_congestion(parts.next()) {
            Some(percentage) => smsc.congestion_state(percentage),
            None => eprintln!("usage: congestion <0-100|off>"),
        },
        Some("help") | Some("?") => {
            println!("commands:");
            println!(
                "  receipt <message_id>    send a delivery receipt, now or after the next bind"
            );
            println!("  congestion <0-100|off>  give this load to the SMPP 5.0 ESMEs");
            println!("  help                    show this message");
        }
        Some(cmd) => eprintln!("[mock] unknown command {cmd:?}  (try: help)"),
        None => {}
    }
}

/// Reads the argument of `congestion`. `Some(None)`: do not give the load anymore.
fn parse_congestion(arg: Option<&str>) -> Option<Option<u8>> {
    match arg? {
        "off" => Some(None),
        arg => arg.parse().ok().filter(|p| *p <= 100).map(Some),
    }
}

/// One log line per event (two for an accepted message). Never prints
/// passwords.
fn describe(event: &MockEvent, mask: Mask) -> String {
    match event {
        MockEvent::Connected { peer } => format!("[{peer}] connected"),
        MockEvent::Received { peer, pdu, .. } => {
            format!("[{peer}] ← {}", describe_pdu(pdu, mask))
        }
        MockEvent::Sent {
            peer, pdu, status, ..
        } => {
            let mut line = format!("[{peer}] → {}", describe_pdu(pdu, mask));
            if !status.is_ok() {
                line += &format!("  command_status={status}");
            } else if let Pdu::SubmitSmResp(SubmitSmResp { message_id, .. })
            | Pdu::SubmitMultiResp(SubmitMultiResp { message_id, .. })
            | Pdu::DataSmResp(DataSmResp { message_id, .. }) = pdu
            {
                line +=
                    &format!("\n  hint: type  receipt {message_id}  to send a delivery receipt");
            }
            line
        }
        MockEvent::DecodeFailed { peer, error } => format!("[{peer}] ← <decode error: {error}>"),
        MockEvent::UnexpectedResponse {
            peer,
            sequence_number,
        } => {
            format!("[{peer}] unexpected response to a receipt, sequence_number={sequence_number}")
        }
        MockEvent::ReceiptQueued {
            system_id,
            message_id,
        } => format!("receipt {message_id} waits for {system_id:?} to bind as RX or TRX"),
        MockEvent::TlsFailed { peer, error } => format!("[{peer}] TLS handshake failed: {error}"),
        MockEvent::Disconnected { peer } => format!("[{peer}] disconnected"),
        other => format!("{other:?}"),
    }
}

fn describe_pdu(pdu: &Pdu, mask: Mask) -> String {
    match pdu {
        Pdu::BindTransmitter(b) => format!("bind_transmitter  system_id={:?}", b.system_id),
        Pdu::BindReceiver(b) => format!("bind_receiver  system_id={:?}", b.system_id),
        Pdu::BindTransceiver(b) => format!("bind_transceiver  system_id={:?}", b.system_id),
        Pdu::BindTransmitterResp(r) => {
            format!("bind_transmitter_resp  system_id={:?}", r.system_id)
        }
        Pdu::BindReceiverResp(r) => format!("bind_receiver_resp  system_id={:?}", r.system_id),
        Pdu::BindTransceiverResp(r) => {
            format!("bind_transceiver_resp  system_id={:?}", r.system_id)
        }
        Pdu::SubmitSm(sm) => format!(
            "submit_sm  from={:?} to={:?} msg={:?}",
            mask_number(&sm.source_addr, mask.digits),
            mask_number(&sm.destination_addr, mask.digits),
            if mask.text {
                "XXXXX".to_owned()
            } else {
                message_text(sm)
            }
        ),
        Pdu::SubmitSmResp(r) => format!("submit_sm_resp  message_id={:?}", r.message_id),
        Pdu::DeliverSm(sm) => format!(
            "deliver_sm  from={:?} to={:?} msg={:?}",
            mask_number(&sm.source_addr, mask.digits),
            mask_number(&sm.destination_addr, mask.digits),
            if mask.text {
                masked_deliver_text(sm)
            } else {
                message_text(sm)
            }
        ),
        Pdu::DeliverSmResp(_) => "deliver_sm_resp".to_owned(),
        Pdu::Unbind(_) => "unbind".to_owned(),
        Pdu::UnbindResp(_) => "unbind_resp".to_owned(),
        Pdu::GenericNack(_) => "generic_nack".to_owned(),
        Pdu::EnquireLink(_) => "enquire_link".to_owned(),
        Pdu::EnquireLinkResp(_) => "enquire_link_resp".to_owned(),
        Pdu::DataSm(data) => {
            let sm = SubmitSm::from(data.clone());
            format!(
                "data_sm  from={:?} to={:?} msg={:?}",
                mask_number(&sm.source_addr, mask.digits),
                mask_number(&sm.destination_addr, mask.digits),
                match mask.text {
                    // Sent by the mock, or by an ESME like a `submit_sm`.
                    true if sm.delivery_receipt().is_some() => masked_deliver_text(&sm),
                    true => "XXXXX".to_owned(),
                    false => message_text(&sm),
                }
            )
        }
        Pdu::DataSmResp(r) => format!("data_sm_resp  message_id={:?}", r.message_id),
        Pdu::QuerySm(q) => format!("query_sm  message_id={:?}", q.message_id),
        Pdu::QuerySmResp(r) => format!(
            "query_sm_resp  message_id={:?} state={:?}",
            r.message_id,
            r.state()
        ),
        Pdu::CancelSm(c) => format!("cancel_sm  message_id={:?}", c.message_id),
        Pdu::CancelSmResp(_) => "cancel_sm_resp".to_owned(),
        Pdu::ReplaceSm(r) => format!("replace_sm  message_id={:?}", r.message_id),
        Pdu::ReplaceSmResp(_) => "replace_sm_resp".to_owned(),
        Pdu::SubmitMulti(m) => format!(
            "submit_multi  from={:?} destinations={}",
            mask_number(&m.source_addr, mask.digits),
            m.destinations.len()
        ),
        Pdu::SubmitMultiResp(r) => format!(
            "submit_multi_resp  message_id={:?} refused={}",
            r.message_id,
            r.unsuccessful.len()
        ),
        Pdu::BroadcastSm(b) => format!(
            "broadcast_sm  from={:?} areas={} msg={:?}",
            mask_number(&b.source_addr, mask.digits),
            describe_areas(&b.areas()),
            if mask.text {
                "XXXXX".to_owned()
            } else {
                decode_text(b.data_coding, b.content())
            }
        ),
        Pdu::BroadcastSmResp(r) => format!("broadcast_sm_resp  message_id={:?}", r.message_id),
        Pdu::QueryBroadcastSm(q) => format!("query_broadcast_sm  message_id={:?}", q.message_id),
        Pdu::QueryBroadcastSmResp(r) => format!(
            "query_broadcast_sm_resp  message_id={:?} state={:?}",
            r.message_id,
            r.state()
        ),
        Pdu::CancelBroadcastSm(c) => format!("cancel_broadcast_sm  message_id={:?}", c.message_id),
        Pdu::CancelBroadcastSmResp(_) => "cancel_broadcast_sm_resp".to_owned(),
        Pdu::Outbind(o) => format!("outbind  system_id={:?}", o.system_id),
        Pdu::AlertNotification(a) => format!(
            "alert_notification  from={:?}",
            mask_number(&a.source_addr, mask.digits)
        ),
        Pdu::Unknown { header, .. } => format!("<unsupported PDU {:?}>", header.command_id),
    }
}

/// Readable text of a message, without its user data header.
fn message_text(sm: &SubmitSm) -> String {
    let mut bytes = sm.content();
    if sm.esm_class.has_udh() {
        let header_len = bytes.first().map_or(0, |&len| usize::from(len) + 1);
        bytes = bytes.get(header_len..).unwrap_or_default();
    }
    decode_text(sm.data_coding, bytes)
}

fn decode_text(data_coding: DataCoding, bytes: &[u8]) -> String {
    match Encoding::from_data_coding(data_coding) {
        Some(encoding) => encoding.decode(bytes),
        None => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn describe_areas(areas: &[BroadcastArea]) -> String {
    let areas: Vec<String> = areas.iter().map(describe_area).collect();
    format!("[{}]", areas.join(", "))
}

/// Text of a `deliver_sm` to log when texts are hidden: a receipt keeps its other
/// fields, anything else is hidden entirely.
fn masked_deliver_text(sm: &SubmitSm) -> String {
    let text = message_text(sm);
    match DeliveryReceipt::parse_text(text.as_bytes()) {
        Some(DeliveryReceipt { text: Some(_), .. }) => {
            String::from_utf8_lossy(&mask_receipt_text(text.as_bytes())).into_owned()
        }
        _ => "XXXXX".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smppkit::codec::{
        AlertNotification, BindBody, BroadcastContentType, BroadcastSm, CommandStatus, DataSm,
        EsmClass, Outbind, SubmitMulti, SubmitSmResp,
    };

    #[test]
    fn message_text_is_readable() {
        let text = "ê".repeat(80);
        let parts = SubmitSm::default().split_text(&text, 1).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts.iter().map(message_text).collect::<String>(), text);

        // A header longer than the message does not panic.
        let broken = SubmitSm {
            esm_class: EsmClass::UDHI,
            short_message: vec![0xFF, 0x00],
            ..Default::default()
        };
        assert_eq!(message_text(&broken), "");
    }

    /// No receipt can be sent for a message that was refused.
    #[test]
    fn receipt_hint_only_for_accepted_messages() {
        let sent = |message_id: &str, status| {
            let event = MockEvent::Sent {
                peer: "127.0.0.1:1".parse().unwrap(),
                pdu: Pdu::SubmitSmResp(SubmitSmResp {
                    message_id: message_id.into(),
                    tlvs: vec![],
                }),
                sequence_number: 1,
                status,
            };
            describe(&event, Mask::default())
        };
        assert!(sent("7", CommandStatus::ESME_ROK).contains("receipt 7"));
        let refused = sent("", CommandStatus::ESME_RTHROTTLED);
        assert!(refused.contains("command_status=0x00000058"), "{refused}");
        assert!(!refused.contains("hint"), "{refused}");
    }

    #[test]
    fn password_is_never_logged() {
        let event = MockEvent::Received {
            peer: "127.0.0.1:1".parse().unwrap(),
            pdu: Pdu::BindTransceiver(BindBody {
                system_id: "esme".into(),
                password: "s3cret".into(),
                system_type: String::new(),
                interface_version: 0x34,
                addr_ton: 0,
                addr_npi: 0,
                address_range: String::new(),
            }),
            sequence_number: 1,
            status: CommandStatus::ESME_ROK,
        };
        let line = describe(&event, Mask::default());
        assert!(line.contains("esme"), "{line}");
        assert!(!line.contains("s3cret"), "{line}");
    }

    /// No password either, whatever the mask.
    #[test]
    fn numbers_are_masked_in_the_other_pdus() {
        let mask = Mask {
            digits: 5,
            text: false,
        };
        let data = DataSm::new("12345678", "33612345678", b"hi");
        let multi = SubmitMulti {
            source_addr: "12345678".into(),
            ..Default::default()
        };
        let alert = AlertNotification {
            source_addr: "33612345678".into(),
            ..Default::default()
        };
        let outbind = Outbind {
            system_id: "smsc".into(),
            password: "s3cret".into(),
        };
        for (pdu, expected) in [
            (
                Pdu::DataSm(data),
                r#"data_sm  from="123XXXXX" to="336123XXXXX" msg="hi""#,
            ),
            (
                Pdu::SubmitMulti(multi),
                r#"submit_multi  from="123XXXXX" destinations=0"#,
            ),
            (
                Pdu::AlertNotification(alert),
                r#"alert_notification  from="336123XXXXX""#,
            ),
            (Pdu::Outbind(outbind), r#"outbind  system_id="smsc""#),
        ] {
            assert_eq!(describe_pdu(&pdu, mask), expected);
        }
    }

    #[test]
    fn numbers_are_masked_on_demand() {
        let sm = SubmitSm::new("12345678", "33612345678", b"hi");
        for pdu in [Pdu::SubmitSm(sm.clone()), Pdu::DeliverSm(sm)] {
            let event = MockEvent::Received {
                peer: "127.0.0.1:1".parse().unwrap(),
                pdu,
                sequence_number: 1,
                status: CommandStatus::ESME_ROK,
            };
            let line = describe(&event, Mask::default());
            assert!(
                line.contains(r#"from="12345678" to="33612345678" msg="hi""#),
                "{line}"
            );
            let mask = Mask {
                digits: 5,
                text: false,
            };
            let line = describe(&event, mask);
            assert!(
                line.contains(r#"from="123XXXXX" to="336123XXXXX" msg="hi""#),
                "{line}"
            );
        }
    }

    #[test]
    fn texts_are_masked_on_demand() {
        let mask = Mask {
            digits: 0,
            text: true,
        };
        let sm = |text: &str| SubmitSm::new("1", "2", text);
        for (pdu, expected) in [
            (Pdu::SubmitSm(sm("secret")), r#"msg="XXXXX""#),
            (Pdu::SubmitSm(sm("id:1 text:secret")), r#"msg="XXXXX""#),
            (Pdu::DeliverSm(sm("secret")), r#"msg="XXXXX""#),
            (
                Pdu::DeliverSm(sm("id:1 stat:DELIVRD text:secret")),
                r#"msg="id:1 stat:DELIVRD text:XXXXX""#,
            ),
        ] {
            let line = describe_pdu(&pdu, mask);
            assert!(line.ends_with(expected), "{line}");
            assert!(describe_pdu(&pdu, Mask::default()).contains("secret"));
        }
    }

    #[test]
    fn data_sm_texts_are_masked_on_demand() {
        let mask = Mask {
            digits: 0,
            text: true,
        };
        let receipt = DataSm {
            esm_class: EsmClass::DELIVERY_RECEIPT,
            ..DataSm::new("1", "2", "id:1 stat:DELIVRD text:secret")
        };
        for (data, hidden) in [
            (DataSm::new("1", "2", "secret"), r#"msg="XXXXX""#),
            (receipt, r#"msg="id:1 stat:DELIVRD text:XXXXX""#),
        ] {
            let pdu = Pdu::DataSm(data);
            assert!(describe_pdu(&pdu, Mask::default()).contains("secret"));
            let line = describe_pdu(&pdu, mask);
            assert!(line.contains(hidden), "{line}");
        }
    }

    #[test]
    fn broadcast_is_described_and_masked() {
        let area = BroadcastArea::name("Paris");
        let other = BroadcastArea {
            format: BroadcastArea::POLYGON,
            details: vec![1],
        };
        let broadcast =
            BroadcastSm::new("12345678", area, BroadcastContentType::WEATHER, "hi").area(other);
        let pdu = Pdu::BroadcastSm(broadcast);
        assert_eq!(
            describe_pdu(&pdu, Mask::default()),
            r#"broadcast_sm  from="12345678" areas=["Paris", <format 2>] msg="hi""#
        );
        let mask = Mask {
            digits: 5,
            text: true,
        };
        assert_eq!(
            describe_pdu(&pdu, mask),
            r#"broadcast_sm  from="123XXXXX" areas=["Paris", <format 2>] msg="XXXXX""#
        );
    }

    #[test]
    fn congestion_argument() {
        for (arg, expected) in [
            (Some("0"), Some(Some(0))),
            (Some("100"), Some(Some(100))),
            (Some("off"), Some(None)),
            (Some("101"), None),
            (Some("-1"), None),
            (None, None),
        ] {
            assert_eq!(parse_congestion(arg), expected, "{arg:?}");
        }
    }

    #[test]
    fn receipt_hint_for_a_data_sm() {
        let event = MockEvent::Sent {
            peer: "127.0.0.1:1".parse().unwrap(),
            pdu: Pdu::DataSmResp(DataSmResp {
                message_id: "7".into(),
                tlvs: vec![],
            }),
            sequence_number: 1,
            status: CommandStatus::ESME_ROK,
        };
        assert!(describe(&event, Mask::default()).contains("receipt 7"));
    }
}
