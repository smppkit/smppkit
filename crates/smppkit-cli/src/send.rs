//! `smppkit send` — bind, submit one message, wait for its delivery receipts. Or
//! broadcast it to an area, and show its state.

use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::{Duration, Instant, timeout, timeout_at};

use smppkit::client::{Client, ClientError, Session};
use smppkit::codec::{
    BroadcastArea, BroadcastContentType, BroadcastSm, DataSm, QueryBroadcastSm, RegisteredDelivery,
    SmppVersion, SubmitSm, npi, ton,
};
use smppkit::receipt::DeliveryReceipt;
use smppkit::text::Encoding;

/// How long to wait for a response, then for the receipts.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);
/// How long to wait for `unbind_resp`: the message is already sent.
const UNBIND_TIMEOUT: Duration = Duration::from_secs(5);

/// What to send, from the command line.
pub struct Message {
    pub from: String,
    pub to: Destination,
    pub text: String,
}

pub enum Destination {
    Phone {
        number: String,
        /// Send a `data_sm` instead of a `submit_sm`.
        data_sm: bool,
        /// Version to ask for in the bind request.
        version: SmppVersion,
    },
    /// Name of an area to broadcast to, in SMPP 5.0.
    Area(String),
}

pub async fn run(
    stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    system_id: &str,
    password: &str,
    message: &Message,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut client = Client::new(stream)
        .bind_timeout(RESPONSE_TIMEOUT)
        .request_timeout(RESPONSE_TIMEOUT);
    client = match message.to {
        // The user knows what the SMSC takes, even if it does not say so.
        Destination::Area(_) => client
            .version(SmppVersion::V5_0)
            .assume_smsc_version(SmppVersion::V5_0),
        Destination::Phone {
            data_sm: true,
            version,
            ..
        } => client
            .version(version)
            .assume_smsc_version(SmppVersion::V3_4),
        Destination::Phone { version, .. } => client.version(version),
    };
    let session = client.bind_transceiver(system_id, password).await?;
    println!("bound in SMPP {}", session.version());
    match &message.to {
        Destination::Phone {
            number, data_sm, ..
        } => send(&session, message, number, *data_sm).await?,
        Destination::Area(area) => broadcast(&session, message, area).await?,
    }

    // Unbind cleanly before exiting.
    let _ = timeout(UNBIND_TIMEOUT, session.unbind()).await;
    Ok(())
}

/// Broadcasts the message once, and shows its state.
async fn broadcast(
    session: &Session,
    message: &Message,
    area: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let (source_addr_ton, source_addr_npi) = source_ton_npi(&message.from);
    let encoding = Encoding::for_text(&message.text);
    let payload = encoding.encode(&message.text).unwrap_or_default();
    let request = BroadcastSm {
        source_addr_ton,
        source_addr_npi,
        data_coding: encoding.data_coding(),
        ..BroadcastSm::new(
            &message.from,
            BroadcastArea::name(area),
            BroadcastContentType::INDEX,
            payload,
        )
    };
    let resp = session.broadcast(request).await?;
    println!("broadcast  message_id={:?}", resp.message_id);
    for (area, status) in resp.failed_areas() {
        let status = status.map_or("no reason given".to_owned(), |s| s.to_string());
        println!("refused area: {} ({status})", describe_area(&area));
    }

    let query = QueryBroadcastSm {
        message_id: resp.message_id,
        source_addr_ton,
        source_addr_npi,
        source_addr: message.from.clone(),
        tlvs: vec![],
    };
    let resp = session.query_broadcast(query).await?;
    match resp.state() {
        Some(state) => println!("state: {state:?}"),
        None => println!("state: not given"),
    }
    for (area, success) in resp.areas() {
        let success = success.map_or("unknown".to_owned(), |s| format!("{s}%"));
        println!("area: {} success={success}", describe_area(&area));
    }
    Ok(())
}

/// Submits the message to a phone, and waits for its receipts.
async fn send(
    session: &Session,
    message: &Message,
    number: &str,
    data_sm: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let delivers = session.delivers();

    let (source_ton, source_npi) = source_ton_npi(&message.from);
    let parts = SubmitSm::new(&message.from, number, "")
        .source_ton_npi(source_ton, source_npi)
        .dest_ton_npi(ton::INTERNATIONAL, npi::ISDN)
        .registered_delivery(RegisteredDelivery::RECEIPT)
        .split_text(&message.text, message_reference())?;
    let total = parts.len();
    if total > 1 {
        println!("long message: {total} parts");
    }
    for part in parts {
        let message_id = submit(session, part, data_sm).await?;
        println!("submitted  message_id={message_id:?}");
    }

    // One receipt per part, in a `deliver_sm` or a `data_sm`.
    println!("waiting for {total} delivery receipt(s)...");
    let deadline = Instant::now() + RESPONSE_TIMEOUT;
    let mut receipts = 0;
    while receipts < total {
        let sm = timeout_at(deadline, delivers.recv())
            .await
            .map_err(|_| format!("timeout: {receipts}/{total} receipts"))?
            .ok_or_else(|| format!("connection closed: {receipts}/{total} receipts"))?;
        // Not compared with message_id: some SMSCs write it in another base in
        // receipts.
        if let Some(receipt) = sm.delivery_receipt() {
            receipts += 1;
            println!("receipt: {}", describe_receipt(&receipt));
        } else {
            println!(
                "message (not a receipt): {:?}",
                String::from_utf8_lossy(sm.content())
            );
        }
    }
    Ok(())
}

/// Sends one part and returns its `message_id`.
async fn submit(session: &Session, part: SubmitSm, data_sm: bool) -> Result<String, ClientError> {
    if data_sm {
        let resp = session.submit_data(data_sm_from(part)).await?;
        return Ok(resp.message_id);
    }
    Ok(session.submit(part).await?.message_id)
}

// ── helpers ───────────────────────────────────────────────────────────────────

/// TON and NPI that fit a source address. Up to 6 digits, it is a short code.
fn source_ton_npi(from: &str) -> (u8, u8) {
    let is_number = from
        .strip_prefix('+')
        .unwrap_or(from)
        .bytes()
        .all(|b| b.is_ascii_digit());
    match from.len() {
        0 => (ton::UNKNOWN, npi::UNKNOWN),
        _ if !is_number => (ton::ALPHANUMERIC, npi::UNKNOWN),
        1..=6 => (ton::NETWORK_SPECIFIC, npi::UNKNOWN),
        _ => (ton::INTERNATIONAL, npi::ISDN),
    }
}

/// Reference shared by the parts of a long message. Taken from the clock, so
/// that two runs in a row are unlikely to use the same one.
fn message_reference() -> u8 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos().to_be_bytes()[1])
}

/// Name of an area, or the number of its format if it has none.
pub fn describe_area(area: &BroadcastArea) -> String {
    match area.format {
        BroadcastArea::NAME => format!("{:?}", String::from_utf8_lossy(&area.details)),
        format => format!("<format {format}>"),
    }
}

fn describe_receipt(receipt: &DeliveryReceipt) -> String {
    let mut line = format!("message_id={:?}", receipt.message_id);
    if let Some(state) = &receipt.state {
        line += &format!(" state={state:?}");
    }
    if let Some(error) = &receipt.error {
        line += &format!(" err={error}");
    }
    if let Some(date) = &receipt.done_date {
        line += &format!(" done={date}");
    }
    line
}

/// The same message as a `data_sm`, with the text in `message_payload`.
fn data_sm_from(sm: SubmitSm) -> DataSm {
    DataSm {
        source_addr_ton: sm.source_addr_ton,
        source_addr_npi: sm.source_addr_npi,
        dest_addr_ton: sm.dest_addr_ton,
        dest_addr_npi: sm.dest_addr_npi,
        esm_class: sm.esm_class,
        registered_delivery: sm.registered_delivery,
        data_coding: sm.data_coding,
        ..DataSm::new(sm.source_addr, sm.destination_addr, sm.short_message)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smppkit::codec::{CommandStatus, DataSmResp, EsmClass, Pdu, SubmitSmResp};
    use smppkit::testkit::{MockEvent, MockSmsc};
    use tokio::net::TcpStream;

    #[test]
    fn source_ton_npi_fits_the_address() {
        for (from, expected) in [
            ("", (0, 0)),
            ("MyShop", (5, 0)),
            ("Shop24", (5, 0)),
            ("12345", (3, 0)),
            ("123456", (3, 0)),
            ("1234567", (1, 1)),
            ("33612345678", (1, 1)),
            ("+33612345678", (1, 1)),
        ] {
            assert_eq!(source_ton_npi(from), expected, "{from}");
        }
    }

    fn message(text: &str, data_sm: bool) -> Message {
        Message {
            from: "12345".into(),
            to: Destination::Phone {
                number: "33600000000".into(),
                data_sm,
                version: SmppVersion::V3_4,
            },
            text: text.into(),
        }
    }

    /// Sends a message to a mock that answers each part with a receipt.
    async fn send_to_mock(message: &Message) -> MockSmsc {
        let smsc = MockSmsc::start().await;
        let mut events = smsc.events();
        let stream = TcpStream::connect(smsc.addr()).await.unwrap();
        let receipts = async {
            while let Some(event) = events.recv().await {
                if let MockEvent::Sent {
                    pdu:
                        Pdu::SubmitSmResp(SubmitSmResp { message_id, .. })
                        | Pdu::DataSmResp(DataSmResp { message_id, .. }),
                    ..
                } = event
                {
                    smsc.deliver_receipt(&message_id).await.unwrap();
                }
            }
        };
        tokio::select! {
            result = run(stream, "esme", "secret", message) => result.unwrap(),
            () = receipts => unreachable!(),
        }
        smsc
    }

    #[tokio::test]
    async fn each_part_gets_its_receipt() {
        let long = "ê".repeat(200);
        for data_sm in [false, true] {
            for (text, parts) in [("Hello", 1), (long.as_str(), 3)] {
                let submitted = send_to_mock(&message(text, data_sm)).await.submitted();
                assert_eq!(submitted.len(), parts);
                for part in submitted {
                    assert_eq!(part.data_sm, data_sm);
                    assert_eq!((part.source_addr_ton, part.source_addr_npi), (3, 0));
                    assert_eq!((part.dest_addr_ton, part.dest_addr_npi), (1, 1));
                    assert_eq!(part.destination_addr, "33600000000");
                    assert_eq!(
                        part.esm_class,
                        if parts > 1 {
                            EsmClass::UDHI
                        } else {
                            EsmClass::DEFAULT
                        }
                    );
                    assert!(!part.short_message.is_empty());
                }
            }
        }
    }

    #[tokio::test]
    async fn broadcast_to_an_area() {
        let to_area = Message {
            from: "12345".into(),
            to: Destination::Area("Paris".into()),
            text: "ê".into(),
        };
        let smsc = MockSmsc::start().await;
        let stream = TcpStream::connect(smsc.addr()).await.unwrap();
        run(stream, "esme", "secret", &to_area).await.unwrap();
        let broadcasts = smsc.broadcasts();
        let sent = &broadcasts[0].broadcast;
        assert_eq!(sent.areas(), [BroadcastArea::name("Paris")]);
        assert_eq!((sent.source_addr_ton, sent.source_addr_npi), (3, 0));
        assert_eq!(
            Encoding::from_data_coding(sent.data_coding)
                .unwrap()
                .decode(sent.content()),
            "ê"
        );

        // An SMSC that says it is older gets nothing.
        let smsc = MockSmsc::start_v34().await;
        let stream = TcpStream::connect(smsc.addr()).await.unwrap();
        let error = run(stream, "esme", "secret", &to_area).await.unwrap_err();
        assert!(error.to_string().contains("SMPP 5.0"), "{error}");
        assert!(smsc.broadcasts().is_empty());
    }

    #[tokio::test]
    async fn failures_are_reported() {
        let smsc = MockSmsc::start().await;
        smsc.on_submit().reply(CommandStatus::ESME_RTHROTTLED);
        smsc.on_submit_data().disconnect();
        for (data_sm, expected) in [(false, "ESME_RTHROTTLED"), (true, "connection closed")] {
            let stream = TcpStream::connect(smsc.addr()).await.unwrap();
            let error = run(stream, "esme", "secret", &message("hi", data_sm))
                .await
                .unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }
}
