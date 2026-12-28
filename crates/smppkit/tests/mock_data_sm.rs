//! `data_sm` with [`MockSmsc`]: messages, receipts and scripted answers.

use std::time::Duration;

use smppkit::client::{Client, ClientError, Session};
use smppkit::codec::{
    BindBody, CommandStatus, DataSm, DataSmResp, DeliverSmResp, EsmClass, Pdu, RegisteredDelivery,
    SmppVersion, SubmitSm, Tlv,
};
use smppkit::receipt::MessageState;
use smppkit::testkit::{MockError, MockEvent, MockEvents, MockSmsc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const OK: CommandStatus = CommandStatus::ESME_ROK;

fn data(text: &str) -> DataSm {
    DataSm {
        source_addr_ton: 5,
        dest_addr_ton: 1,
        dest_addr_npi: 1,
        registered_delivery: RegisteredDelivery(1),
        ..DataSm::new("MyShop", "33600000000", text)
    }
}

async fn client(smsc: &MockSmsc) -> Client<TcpStream> {
    Client::connect(smsc.addr()).await.unwrap()
}

async fn session(smsc: &MockSmsc) -> Session {
    client(smsc)
        .await
        .bind_transceiver("esme", "pw")
        .await
        .unwrap()
}

/// Next receipt sent by the mock, as a PDU.
async fn next_receipt(events: &mut MockEvents) -> Pdu {
    let next = async {
        loop {
            if let MockEvent::Sent {
                pdu: pdu @ (Pdu::DataSm(_) | Pdu::DeliverSm(_)),
                ..
            } = events.recv().await.unwrap()
            {
                return pdu;
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(5), next)
        .await
        .expect("a receipt should be sent")
}

/// A `data_sm` is recorded, and its receipt is another `data_sm`. A `submit_sm`
/// on the same session still gets a `deliver_sm`.
#[tokio::test]
async fn a_data_sm_gets_its_receipt_in_a_data_sm() {
    let smsc = MockSmsc::start().await;
    let session = session(&smsc).await;
    let delivers = session.delivers();
    let id = session.submit_data(data("Hello")).await.unwrap().message_id;
    let sm = SubmitSm::new("MyShop", "33600000000", "Hi");
    let other = session.submit(sm).await.unwrap().message_id;
    assert_eq!((id.as_str(), other.as_str()), ("1", "2"));

    let submitted = smsc.submitted();
    assert!(submitted[0].data_sm && !submitted[1].data_sm);
    assert_eq!(submitted[0].system_id, "esme");
    assert_eq!(submitted[0].short_message, b"Hello");
    assert_eq!(submitted[0].source_addr, "MyShop");

    let mut events = smsc.events();
    smsc.deliver_receipt(&id).await.unwrap();
    let Pdu::DataSm(sent) = next_receipt(&mut events).await else {
        panic!("expected a data_sm");
    };
    assert_eq!(sent.esm_class, EsmClass(0x04));
    assert_eq!(
        (sent.source_addr_ton, sent.source_addr_npi, sent.source_addr),
        (1, 1, "33600000000".into())
    );
    assert_eq!(
        (
            sent.dest_addr_ton,
            sent.dest_addr_npi,
            sent.destination_addr
        ),
        (5, 0, "MyShop".into())
    );
    let value = |tag| &sent.tlvs.iter().find(|t| t.tag == tag).unwrap().value[..];
    assert_eq!(value(Tlv::RECEIPTED_MESSAGE_ID), b"1\0");
    assert_eq!(value(Tlv::MESSAGE_STATE), [2]);

    let receipt = delivers.recv().await.unwrap().delivery_receipt().unwrap();
    assert_eq!(receipt.message_id, id);
    assert_eq!(receipt.state, Some(MessageState::Delivered));
    assert_eq!(receipt.text.as_deref(), Some(&b"Hello"[..]));

    smsc.deliver_receipt(&other).await.unwrap();
    assert!(matches!(next_receipt(&mut events).await, Pdu::DeliverSm(_)));
}

#[tokio::test]
async fn receipt_text_is_masked() {
    let smsc = MockSmsc::start().await;
    let session = session(&smsc).await;
    session.submit_data(data("secret")).await.unwrap();
    smsc.mask_receipt_text(true);
    smsc.deliver_receipt("1").await.unwrap();
    let sm = session.delivers().recv().await.unwrap();
    let receipt = sm.delivery_receipt().unwrap();
    assert_eq!(receipt.text.as_deref(), Some(&b"XXXXX"[..]));
}

/// The receipt waits for the next bind of the ESME.
#[tokio::test]
async fn receipt_after_a_reconnection() {
    let smsc = MockSmsc::start().await;
    let first = session(&smsc).await;
    first.submit_data(data("Hello")).await.unwrap();
    first.unbind().await.unwrap();
    smsc.deliver_receipt("1").await.unwrap();

    let receiver = client(&smsc).await.bind_receiver("esme", "pw").await;
    let sm = receiver.unwrap().delivers().recv().await.unwrap();
    assert_eq!(sm.delivery_receipt().unwrap().message_id, "1");
}

/// `data_sm` does not exist in 3.3: such a session never gets the receipt.
#[tokio::test]
async fn no_data_sm_receipt_on_a_33_session() {
    let smsc = MockSmsc::start().await;
    let first = session(&smsc).await;
    first.submit_data(data("Hello")).await.unwrap();
    first.unbind().await.unwrap();

    let old = client(&smsc).await.version(SmppVersion::V3_3);
    let _old = old.bind_receiver("esme", "pw").await.unwrap();
    let mut events = smsc.events();
    smsc.deliver_receipt("1").await.unwrap();
    assert!(matches!(
        events.recv().await.unwrap(),
        MockEvent::ReceiptQueued { .. }
    ));
    let sm = session(&smsc).await.delivers().recv().await.unwrap();
    assert_eq!(sm.delivery_receipt().unwrap().message_id, "1");
}

#[tokio::test]
async fn scripted_answers() {
    let smsc = MockSmsc::start().await;
    smsc.on_submit_data()
        .nth(1)
        .reply(CommandStatus::ESME_RTHROTTLED);
    smsc.on_submit_data().nth(3).disconnect();
    let session = session(&smsc).await;

    // A `submit_sm` does not count.
    session.submit(SubmitSm::new("1", "2", "x")).await.unwrap();
    assert!(matches!(
        session.submit_data(data("a")).await,
        Err(ClientError::Rejected(CommandStatus::ESME_RTHROTTLED))
    ));
    session.submit_data(data("b")).await.unwrap();
    assert!(matches!(
        session.submit_data(data("c")).await,
        Err(ClientError::Closed)
    ));
    let texts: Vec<_> = smsc
        .submitted()
        .into_iter()
        .map(|m| m.short_message)
        .collect();
    assert_eq!(texts, [b"x", b"b", b"c"]);
}

/// The address limits of a `data_sm` are higher than those of a `submit_sm`.
#[tokio::test]
async fn receipt_for_a_long_address() {
    let smsc = MockSmsc::start().await;
    let session = session(&smsc).await;
    let long = DataSm::new("1".repeat(64), "2", "x");
    session.submit_data(long).await.unwrap();
    smsc.deliver_receipt("1").await.unwrap();
    let sm = session.delivers().recv().await.unwrap();
    assert_eq!(sm.destination_addr.len(), 64);
    assert!(matches!(
        smsc.deliver_receipt("2").await,
        Err(MockError::UnknownMessageId)
    ));
}

// ── by hand ───────────────────────────────────────────────────────────────────

struct Esme(TcpStream);

impl Esme {
    async fn exchange(&mut self, pdu: Pdu, seq: u32) -> (Pdu, u32, CommandStatus) {
        self.send(pdu, seq).await;
        self.recv().await
    }

    async fn send(&mut self, pdu: Pdu, seq: u32) {
        let mut buf = Vec::new();
        pdu.encode(seq, OK, &mut buf).unwrap();
        self.0.write_all(&buf).await.unwrap();
    }

    async fn recv(&mut self) -> (Pdu, u32, CommandStatus) {
        let read = async {
            let mut buf = vec![0; 16];
            self.0.read_exact(&mut buf).await.unwrap();
            let len = u32::from_be_bytes(buf[..4].try_into().unwrap());
            buf.resize(usize::try_from(len).unwrap(), 0);
            self.0.read_exact(&mut buf[16..]).await.unwrap();
            Pdu::decode(&buf).unwrap()
        };
        tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .expect("the mock sent nothing")
    }
}

async fn esme(smsc: &MockSmsc) -> Esme {
    Esme(TcpStream::connect(smsc.addr()).await.unwrap())
}

fn bind_body(interface_version: u8) -> BindBody {
    BindBody {
        system_id: "esme".into(),
        password: "pw".into(),
        system_type: String::new(),
        interface_version,
        addr_ton: 0,
        addr_npi: 0,
        address_range: String::new(),
    }
}

/// Refused with a `data_sm_resp`, or with a `generic_nack` in 3.3, where the
/// command does not exist.
#[tokio::test]
async fn forbidden_data_sm() {
    let smsc = MockSmsc::start().await;
    let request = || Pdu::DataSm(data("x"));
    let refused = Pdu::DataSmResp(DataSmResp::default());
    let status = CommandStatus::ESME_RINVBNDSTS;

    let mut unbound = esme(&smsc).await;
    let answer = unbound.exchange(request(), 1).await;
    assert_eq!(answer, (refused.clone(), 1, status));

    let mut receiver = esme(&smsc).await;
    let bind = Pdu::BindReceiver(bind_body(0x34));
    receiver.exchange(bind, 1).await;
    let answer = receiver.exchange(request(), 2).await;
    assert_eq!(answer, (refused, 2, status));

    let mut old = esme(&smsc).await;
    let bind = Pdu::BindTransmitter(bind_body(0x33));
    old.exchange(bind, 1).await;
    let (pdu, seq, status) = old.exchange(request(), 2).await;
    assert!(matches!(pdu, Pdu::GenericNack(_)));
    assert_eq!((seq, status), (2, CommandStatus::ESME_RINVCMDID));
    assert!(smsc.submitted().is_empty());
}

/// A `deliver_sm_resp` does not acknowledge a `data_sm`.
#[tokio::test]
async fn receipt_needs_the_right_response() {
    let smsc = MockSmsc::start().await;
    let mut esme = esme(&smsc).await;
    let bind = Pdu::BindTransceiver(bind_body(0x34));
    esme.exchange(bind, 1).await;
    esme.exchange(Pdu::DataSm(data("x")), 2).await;
    smsc.deliver_receipt("1").await.unwrap();
    let (receipt, seq, _) = esme.recv().await;
    assert!(matches!(receipt, Pdu::DataSm(_)));

    let wrong = Pdu::DeliverSmResp(DeliverSmResp {
        message_id: String::new(),
        tlvs: vec![],
    });
    let (pdu, got, _) = esme.exchange(wrong, seq).await;
    assert!(matches!(pdu, Pdu::GenericNack(_)));
    assert_eq!(got, seq);

    // The right one is accepted: the only answer is that of the next request.
    let right = Pdu::DataSmResp(DataSmResp::default());
    esme.send(right, seq).await;
    let (pdu, got, _) = esme.exchange(Pdu::DataSm(data("y")), 3).await;
    assert!(matches!(pdu, Pdu::DataSmResp(_)));
    assert_eq!(got, 3);
}
