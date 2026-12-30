//! `submit_multi`: client against `MockSmsc`.

use smppkit::client::{Client, ClientError, Session};
use smppkit::codec::{
    CancelSm, CommandStatus, DataSm, Destination, EncodeError, QuerySm, ReplaceSm, SmppVersion,
    SubmitMulti, SubmitSm, Tlv,
};
use smppkit::receipt::MessageState;
use smppkit::testkit::MockSmsc;

const NUMBERS: [&str; 3] = ["33600000001", "33600000002", "33600000003"];

async fn bound(smsc: &MockSmsc, version: SmppVersion) -> Session {
    Client::connect(smsc.addr())
        .await
        .unwrap()
        .version(version)
        .bind_transceiver("esme", "pw")
        .await
        .unwrap()
}

fn message() -> SubmitSm {
    SubmitSm::new("12345", "", "hi")
        .source_ton_npi(3, 1)
        .dest_ton_npi(1, 1)
}

fn multi() -> SubmitMulti {
    SubmitMulti::from_message(message(), NUMBERS)
}

fn is_rejected<T>(result: Result<T, ClientError>, status: CommandStatus) -> bool {
    matches!(result, Err(ClientError::Rejected(s)) if s == status)
}

fn destinations(smsc: &MockSmsc) -> Vec<String> {
    let messages = smsc.submitted().into_iter();
    messages.map(|m| m.destination_addr).collect()
}

/// One message per destination, with the same `message_id`, and a receipt for each.
#[tokio::test]
async fn every_destination_gets_the_message() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, SmppVersion::V3_4).await;
    let mut multi = multi();
    let staff = Destination::DistributionList("staff".into());
    multi.destinations.push(staff);
    let resp = session.submit_multi(multi).await.unwrap();
    assert!(resp.unsuccessful.is_empty());

    let sent = smsc.submitted();
    assert_eq!(destinations(&smsc), [&NUMBERS[..], &["staff"]].concat());
    for (i, message) in sent.iter().enumerate() {
        assert_eq!(message.message_id, resp.message_id);
        assert_eq!(message.short_message, b"hi");
        assert_eq!((message.source_addr_ton, message.source_addr_npi), (3, 1));
        assert_eq!(message.distribution_list, i == 3);
        assert_eq!(message.dest_addr_ton, u8::from(i != 3));
    }

    smsc.deliver_receipt(&resp.message_id).await.unwrap();
    for destination in destinations(&smsc) {
        let receipt = session.delivers().recv().await.unwrap();
        assert_eq!(receipt.source_addr, destination);
        let receipt = receipt.delivery_receipt().unwrap();
        assert_eq!(receipt.message_id, resp.message_id);
    }
    let states = smsc.submitted().into_iter().map(|m| m.state);
    assert!(states.eq([const { MessageState::Delivered }; 4]));

    // The next message has another identifier.
    let next = session.submit(message()).await.unwrap();
    assert_ne!(next.message_id, resp.message_id);
}

#[tokio::test]
async fn refused_destinations() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, SmppVersion::V3_4).await;
    let refused = CommandStatus::ESME_RINVDSTADR;
    smsc.refuse_destination(NUMBERS[1], refused);

    let resp = session.submit_multi(multi()).await.unwrap();
    assert_eq!(resp.unsuccessful.len(), 1);
    let sme = &resp.unsuccessful[0];
    assert_eq!((sme.dest_addr_ton, sme.dest_addr_npi), (1, 1));
    assert_eq!(sme.destination_addr, NUMBERS[1]);
    assert_eq!(sme.error_status_code, refused);
    assert_eq!(destinations(&smsc), [NUMBERS[0], NUMBERS[2]]);

    // The same for the other types of messages.
    let one = SubmitSm::new("1", NUMBERS[1], "hi");
    assert!(is_rejected(session.submit(one.clone()).await, refused));
    let data = DataSm::new("1", NUMBERS[1], "hi");
    assert!(is_rejected(session.submit_data(data).await, refused));

    for number in NUMBERS {
        smsc.refuse_destination(number, refused);
    }
    let result = session.submit_multi(multi()).await;
    assert!(is_rejected(result, CommandStatus::ESME_RSUBMITFAIL));
    assert_eq!(smsc.submitted().len(), 2);

    smsc.refuse_destination(NUMBERS[1], CommandStatus::ESME_ROK);
    session.submit(one).await.unwrap();
}

/// The other requests are for all the destinations.
#[tokio::test]
async fn query_replace_and_cancel() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, SmppVersion::V3_4).await;
    let id = session.submit_multi(multi()).await.unwrap().message_id;

    let replace = ReplaceSm::for_message(&id, &message(), "new");
    session.replace(replace).await.unwrap();
    let cancel = CancelSm::for_message(&id, &message());
    session.cancel(cancel).await.unwrap();
    let query = QuerySm::for_message(&id, &message());
    let status = session.query(query).await.unwrap();
    assert_eq!(status.state(), MessageState::Deleted);
    let sent = smsc.submitted();
    assert_eq!(sent.len(), 3);
    for message in sent {
        assert_eq!(message.state, MessageState::Deleted);
        assert_eq!(message.short_message, b"new");
        assert_eq!(message.replaced, [b"hi"]);
    }
}

#[tokio::test]
async fn number_of_destinations() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, SmppVersion::V3_4).await;
    let multi = |count: usize| {
        let numbers = (0..count).map(|n| n.to_string());
        SubmitMulti::from_message(message(), numbers)
    };
    for count in [0, 255, 256] {
        let result = session.submit_multi(multi(count)).await;
        let Err(ClientError::Encode(EncodeError::InvalidCount { actual, .. })) = result else {
            panic!("{result:?}");
        };
        assert_eq!(actual, count);
    }
    session.submit_multi(multi(254)).await.unwrap();
    assert_eq!(smsc.submitted().len(), 254);
}

/// A TLV and a response TLV of SMPP 5.0 stay in a 5.0 session.
#[tokio::test]
async fn versions() {
    let smsc = MockSmsc::start().await;
    smsc.congestion_state(42);
    let tag = Tlv::BILLING_IDENTIFICATION;
    let mut with_tlv = multi();
    with_tlv.tlvs.push(Tlv {
        tag,
        value: b"x".to_vec(),
    });

    let session = bound(&smsc, SmppVersion::V5_0).await;
    let resp = session.submit_multi(with_tlv.clone()).await.unwrap();
    assert_eq!(resp.tlvs, [Tlv::congestion_state(42)]);
    assert_eq!(session.congestion_state(), Some(42));

    let session = bound(&smsc, SmppVersion::V3_4).await;
    let result = session.submit_multi(with_tlv).await;
    assert!(matches!(result, Err(ClientError::TlvNotSupported { tag: t }) if t == tag));
    let resp = session.submit_multi(multi()).await.unwrap();
    assert!(resp.tlvs.is_empty());

    let smsc = MockSmsc::start_v33().await;
    let session = Client::connect(smsc.addr())
        .await
        .unwrap()
        .bind_transmitter("esme", "pw")
        .await
        .unwrap();
    session.submit_multi(multi()).await.unwrap();
    assert_eq!(destinations(&smsc), NUMBERS);
}

#[tokio::test]
async fn session_rules_and_script() {
    let smsc = MockSmsc::start().await;
    let failure = CommandStatus::ESME_RMSGQFUL;
    smsc.on_submit_multi().nth(1).reply(failure);
    let receiver = Client::connect(smsc.addr()).await.unwrap();
    let receiver = receiver.bind_receiver("esme", "pw").await.unwrap();
    let result = receiver.submit_multi(multi()).await;
    assert!(is_rejected(result, CommandStatus::ESME_RINVBNDSTS));

    let session = bound(&smsc, SmppVersion::V3_4).await;
    assert!(is_rejected(session.submit_multi(multi()).await, failure));
    assert!(smsc.submitted().is_empty());
    session.submit_multi(multi()).await.unwrap();
}
