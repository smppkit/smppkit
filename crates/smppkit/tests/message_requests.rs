//! `query_sm`, `cancel_sm` and `replace_sm`: client against `MockSmsc`.

use smppkit::client::{Client, ClientError, Session};
use smppkit::codec::{
    CancelSm, CommandStatus, DataSm, Pdu, QuerySm, RegisteredDelivery, ReplaceSm, SmppVersion,
    SubmitSm, Tlv,
};
use smppkit::receipt::MessageState;
use smppkit::testkit::{MockEvent, MockSmsc};

async fn bound(smsc: &MockSmsc, system_id: &str, version: SmppVersion) -> Session {
    Client::connect(smsc.addr())
        .await
        .unwrap()
        .version(version)
        .bind_transceiver(system_id, "pw")
        .await
        .unwrap()
}

fn message() -> SubmitSm {
    SubmitSm::new("12345", "33600000000", "See you at 8")
        .source_ton_npi(3, 1)
        .dest_ton_npi(1, 1)
        .registered_delivery(RegisteredDelivery::RECEIPT)
}

async fn submit(session: &Session, message: &SubmitSm) -> String {
    session.submit(message.clone()).await.unwrap().message_id
}

fn is_rejected<T>(result: Result<T, ClientError>, status: CommandStatus) -> bool {
    matches!(result, Err(ClientError::Rejected(s)) if s == status)
}

fn states(smsc: &MockSmsc) -> Vec<MessageState> {
    smsc.submitted().into_iter().map(|m| m.state).collect()
}

#[tokio::test]
async fn query_follows_the_message() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, "esme", SmppVersion::V3_4).await;
    let id = submit(&session, &message()).await;
    let query = QuerySm::for_message(&id, &message());

    let status = session.query(query.clone()).await.unwrap();
    assert_eq!((&status.message_id, &*status.final_date), (&id, ""));
    assert_eq!(status.state(), MessageState::Enroute);

    smsc.deliver_receipt(&id).await.unwrap();
    let status = session.query(query).await.unwrap();
    assert_eq!(status.state(), MessageState::Delivered);
    assert_eq!(status.final_date.len(), 16);
    assert!(status.final_date.ends_with("000+"));
    assert_eq!(smsc.submitted()[0].final_date, status.final_date);
}

/// The receipt of a cancelled message says so, in a `deliver_sm` and in a `data_sm`.
#[tokio::test]
async fn cancel_a_message() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, "esme", SmppVersion::V3_4).await;
    let data = DataSm::new("12345", "33600000000", "hi");
    let as_data = session.submit_data(data.clone()).await.unwrap().message_id;
    let as_submit = submit(&session, &message()).await;

    for (id, message) in [(as_data, data.into()), (as_submit, message())] {
        let cancel = CancelSm::for_message(&id, &message);
        session.cancel(cancel.clone()).await.unwrap();
        let status = session.query(QuerySm::for_message(&id, &message)).await;
        assert_eq!(status.unwrap().state(), MessageState::Deleted);
        // Too late for these.
        assert!(is_rejected(
            session.cancel(cancel).await,
            CommandStatus::ESME_RCANCELFAIL
        ));
        let replace = ReplaceSm::for_message(&id, &message, "new");
        assert!(is_rejected(
            session.replace(replace).await,
            CommandStatus::ESME_RREPLACEFAIL
        ));

        smsc.deliver_receipt(&id).await.unwrap();
        let receipt = session.delivers().recv().await.unwrap();
        let receipt = receipt.delivery_receipt().unwrap();
        assert_eq!(receipt.message_id, id);
        assert_eq!(receipt.state, Some(MessageState::Deleted));
        assert_eq!(receipt.delivered, Some(0));
    }
    assert_eq!(
        states(&smsc),
        [MessageState::Deleted, MessageState::Deleted]
    );
}

#[tokio::test]
async fn replace_a_message() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, "esme", SmppVersion::V3_4).await;
    let id = submit(&session, &message()).await;
    for text in ["See you at 9", "See you at 10"] {
        let replace = ReplaceSm::for_message(&id, &message(), text);
        session.replace(replace).await.unwrap();
    }
    let sent = &smsc.submitted()[0];
    assert_eq!(sent.short_message, b"See you at 10");
    assert_eq!(sent.replaced, [&b"See you at 8"[..], b"See you at 9"]);
    assert_eq!(sent.state, MessageState::Enroute);

    smsc.deliver_receipt(&id).await.unwrap();
    let receipt = session.delivers().recv().await.unwrap();
    let text = receipt.delivery_receipt().unwrap().text;
    assert_eq!(text.as_deref(), Some(&b"See you at 10"[..]));

    let late = ReplaceSm::for_message(&id, &message(), "too late");
    let result = session.replace(late).await;
    assert!(is_rejected(result, CommandStatus::ESME_RREPLACEFAIL));
    assert_eq!(smsc.submitted()[0].short_message, b"See you at 10");
}

/// Only the ESME that sent a message can act on it, with the same source address.
#[tokio::test]
async fn unknown_messages() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, "esme", SmppVersion::V3_4).await;
    let other = bound(&smsc, "other", SmppVersion::V3_4).await;
    let id = submit(&session, &message()).await;

    let mut wrong_addr = message();
    wrong_addr.source_addr = "99999".into();
    let wrong_ton = message().source_ton_npi(0, 1);
    let wrong_npi = message().source_ton_npi(3, 0);
    for (session, id, message) in [
        (&session, "99", message()),
        (&session, &id, wrong_addr),
        (&session, &id, wrong_ton),
        (&session, &id, wrong_npi),
        (&other, &id, message()),
    ] {
        assert!(is_rejected(
            session.query(QuerySm::for_message(id, &message)).await,
            CommandStatus::ESME_RQUERYFAIL
        ));
        assert!(is_rejected(
            session.cancel(CancelSm::for_message(id, &message)).await,
            CommandStatus::ESME_RCANCELFAIL
        ));
        let replace = ReplaceSm::for_message(id, &message, "new");
        assert!(is_rejected(
            session.replace(replace).await,
            CommandStatus::ESME_RREPLACEFAIL
        ));
    }
    assert_eq!(states(&smsc), [MessageState::Enroute]);
    assert!(smsc.submitted()[0].replaced.is_empty());
}

/// Without a `message_id`, a cancellation is for all the messages that are not
/// delivered yet, between the same addresses (§4.9).
#[tokio::test]
async fn cancel_a_group() {
    use MessageState::{Deleted, Delivered, Enroute};
    for (service_type, first, second) in [
        ("", Deleted, Deleted),
        ("VMA", Enroute, Deleted),
        ("XXX", Enroute, Enroute),
    ] {
        let smsc = MockSmsc::start().await;
        let session = bound(&smsc, "esme", SmppVersion::V3_4).await;
        let other = bound(&smsc, "other", SmppVersion::V3_4).await;
        let mut other_dest = message();
        other_dest.destination_addr = "33611111111".into();
        for message in [
            message(),
            message().service_type("VMA"),
            message().service_type("VMA"),
            message().source_ton_npi(0, 1),
            message().dest_ton_npi(0, 1),
            other_dest,
        ] {
            submit(&session, &message).await;
        }
        submit(&other, &message()).await;
        smsc.deliver_receipt("3").await.unwrap();

        let group = CancelSm::for_message("", &message().service_type(service_type));
        let result = session.cancel(group.clone()).await;
        assert_eq!(result.is_ok(), second == Deleted);
        let expected = [first, second, Delivered, Enroute, Enroute, Enroute, Enroute];
        assert_eq!(states(&smsc), expected, "{service_type}");
        // Nothing left to cancel.
        let result = session.cancel(group).await;
        assert!(is_rejected(result, CommandStatus::ESME_RCANCELFAIL));
    }
}

/// A long text goes in a TLV, which `replace_sm` only has in SMPP 5.0.
#[tokio::test]
async fn replace_with_a_payload() {
    let payload = vec![b'a'; 300];
    let replacement = |id: &str| ReplaceSm {
        tlvs: vec![Tlv::message_payload(payload.clone())],
        ..ReplaceSm::for_message(id, &message(), "")
    };
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, "esme", SmppVersion::V5_0).await;
    let id = submit(&session, &message()).await;
    session.replace(replacement(&id)).await.unwrap();
    assert_eq!(smsc.submitted()[0].short_message, payload);

    let session = bound(&smsc, "esme", SmppVersion::V3_4).await;
    let mut events = smsc.events();
    let error = session.replace(replacement(&id)).await.unwrap_err();
    assert!(matches!(error, ClientError::ReplaceTlvNotSupported));
    assert!(error.to_string().contains("SMPP 5.0"), "{error}");
    // The first thing that the SMSC gets.
    let query = QuerySm::for_message(&id, &message());
    session.query(query.clone()).await.unwrap();
    let Some(MockEvent::Received { pdu, .. }) = events.recv().await else {
        panic!("nothing received");
    };
    assert_eq!(pdu, Pdu::QuerySm(query));
}

/// They exist in SMPP 3.3 too.
#[tokio::test]
async fn smpp_33() {
    let smsc = MockSmsc::start_v33().await;
    let session = Client::connect(smsc.addr())
        .await
        .unwrap()
        .bind_transmitter("esme", "pw")
        .await
        .unwrap();
    assert_eq!(session.version(), SmppVersion::V3_3);
    let id = submit(&session, &message()).await;
    let query = QuerySm::for_message(&id, &message());
    let state = session.query(query).await.unwrap().state();
    assert_eq!(state, MessageState::Enroute);
    let replace = ReplaceSm::for_message(&id, &message(), "new");
    session.replace(replace).await.unwrap();
    let cancel = CancelSm::for_message(&id, &message());
    session.cancel(cancel).await.unwrap();
}

#[tokio::test]
async fn a_receiver_is_refused() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, "esme", SmppVersion::V3_4).await;
    let id = submit(&session, &message()).await;
    let receiver = Client::connect(smsc.addr())
        .await
        .unwrap()
        .bind_receiver("esme", "pw")
        .await
        .unwrap();
    let refused = CommandStatus::ESME_RINVBNDSTS;
    let query = QuerySm::for_message(&id, &message());
    assert!(is_rejected(receiver.query(query).await, refused));
    let replace = ReplaceSm::for_message(&id, &message(), "new");
    assert!(is_rejected(receiver.replace(replace).await, refused));
    let cancel = CancelSm::for_message(&id, &message());
    assert!(is_rejected(receiver.cancel(cancel).await, refused));
    assert_eq!(states(&smsc), [MessageState::Enroute]);
}

#[tokio::test]
async fn scripted_answers() {
    let smsc = MockSmsc::start().await;
    let failure = CommandStatus::ESME_RSYSERR;
    smsc.on_query().nth(1).reply(failure);
    smsc.on_cancel().nth(1).reply(failure);
    smsc.on_replace().nth(1).reply(failure);
    let session = bound(&smsc, "esme", SmppVersion::V3_4).await;
    let id = submit(&session, &message()).await;

    let query = QuerySm::for_message(&id, &message());
    assert!(is_rejected(session.query(query.clone()).await, failure));
    session.query(query).await.unwrap();
    let replace = ReplaceSm::for_message(&id, &message(), "new");
    assert!(is_rejected(session.replace(replace.clone()).await, failure));
    assert!(smsc.submitted()[0].replaced.is_empty());
    session.replace(replace).await.unwrap();
    let cancel = CancelSm::for_message(&id, &message());
    assert!(is_rejected(session.cancel(cancel.clone()).await, failure));
    assert_eq!(states(&smsc), [MessageState::Enroute]);
    session.cancel(cancel).await.unwrap();
}
