//! SMPP 5.0, client against `MockSmsc`.

use std::time::Duration;

use smppkit::client::{Client, ClientError, Session};
use smppkit::codec::{
    BindBody, BroadcastArea, BroadcastContentType, BroadcastInterval, BroadcastSm, BroadcastSmResp,
    CancelBroadcastSm, CommandId, CommandStatus, DataSm, HeaderOnlyBody, Pdu, QueryBroadcastSm,
    SmppVersion, SubmitSm, SubmitSmResp, Tlv,
};
use smppkit::receipt::MessageState;
use smppkit::testkit::{MockEvent, MockSmsc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const OK: CommandStatus = CommandStatus::ESME_ROK;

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
    SubmitSm::new("12345", "33600000000", "hi")
}

fn broadcast() -> BroadcastSm {
    let paris = BroadcastArea::name("Paris");
    BroadcastSm::new("12345", paris, BroadcastContentType::WEATHER, "Storm")
        .area(BroadcastArea::name("Lyon"))
        .repeat(6, BroadcastInterval::minutes(10))
}

fn query(message_id: &str) -> QueryBroadcastSm {
    QueryBroadcastSm {
        message_id: message_id.into(),
        source_addr: "12345".into(),
        ..Default::default()
    }
}

fn cancel(message_id: &str) -> CancelBroadcastSm {
    CancelBroadcastSm {
        message_id: message_id.into(),
        source_addr: "12345".into(),
        ..Default::default()
    }
}

fn is_rejected<T>(result: Result<T, ClientError>, status: CommandStatus) -> bool {
    matches!(result, Err(ClientError::Rejected(s)) if s == status)
}

#[tokio::test]
async fn broadcast_query_and_cancel() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, "esme", SmppVersion::V5_0).await;
    assert_eq!(session.version(), SmppVersion::V5_0);

    let id = session.broadcast(broadcast()).await.unwrap().message_id;
    let sent = &smsc.broadcasts()[0];
    assert_eq!((&sent.message_id, &*sent.system_id), (&id, "esme"));
    assert_eq!(sent.broadcast, broadcast());
    assert!(!sent.cancelled);
    assert!(smsc.submitted().is_empty());

    let status = session.query_broadcast(query(&id)).await.unwrap();
    assert_eq!(status.message_id, id);
    assert_eq!(status.state(), Some(MessageState::Enroute));
    let areas = ["Paris", "Lyon"].map(|name| (BroadcastArea::name(name), Some(100)));
    assert_eq!(status.areas(), areas);

    session.cancel_broadcast(cancel(&id)).await.unwrap();
    assert!(smsc.broadcasts()[0].cancelled);
    let status = session.query_broadcast(query(&id)).await.unwrap();
    assert_eq!(status.state(), Some(MessageState::Deleted));
}

/// Only the ESME that sent a broadcast can act on it, with the same source address.
#[tokio::test]
async fn unknown_broadcasts() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, "esme", SmppVersion::V5_0).await;
    let other = bound(&smsc, "other", SmppVersion::V5_0).await;
    let id = session.broadcast(broadcast()).await.unwrap().message_id;

    let wrong_source = QueryBroadcastSm {
        source_addr: "99999".into(),
        ..query(&id)
    };
    for (session, query) in [
        (&session, query("99")),
        (&session, query("")),
        (&session, wrong_source),
        (&other, query(&id)),
    ] {
        let result = session.query_broadcast(query).await;
        assert!(is_rejected(result, CommandStatus::ESME_RBCASTQUERYFAIL));
    }
    let result = other.cancel_broadcast(cancel(&id)).await;
    assert!(is_rejected(result, CommandStatus::ESME_RBCASTCANCELFAIL));
    assert!(!smsc.broadcasts()[0].cancelled);
}

/// `user_message_reference` replaces an empty `message_id`.
#[tokio::test]
async fn broadcast_found_by_its_reference() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, "esme", SmppVersion::V5_0).await;
    let tag = Tlv::USER_MESSAGE_REFERENCE;
    session.broadcast(broadcast()).await.unwrap();
    let second = broadcast().tlv(tag, [0, 7]);
    let id = session.broadcast(second).await.unwrap().message_id;

    let by_reference = |value: [u8; 2]| QueryBroadcastSm {
        tlvs: vec![Tlv {
            tag,
            value: value.to_vec(),
        }],
        ..query("")
    };
    let found = session.query_broadcast(by_reference([0, 7])).await;
    assert_eq!(found.unwrap().message_id, id);
    let result = session.query_broadcast(by_reference([0, 8])).await;
    assert!(is_rejected(result, CommandStatus::ESME_RBCASTQUERYFAIL));
}

/// The lower version of both sides, and nothing of 5.0 leaves the client below it.
#[tokio::test]
async fn nothing_of_50_for_an_older_peer() {
    use SmppVersion::{V3_3, V3_4, V5_0};
    let (smsc50, smsc34) = (MockSmsc::start().await, MockSmsc::start_v34().await);
    for (smsc, client, expected) in [
        (&smsc50, V5_0, V5_0),
        (&smsc50, V3_4, V3_4),
        (&smsc34, V5_0, V3_4),
        (&smsc34, V3_4, V3_4),
    ] {
        let session = bound(smsc, "esme", client).await;
        assert_eq!(session.version(), expected);
        let mut events = smsc.events();

        let tag = Tlv::BILLING_IDENTIFICATION;
        let mut data = DataSm::new("1", "2", "hi");
        data.tlvs.push(Tlv {
            tag,
            value: b"x".to_vec(),
        });
        let results = [
            session.submit(message().tlv(tag, "x")).await.map(drop),
            session.submit_data(data).await.map(drop),
        ];
        let broadcasts = [
            session.broadcast(broadcast()).await.map(drop),
            session.cancel_broadcast(cancel("3")).await,
            session.query_broadcast(query("3")).await.map(drop),
        ];
        if expected == V5_0 {
            assert!(results.iter().chain(&broadcasts).all(Result::is_ok));
            continue;
        }
        for result in results {
            let Err(error @ ClientError::TlvNotSupported { tag: refused }) = result else {
                panic!("{result:?}");
            };
            assert_eq!(refused, tag);
            assert!(error.to_string().contains("SMPP 5.0"), "{error}");
        }
        for result in broadcasts {
            assert!(matches!(result, Err(ClientError::BroadcastNotSupported)));
        }
        // The first thing that the SMSC gets, with a TLV of 3.4.
        let reference = message().tlv(Tlv::USER_MESSAGE_REFERENCE, [0, 1]);
        session.submit(reference.clone()).await.unwrap();
        let Some(MockEvent::Received { pdu, .. }) = events.recv().await else {
            panic!("nothing received");
        };
        assert_eq!(pdu, Pdu::SubmitSm(reference));
    }

    let session = Client::connect(smsc50.addr())
        .await
        .unwrap()
        .version(V3_3)
        .bind_transmitter("esme", "pw")
        .await
        .unwrap();
    let result = session.broadcast(broadcast()).await;
    assert!(matches!(result, Err(ClientError::BroadcastNotSupported)));
}

/// The mock gives its load to 5.0 sessions only, on accepted and refused messages.
#[tokio::test]
async fn congestion_state_of_the_mock() {
    let smsc = MockSmsc::start().await;
    let new = bound(&smsc, "new", SmppVersion::V5_0).await;
    let old = bound(&smsc, "old", SmppVersion::V3_4).await;
    assert!(new.submit(message()).await.unwrap().tlvs.is_empty());

    smsc.congestion_state(85);
    let resp = new.submit(message()).await.unwrap();
    assert_eq!(resp.tlvs, [Tlv::congestion_state(85)]);
    assert_eq!(new.congestion_state(), Some(85));
    let resp = new.broadcast(broadcast()).await.unwrap();
    assert_eq!(resp.congestion_state(), Some(85));
    assert!(old.submit(message()).await.unwrap().tlvs.is_empty());
    assert_eq!(old.congestion_state(), None);

    smsc.congestion_state(20);
    smsc.on_submit().reply(CommandStatus::ESME_RSUBMITFAIL);
    assert!(new.submit(message()).await.is_err());
    assert_eq!(new.congestion_state(), Some(20));

    smsc.congestion_state(None);
    let resp = new.broadcast(broadcast()).await.unwrap();
    assert_eq!(resp.congestion_state(), None);
    // The last one that the SMSC gave.
    assert_eq!(new.congestion_state(), Some(20));
}

/// A new connection starts without the load of the previous one.
#[tokio::test]
async fn congestion_state_is_reset_by_a_reconnection() {
    let smsc = MockSmsc::start().await;
    let addr = smsc.addr();
    let session = Client::reconnecting(move || Client::connect(addr))
        .await
        .unwrap()
        .version(SmppVersion::V5_0)
        .reconnect_delay(Duration::from_millis(1), Duration::from_millis(1))
        .bind_transceiver("esme", "pw")
        .await
        .unwrap();
    smsc.congestion_state(50);
    session.submit(message()).await.unwrap();
    assert_eq!(session.congestion_state(), Some(50));

    smsc.on_submit().nth(1).disconnect();
    assert!(session.submit(message()).await.is_err());
    tokio::time::timeout(Duration::from_secs(5), async {
        while session.congestion_state().is_some() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        session.wait_connected().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn scripted_broadcast() {
    let smsc = MockSmsc::start().await;
    let failure = CommandStatus::ESME_RINVBCASTAREAFMT;
    smsc.on_broadcast().nth(1).reply(failure);
    let session = bound(&smsc, "esme", SmppVersion::V5_0).await;
    session.submit(message()).await.unwrap();
    assert!(is_rejected(session.broadcast(broadcast()).await, failure));
    assert!(smsc.broadcasts().is_empty());
    session.broadcast(broadcast()).await.unwrap();
}

/// What the mock answers to an ESME that breaks the rules.
#[tokio::test]
async fn mock_session_rules() {
    async fn exchange(stream: &mut TcpStream, request: &Pdu) -> (Pdu, CommandStatus) {
        let mut buf = Vec::new();
        request.encode(1, OK, &mut buf).unwrap();
        stream.write_all(&buf).await.unwrap();
        buf.resize(16, 0);
        stream.read_exact(&mut buf).await.unwrap();
        let len = u32::from_be_bytes(buf[..4].try_into().unwrap());
        buf.resize(usize::try_from(len).unwrap(), 0);
        stream.read_exact(&mut buf[16..]).await.unwrap();
        let (pdu, _, status) = Pdu::decode(&buf).unwrap();
        (pdu, status)
    }
    let smsc = MockSmsc::start().await;
    let nack = Pdu::GenericNack(HeaderOnlyBody);
    let refused = Pdu::BroadcastSmResp(BroadcastSmResp::default());
    for (bind, interface_version, expected, status) in [
        (
            Pdu::BindTransceiver as fn(BindBody) -> Pdu,
            0x34,
            &nack,
            CommandStatus::ESME_RINVCMDID,
        ),
        (
            Pdu::BindReceiver,
            0x50,
            &refused,
            CommandStatus::ESME_RINVBNDSTS,
        ),
    ] {
        let mut stream = TcpStream::connect(smsc.addr()).await.unwrap();
        let bind = bind(BindBody {
            system_id: "esme".into(),
            password: "pw".into(),
            system_type: String::new(),
            interface_version,
            addr_ton: 0,
            addr_npi: 0,
            address_range: String::new(),
        });
        assert_eq!(exchange(&mut stream, &bind).await.1, OK);
        for request in [
            Pdu::BroadcastSm(broadcast()),
            Pdu::QueryBroadcastSm(query("1")),
            Pdu::CancelBroadcastSm(cancel("1")),
        ] {
            let (response, got) = exchange(&mut stream, &request).await;
            assert_eq!(got, status);
            if request.command_id() == CommandId::BroadcastSm {
                assert_eq!(&response, expected);
            }
        }
    }
    assert!(smsc.broadcasts().is_empty());
    // Still the usual response in 3.4.
    let session = bound(&smsc, "esme", SmppVersion::V3_4).await;
    let resp = session.submit(message()).await.unwrap();
    assert_eq!(
        resp,
        SubmitSmResp {
            message_id: "1".into(),
            tlvs: vec![]
        }
    );
}

/// A reference used twice names the latest broadcast (SMPP 5.0 §4.6.1).
#[tokio::test]
async fn latest_broadcast_of_a_reference() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, "esme", SmppVersion::V5_0).await;
    let tag = Tlv::USER_MESSAGE_REFERENCE;
    for _ in 0..2 {
        let message = broadcast().tlv(tag, [0, 7]);
        session.broadcast(message).await.unwrap();
    }
    let by_reference = CancelBroadcastSm {
        tlvs: vec![Tlv {
            tag,
            value: vec![0, 7],
        }],
        ..cancel("")
    };
    session.cancel_broadcast(by_reference).await.unwrap();
    let cancelled: Vec<_> = smsc.broadcasts().iter().map(|b| b.cancelled).collect();
    assert_eq!(cancelled, [false, true]);
}

/// Without a name, a cancellation is for all the broadcasts of the source address
/// (SMPP 5.0 §4.6.2).
#[tokio::test]
async fn cancel_a_group_of_broadcasts() {
    let weather = Tlv::broadcast_content_type(BroadcastContentType::WEATHER);
    let index = Tlv::broadcast_content_type(BroadcastContentType::INDEX);
    for (service_type, tlvs, expected) in [
        ("", vec![], [true, true, false, false]),
        ("CBS", vec![], [false, true, false, false]),
        ("", vec![weather], [true, true, false, false]),
        ("", vec![index], [false; 4]),
        ("XXX", vec![], [false; 4]),
    ] {
        let smsc = MockSmsc::start().await;
        let session = bound(&smsc, "esme", SmppVersion::V5_0).await;
        let other = bound(&smsc, "other", SmppVersion::V5_0).await;
        let with_service = BroadcastSm {
            service_type: "CBS".into(),
            ..broadcast()
        };
        let other_source = BroadcastSm {
            source_addr: "99999".into(),
            ..broadcast()
        };
        for message in [broadcast(), with_service, other_source] {
            session.broadcast(message).await.unwrap();
        }
        other.broadcast(broadcast()).await.unwrap();

        let group = CancelBroadcastSm {
            service_type: service_type.into(),
            tlvs,
            ..cancel("")
        };
        let result = session.cancel_broadcast(group.clone()).await;
        assert_eq!(result.is_ok(), expected.contains(&true));
        let cancelled: Vec<_> = smsc.broadcasts().iter().map(|b| b.cancelled).collect();
        assert_eq!(cancelled, expected, "{group:?}");
        // Nothing left to cancel.
        let result = session.cancel_broadcast(group).await;
        assert!(is_rejected(result, CommandStatus::ESME_RBCASTCANCELFAIL));
    }
}

/// The mandatory TLVs of a broadcast (SMPP 5.0 §4.4.1.1).
#[tokio::test]
async fn mock_refuses_a_broadcast_without_its_tlvs() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, "esme", SmppVersion::V5_0).await;
    let without = |tag| {
        let mut message = broadcast();
        message.tlvs.retain(|tlv| tlv.tag != tag);
        message
    };
    for tag in [
        Tlv::BROADCAST_AREA_IDENTIFIER,
        Tlv::BROADCAST_CONTENT_TYPE,
        Tlv::BROADCAST_REP_NUM,
        Tlv::BROADCAST_FREQUENCY_INTERVAL,
    ] {
        let result = session.broadcast(without(tag)).await;
        assert!(is_rejected(result, CommandStatus::ESME_RMISSINGOPTPARAM));
    }
    assert!(smsc.broadcasts().is_empty());

    session
        .broadcast(without(Tlv::MESSAGE_PAYLOAD))
        .await
        .unwrap();
    let immediate = BroadcastSm {
        priority_flag: 1,
        ..without(Tlv::BROADCAST_REP_NUM)
    };
    session.broadcast(immediate).await.unwrap();
}

fn replacement(message_id: &str) -> BroadcastSm {
    BroadcastSm {
        message_id: message_id.into(),
        replace_if_present_flag: 1,
        ..broadcast().text("Storm is over")
    }
}

/// By `message_id` or by reference (SMPP 5.0 §4.4.4), several times.
#[tokio::test]
async fn replace_a_broadcast() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, "esme", SmppVersion::V5_0).await;
    let tag = Tlv::USER_MESSAGE_REFERENCE;
    let first = broadcast().tlv(tag, [0, 7]);
    let id = session.broadcast(first.clone()).await.unwrap().message_id;
    session.broadcast(broadcast()).await.unwrap();

    let by_id = replacement(&id);
    let resp = session.broadcast(by_id.clone()).await.unwrap();
    assert_eq!(resp.message_id, id);
    // `by_id` has no reference: the one of the first message still works.
    let by_reference = replacement("").text("All clear").tlv(tag, [0, 7]);
    let resp = session.broadcast(by_reference.clone()).await.unwrap();
    assert_eq!(resp.message_id, id);

    let broadcasts = smsc.broadcasts();
    assert_eq!(broadcasts.len(), 2);
    assert_eq!(broadcasts[0].message_id, id);
    assert_eq!(broadcasts[0].broadcast, by_reference);
    assert_eq!(broadcasts[0].replaced, [first, by_id]);
    assert_eq!(broadcasts[1].broadcast, broadcast());
    assert!(broadcasts[1].replaced.is_empty());
    let status = session.query_broadcast(query(&id)).await.unwrap();
    assert_eq!(status.state(), Some(MessageState::Enroute));
}

/// A replacement that fails is not a new broadcast (SMPP 5.0 §4.4.4).
#[tokio::test]
async fn refused_replacements() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc, "esme", SmppVersion::V5_0).await;
    let other = bound(&smsc, "other", SmppVersion::V5_0).await;
    let tag = Tlv::USER_MESSAGE_REFERENCE;
    let first = broadcast().tlv(tag, [0, 7]);
    let id = session.broadcast(first.clone()).await.unwrap().message_id;
    let cancelled = session.broadcast(broadcast()).await.unwrap().message_id;
    session.cancel_broadcast(cancel(&cancelled)).await.unwrap();

    let other_source = BroadcastSm {
        source_addr: "99999".into(),
        ..replacement(&id)
    };
    for (session, message) in [
        (&session, replacement("99")),
        (&session, replacement("")),
        (&session, replacement("").tlv(tag, [0, 8])),
        // Both names at once.
        (&session, replacement(&id).tlv(tag, [0, 7])),
        (&session, replacement(&cancelled)),
        (&session, other_source),
        (&other, replacement(&id)),
    ] {
        let result = session.broadcast(message).await;
        assert!(is_rejected(result, CommandStatus::ESME_RBCASTFAIL));
    }
    let broadcasts = smsc.broadcasts();
    assert_eq!(broadcasts.len(), 2);
    assert_eq!(broadcasts[0].broadcast, first);
    assert!(broadcasts.iter().all(|b| b.replaced.is_empty()));

    // Without the flag, or with a reserved value, it is a new broadcast.
    for flag in [0, 2] {
        let message = BroadcastSm {
            replace_if_present_flag: flag,
            ..replacement(&id)
        };
        assert_ne!(session.broadcast(message).await.unwrap().message_id, id);
    }
    assert_eq!(smsc.broadcasts().len(), 4);
}
