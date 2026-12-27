//! SMPP 3.3 compatibility mode (SMPP 3.4 spec §3.4), client against `MockSmsc`.

use std::time::Duration;

use smppkit::client::{Client, ClientError, Session};
use smppkit::codec::{BindResp, CommandStatus, Pdu, SmppVersion, SubmitSm, Tlv};
use smppkit::testkit::{MockEvent, MockSmsc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn message(tlvs: Vec<Tlv>) -> SubmitSm {
    SubmitSm {
        source_addr: "12345".into(),
        destination_addr: "33600000000".into(),
        short_message: b"hello".to_vec(),
        tlvs,
        ..Default::default()
    }
}

fn user_message_reference() -> Tlv {
    Tlv {
        tag: 0x0204,
        value: vec![0x00, 0x01],
    }
}

async fn transmitter(smsc: &MockSmsc, version: SmppVersion) -> Session {
    Client::connect(smsc.addr())
        .await
        .unwrap()
        .version(version)
        .bind_transmitter("esme", "pw")
        .await
        .unwrap()
}

/// The session is 3.3 as soon as one side is, and only then are TLVs refused.
#[tokio::test]
async fn version_is_the_lower_of_both_sides() {
    use SmppVersion::{V3_3, V3_4};
    let smsc33 = MockSmsc::start_v33().await;
    let smsc34 = MockSmsc::start().await;

    for (smsc, client, expected) in [
        (&smsc34, V3_4, V3_4),
        (&smsc34, V3_3, V3_3),
        (&smsc33, V3_4, V3_3),
        (&smsc33, V3_3, V3_3),
    ] {
        let session = transmitter(smsc, client).await;
        assert_eq!(session.version(), expected);

        let result = session
            .submit(message(vec![user_message_reference()]))
            .await;
        if expected == V3_4 {
            result.unwrap();
        } else {
            assert!(matches!(
                result,
                Err(ClientError::TlvNotSupported { tag: 0x0204 })
            ));
            // The session is still usable without TLVs.
            session.submit(message(vec![])).await.unwrap();
        }
    }
    // The refused messages were never sent.
    assert_eq!(smsc34.submitted().len(), 2);
    assert_eq!(smsc33.submitted().len(), 2);
}

/// The mock sends `sc_interface_version` to a 3.4 ESME and no TLV to a 3.3 one.
#[tokio::test]
async fn mock_bind_response_tlvs() {
    let smsc = MockSmsc::start().await;
    for (version, tlvs) in [
        (SmppVersion::V3_3, vec![]),
        (
            SmppVersion::V3_4,
            vec![Tlv {
                tag: 0x0210,
                value: vec![0x34],
            }],
        ),
    ] {
        let mut events = smsc.events();
        let _session = transmitter(&smsc, version).await;
        let resp = loop {
            if let MockEvent::Sent { pdu, .. } = events.recv().await.unwrap() {
                break pdu;
            }
        };
        assert_eq!(
            resp,
            Pdu::BindTransmitterResp(BindResp {
                system_id: "MockSMSC".into(),
                tlvs,
            })
        );
    }
}

#[tokio::test]
async fn no_transceiver_in_33() {
    let smsc = MockSmsc::start_v33().await;

    // Asked for 3.3: refused locally.
    let client = Client::connect(smsc.addr()).await.unwrap();
    assert!(matches!(
        client
            .version(SmppVersion::V3_3)
            .bind_transceiver("esme", "pw")
            .await,
        Err(ClientError::TransceiverNotSupported)
    ));

    // Asked for 3.4: the SMSC does not know the command.
    let client = Client::connect(smsc.addr()).await.unwrap();
    assert!(matches!(
        client.bind_transceiver("esme", "pw").await,
        Err(ClientError::BindFailed(CommandStatus::ESME_RINVCMDID))
    ));
}

/// 3.3 flow: one transmitter, one receiver, and the receipt arrives.
#[tokio::test]
async fn receipt_over_separate_binds() {
    let smsc = MockSmsc::start_v33().await;
    let tx = transmitter(&smsc, SmppVersion::V3_3).await;
    let mut rx = Client::connect(smsc.addr())
        .await
        .unwrap()
        .version(SmppVersion::V3_3)
        .bind_receiver("esme", "pw")
        .await
        .unwrap();
    let mut delivers = rx.delivers();

    let id = tx.submit(message(vec![])).await.unwrap().message_id;
    smsc.deliver_receipt(&id).await.unwrap();

    let sm = tokio::time::timeout(Duration::from_secs(5), delivers.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(sm.tlvs.is_empty());
}

async fn read_pdu(stream: &mut TcpStream) -> (Pdu, u32, CommandStatus) {
    let mut buf = vec![0; 16];
    stream.read_exact(&mut buf).await.unwrap();
    let len = u32::from_be_bytes(buf[..4].try_into().unwrap());
    buf.resize(usize::try_from(len).unwrap(), 0);
    stream.read_exact(&mut buf[16..]).await.unwrap();
    Pdu::decode(&buf).unwrap()
}

/// The mock ignores a TLV sent on a 3.3 session and keeps the session open.
#[tokio::test]
async fn mock_ignores_unexpected_tlv() {
    let smsc = MockSmsc::start_v33().await;
    let mut s = TcpStream::connect(smsc.addr()).await.unwrap();
    let bind = smppkit::codec::BindBody {
        system_id: "esme".into(),
        password: String::new(),
        system_type: String::new(),
        interface_version: 0x33,
        addr_ton: 0,
        addr_npi: 0,
        address_range: String::new(),
    };
    let mut buf = Vec::new();
    bind.encode_transmitter(1, &mut buf).unwrap();
    message(vec![user_message_reference()])
        .encode(2, &mut buf)
        .unwrap();
    message(vec![]).encode(3, &mut buf).unwrap();
    s.write_all(&buf).await.unwrap();

    for seq in 1..=3 {
        let (_, got, status) = read_pdu(&mut s).await;
        assert_eq!((got, status), (seq, CommandStatus::ESME_ROK));
    }
}

/// Same on the client side: a `deliver_sm` with a TLV is delivered.
#[tokio::test]
async fn client_accepts_unexpected_tlv() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let smsc = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        read_pdu(&mut s).await;
        let mut buf = Vec::new();
        BindResp {
            system_id: "old".into(),
            tlvs: vec![],
        }
        .encode_receiver_resp(1, CommandStatus::ESME_ROK, &mut buf)
        .unwrap();
        for seq in 1..=2 {
            message(vec![user_message_reference()])
                .encode_deliver_sm(seq, &mut buf)
                .unwrap();
        }
        s.write_all(&buf).await.unwrap();
        s // keep the connection open
    });

    let mut session = Client::connect(addr)
        .await
        .unwrap()
        .bind_receiver("esme", "pw")
        .await
        .unwrap();
    assert_eq!(session.version(), SmppVersion::V3_3);
    let mut delivers = session.delivers();
    for _ in 0..2 {
        let sm = tokio::time::timeout(Duration::from_secs(5), delivers.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(sm.short_message, b"hello");
    }
    drop(smsc);
}
