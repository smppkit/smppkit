//! Client against a hand-driven SMSC, for what `MockSmsc` never does.

use std::time::Duration;

use smppkit::client::{Client, ClientError, Session};
use smppkit::codec::{
    BindResp, CommandId, CommandStatus, Header, HeaderOnlyBody, Pdu, SubmitSm, SubmitSmResp,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const OK: CommandStatus = CommandStatus::ESME_ROK;

/// The SMSC end of an in-memory connection.
struct Smsc(DuplexStream);

impl Smsc {
    async fn send(&mut self, pdu: Pdu, seq: u32, status: CommandStatus) {
        let mut buf = Vec::new();
        pdu.encode(seq, status, &mut buf).unwrap();
        self.0.write_all(&buf).await.unwrap();
    }

    /// Next PDU from the client. Fails the test after 5 seconds.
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
            .expect("the client sent nothing")
    }
}

fn bind_resp() -> Pdu {
    Pdu::BindTransceiverResp(BindResp {
        system_id: "smsc".into(),
        tlvs: vec![],
    })
}

/// A bound transceiver session and the SMSC end of its connection.
async fn bound() -> (Session, Smsc) {
    let (client, smsc) = tokio::io::duplex(64 * 1024);
    let mut smsc = Smsc(smsc);
    let (session, ()) = tokio::join!(
        async {
            Client::new(client)
                .bind_transceiver("esme", "pw")
                .await
                .unwrap()
        },
        async {
            let (_, seq, _) = smsc.recv().await;
            smsc.send(bind_resp(), seq, OK).await;
        }
    );
    (session, smsc)
}

fn message(text: &str) -> SubmitSm {
    SubmitSm::new("12345", "33600000000", text)
}

/// The SMSC matches a response to its request by `sequence_number`.
#[tokio::test]
async fn responses_echo_the_sequence_number() {
    let (_session, mut smsc) = bound().await;

    smsc.send(Pdu::EnquireLink(HeaderOnlyBody), 777, OK).await;
    let (pdu, seq, status) = smsc.recv().await;
    assert!(matches!(pdu, Pdu::EnquireLinkResp(_)));
    assert_eq!((seq, status), (777, OK));

    smsc.send(Pdu::DeliverSm(message("hi")), 888, OK).await;
    let (pdu, seq, status) = smsc.recv().await;
    assert!(matches!(pdu, Pdu::DeliverSmResp(_)));
    assert_eq!((seq, status), (888, OK));

    let unknown = Pdu::Unknown {
        header: Header {
            command_length: 16,
            command_id: CommandId::Other(0x0000_00FF),
            command_status: OK,
            sequence_number: 999,
        },
        body: vec![],
    };
    smsc.send(unknown, 999, OK).await;
    let (pdu, seq, status) = smsc.recv().await;
    assert!(matches!(pdu, Pdu::GenericNack(_)));
    assert_eq!((seq, status), (999, CommandStatus::ESME_RINVCMDID));

    // Last: it ends the session.
    smsc.send(Pdu::Unbind(HeaderOnlyBody), 0x7FFF_FFFF, OK)
        .await;
    let (pdu, seq, status) = smsc.recv().await;
    assert!(matches!(pdu, Pdu::UnbindResp(_)));
    assert_eq!((seq, status), (0x7FFF_FFFF, OK));
}

/// 100 messages, nobody reads: 64 are acknowledged and readable, the others are
/// refused so that the SMSC sends them again. None is lost in silence.
#[tokio::test]
async fn acknowledged_messages_are_never_lost() {
    let (session, mut smsc) = bound().await;
    let mut accepted = Vec::new();
    for seq in 1..=100 {
        smsc.send(Pdu::DeliverSm(message(&seq.to_string())), seq, OK)
            .await;
        let (_, got, status) = smsc.recv().await;
        assert_eq!(got, seq);
        if status == OK {
            accepted.push(seq.to_string().into_bytes());
        } else {
            assert_eq!(status, CommandStatus::ESME_RMSGQFUL);
        }
    }
    assert_eq!(accepted.len(), 64);

    let delivers = session.delivers();
    for expected in accepted {
        assert_eq!(delivers.recv().await.unwrap().short_message, expected);
    }

    // There is room again.
    smsc.send(Pdu::DeliverSm(message("again")), 101, OK).await;
    assert_eq!(smsc.recv().await.2, OK);
    // Calling `delivers` twice gives the same queue.
    let sm = session.delivers().recv().await.unwrap();
    assert_eq!(sm.short_message, b"again");
}

/// The clock is paused: a wait of 30 s would show in `elapsed`.
#[tokio::test(start_paused = true)]
async fn closed_connection_fails_at_once() {
    let (session, mut smsc) = bound().await;
    let start = tokio::time::Instant::now();

    // One request in flight, then the SMSC goes away with a message queued.
    let (result, ()) = tokio::join!(session.submit(message("a")), async {
        smsc.recv().await;
        smsc.send(Pdu::DeliverSm(message("last")), 1, OK).await;
        smsc.recv().await;
        drop(smsc);
    });
    assert!(matches!(result, Err(ClientError::Closed)));
    // A new request.
    assert!(matches!(
        session.submit(message("b")).await,
        Err(ClientError::Closed)
    ));
    // The message received before the end is still there.
    let delivers = session.delivers();
    assert_eq!(delivers.recv().await.unwrap().short_message, b"last");
    assert!(delivers.recv().await.is_none());
    session.unbind().await.unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn requests_waiting_for_the_window_are_closed_too() {
    let (session, mut smsc) = bound().await;
    let session = std::sync::Arc::new(session);
    let submits: Vec<_> = (0..11)
        .map(|_| {
            let session = session.clone();
            tokio::spawn(async move { session.submit(message("x")).await })
        })
        .collect();
    for _ in 0..10 {
        smsc.recv().await;
    }
    drop(smsc);
    for submit in submits {
        assert!(matches!(submit.await.unwrap(), Err(ClientError::Closed)));
    }
}

#[tokio::test(start_paused = true)]
async fn bind_times_out_and_checks_the_response() {
    // Silent SMSC. Its end stays open.
    let (client, _smsc) = tokio::io::duplex(1024);
    assert!(matches!(
        Client::new(client).bind_transceiver("esme", "pw").await,
        Err(ClientError::Timeout)
    ));

    let nack = Pdu::GenericNack(HeaderOnlyBody);
    for (response, status, expect_nack) in [
        (nack, CommandStatus::ESME_RINVCMDID, true),
        (Pdu::EnquireLinkResp(HeaderOnlyBody), OK, false),
    ] {
        let (client, smsc) = tokio::io::duplex(1024);
        let mut smsc = Smsc(smsc);
        let (result, ()) =
            tokio::join!(Client::new(client).bind_transceiver("esme", "pw"), async {
                smsc.recv().await;
                smsc.send(response, 1, status).await;
            });
        match result.err().unwrap() {
            ClientError::BindFailed(CommandStatus::ESME_RINVCMDID) => assert!(expect_nack),
            ClientError::UnexpectedResponse => assert!(!expect_nack),
            other => panic!("{other:?}"),
        }
    }
}

/// `generic_nack` keeps its status, and the session goes on. A message that
/// cannot be encoded does not reach the SMSC.
#[tokio::test]
async fn refused_submits() {
    let (session, mut smsc) = bound().await;

    let too_long = message(&"x".repeat(255));
    assert!(matches!(
        session.submit(too_long).await,
        Err(ClientError::Encode(_))
    ));

    let (result, ()) = tokio::join!(session.submit(message("a")), async {
        let (pdu, seq, _) = smsc.recv().await;
        assert_eq!(pdu, Pdu::SubmitSm(message("a")));
        let nack = Pdu::GenericNack(HeaderOnlyBody);
        smsc.send(nack, seq, CommandStatus::ESME_RTHROTTLED).await;
    });
    assert!(matches!(
        result,
        Err(ClientError::Rejected(CommandStatus::ESME_RTHROTTLED))
    ));

    let (result, ()) = tokio::join!(session.submit(message("b")), async {
        let (_, seq, _) = smsc.recv().await;
        let resp = SubmitSmResp {
            message_id: "42".into(),
        };
        smsc.send(Pdu::SubmitSmResp(resp), seq, OK).await;
    });
    assert_eq!(result.unwrap().message_id, "42");
}

/// A request from the SMSC that uses the number of a pending `submit` does not
/// pass for its response.
#[tokio::test]
async fn smsc_request_is_not_a_response() {
    let (session, mut smsc) = bound().await;
    let (result, ()) = tokio::join!(session.submit(message("a")), async {
        let (_, seq, _) = smsc.recv().await;
        smsc.send(Pdu::SubmitSm(message("?")), seq, OK).await;
        assert!(matches!(smsc.recv().await.0, Pdu::GenericNack(_)));
        let resp = SubmitSmResp {
            message_id: "1".into(),
        };
        smsc.send(Pdu::SubmitSmResp(resp), seq, OK).await;
    });
    result.unwrap();
}

#[tokio::test]
async fn dropped_session_closes_the_connection() {
    let (session, mut smsc) = bound().await;
    let delivers = session.delivers();
    drop(session);
    assert!(delivers.recv().await.is_none());
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), smsc.0.read_to_end(&mut rest))
        .await
        .expect("the connection is still open")
        .unwrap();
    assert!(rest.is_empty());
}

/// An SMSC that is connected but silent ends the session after one
/// `enquire_link` interval and one timeout.
#[tokio::test(start_paused = true)]
async fn silent_smsc_closes_the_session() {
    let (session, _smsc) = bound().await;
    let start = tokio::time::Instant::now();
    assert!(session.delivers().recv().await.is_none());
    assert_eq!(start.elapsed().as_secs(), 60);
}
