//! Client against a hand-driven SMSC, for what `MockSmsc` never does.

use std::time::Duration;

use smppkit::client::{Client, Session};
use smppkit::codec::{BindResp, CommandId, CommandStatus, Header, HeaderOnlyBody, Pdu, SubmitSm};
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
