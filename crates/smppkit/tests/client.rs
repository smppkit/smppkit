//! Integration tests for the async ESME client against `MockSmsc`.

use smppkit::client::{Client, ClientError};
use smppkit::codec::{CommandStatus, SubmitSm, SubmitSmResp, Tlv, npi, ton};
use smppkit::receipt::MessageState;
use smppkit::testkit::MockSmsc;

fn default_sm(destination: &str, text: &str) -> SubmitSm {
    SubmitSm {
        destination_addr: destination.into(),
        short_message: text.as_bytes().to_vec(),
        ..Default::default()
    }
}

/// Basic transceiver flow: bind, submit, verify message_id, unbind.
#[tokio::test]
async fn bind_submit_unbind() {
    let smsc = MockSmsc::start().await;

    let session = Client::connect(smsc.addr())
        .await
        .unwrap()
        .bind_transceiver("test", "pass")
        .await
        .unwrap();

    let resp: SubmitSmResp = session
        .submit(default_sm("447700900000", "hello"))
        .await
        .unwrap();
    assert!(!resp.message_id.is_empty(), "message_id must not be empty");

    let submitted = smsc.submitted();
    assert_eq!(submitted.len(), 1);
    assert_eq!(submitted[0].destination_addr, "447700900000");
    assert_eq!(submitted[0].short_message, b"hello");

    session.unbind().await.unwrap();
}

/// Submit a message, trigger a delivery receipt via `MockSmsc::deliver_receipt`,
/// receive it via `DeliverReceiver`.
#[tokio::test]
async fn deliver_sm_arrives_via_receiver() {
    let smsc = MockSmsc::start().await;

    let session = Client::connect(smsc.addr())
        .await
        .unwrap()
        .bind_transceiver("test", "pass")
        .await
        .unwrap();

    let delivers = session.delivers();

    let resp = session
        .submit(default_sm("447700900001", "receipt test"))
        .await
        .unwrap();

    smsc.deliver_receipt(&resp.message_id).await.unwrap();

    let sm = tokio::time::timeout(std::time::Duration::from_secs(5), delivers.recv())
        .await
        .expect("timed out waiting for deliver_sm")
        .expect("deliver channel closed");

    let receipt = sm.delivery_receipt().expect("a delivery receipt");
    assert_eq!(receipt.message_id, resp.message_id);
    assert_eq!(receipt.state, Some(MessageState::Delivered));
    assert_eq!(
        receipt.submit_date,
        Some(smsc.submitted()[0].submit_date.clone())
    );
    assert!(receipt.done_date >= receipt.submit_date);
    assert_eq!(receipt.text.as_deref(), Some(b"receipt test".as_slice()));

    session.unbind().await.unwrap();
}

/// Multiple concurrent submits (via `tokio::join!`) all complete and return
/// distinct message IDs.
#[tokio::test]
async fn concurrent_submits() {
    let smsc = MockSmsc::start().await;

    let session = Client::connect(smsc.addr())
        .await
        .unwrap()
        .bind_transceiver("test", "pass")
        .await
        .unwrap();

    // `submit` takes `&self`, so we can run multiple concurrently.
    let (r1, r2, r3, r4, r5) = tokio::try_join!(
        session.submit(default_sm("4477001", "m1")),
        session.submit(default_sm("4477002", "m2")),
        session.submit(default_sm("4477003", "m3")),
        session.submit(default_sm("4477004", "m4")),
        session.submit(default_sm("4477005", "m5")),
    )
    .unwrap();

    let mut ids = vec![
        r1.message_id,
        r2.message_id,
        r3.message_id,
        r4.message_id,
        r5.message_id,
    ];
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 5, "all five responses should have distinct IDs");

    assert_eq!(smsc.submitted().len(), 5);

    session.unbind().await.unwrap();
}

#[test]
fn errors_name_the_status_and_the_tag() {
    assert_eq!(
        ClientError::Rejected(CommandStatus::ESME_RTHROTTLED).to_string(),
        "request rejected: command_status=0x00000058 (ESME_RTHROTTLED)"
    );
    // Vendor-specific code: no name.
    assert_eq!(
        ClientError::BindFailed(CommandStatus(0x0400)).to_string(),
        "bind failed: command_status=0x00000400"
    );
    assert_eq!(
        ClientError::TlvNotSupported {
            tag: Tlv::MESSAGE_PAYLOAD
        }
        .to_string(),
        "TLV 0x0424 (message_payload) cannot be sent: the session is not in SMPP 3.4 or later"
    );
}

/// The addresses of a receipt are swapped, with their TON and NPI.
#[tokio::test]
async fn receipt_keeps_ton_and_npi() {
    let smsc = MockSmsc::start().await;
    let session = Client::connect(smsc.addr())
        .await
        .unwrap()
        .bind_transceiver("test", "pass")
        .await
        .unwrap();
    let delivers = session.delivers();
    let sm = SubmitSm::new("MyShop", "0612345678", b"hi")
        .source_ton_npi(ton::ALPHANUMERIC, npi::UNKNOWN)
        .dest_ton_npi(ton::NATIONAL, npi::ISDN);
    let id = session.submit(sm).await.unwrap().message_id;
    smsc.deliver_receipt(&id).await.unwrap();

    let receipt = delivers.recv().await.unwrap();
    assert_eq!(receipt.source_addr, "0612345678");
    assert_eq!((receipt.source_addr_ton, receipt.source_addr_npi), (2, 1));
    assert_eq!(receipt.destination_addr, "MyShop");
    assert_eq!((receipt.dest_addr_ton, receipt.dest_addr_npi), (5, 0));
}

/// Same flow over IPv6, with the address written as in the command line
/// (`HOST:PORT`), with and without brackets. Skipped without IPv6, except in CI.
#[tokio::test]
async fn ipv6() {
    if std::net::TcpListener::bind("[::1]:0").is_err() && std::env::var_os("CI").is_none() {
        eprintln!("skipped: no IPv6 on this machine");
        return;
    }
    for host in ["::1", "[::1]"] {
        let smsc = MockSmsc::start_on(format!("{host}:0")).await.unwrap();
        assert!(smsc.addr().is_ipv6());
        let session = Client::connect(format!("{host}:{}", smsc.port()))
            .await
            .unwrap()
            .bind_transceiver("test", "pass")
            .await
            .unwrap();
        let id = session
            .submit(default_sm("447700900000", "hello"))
            .await
            .unwrap()
            .message_id;
        smsc.deliver_receipt(&id).await.unwrap();
        let sm = session.delivers().recv().await.unwrap();
        assert_eq!(sm.delivery_receipt().unwrap().message_id, id);
        session.unbind().await.unwrap();
    }
}
