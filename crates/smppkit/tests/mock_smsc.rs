//! Integration tests for the mock SMSC (feature `testkit`, §2.1).
//!
//! Each test connects a raw TCP client, exchanges PDUs at the wire level, and
//! verifies the mock's behaviour: bind acceptance, submit_sm recording,
//! deliver_sm delivery, and session-rule enforcement.

use smppkit::codec::{BindBody, CommandStatus, HeaderOnlyBody, Pdu, SubmitSm};
use smppkit::testkit::MockSmsc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

// ── helpers ───────────────────────────────────────────────────────────────────

fn bind_body() -> BindBody {
    BindBody {
        system_id: "test".to_owned(),
        password: "pw".to_owned(),
        system_type: String::new(),
        interface_version: 0x34,
        addr_ton: 0,
        addr_npi: 0,
        address_range: String::new(),
        tlvs: vec![],
    }
}

fn submit_body(src: &str, dst: &str, msg: &[u8]) -> SubmitSm {
    SubmitSm {
        service_type: String::new(),
        source_addr_ton: 1,
        source_addr_npi: 1,
        source_addr: src.to_owned(),
        dest_addr_ton: 1,
        dest_addr_npi: 1,
        destination_addr: dst.to_owned(),
        esm_class: 0,
        protocol_id: 0,
        priority_flag: 0,
        schedule_delivery_time: String::new(),
        validity_period: String::new(),
        registered_delivery: 1,
        replace_if_present_flag: 0,
        data_coding: 0,
        sm_default_msg_id: 0,
        short_message: msg.to_vec(),
        tlvs: vec![],
    }
}

async fn connect(port: u16) -> TcpStream {
    TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .unwrap()
}

async fn send_pdu(stream: &mut TcpStream, pdu: Pdu, seq: u32, status: CommandStatus) {
    let mut buf = Vec::new();
    pdu.encode(seq, status, &mut buf).unwrap();
    stream.write_all(&buf).await.unwrap();
}

async fn recv_pdu(stream: &mut TcpStream) -> (Pdu, u32, CommandStatus) {
    let mut hdr = [0u8; 16];
    stream.read_exact(&mut hdr).await.unwrap();
    let cmd_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as usize;
    let mut buf = hdr.to_vec();
    buf.resize(cmd_len, 0);
    if cmd_len > 16 {
        stream.read_exact(&mut buf[16..]).await.unwrap();
    }
    let (pdu, seq, status) = Pdu::decode(&buf).unwrap();
    (pdu, seq, status)
}

// ── bind ──────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn bind_transmitter_accepted() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;

    send_pdu(
        &mut s,
        Pdu::BindTransmitter(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    let (pdu, seq, status) = recv_pdu(&mut s).await;

    assert!(matches!(pdu, Pdu::BindTransmitterResp(_)));
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_ROK);
}

#[tokio::test]
async fn bind_receiver_accepted() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;

    send_pdu(
        &mut s,
        Pdu::BindReceiver(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    let (pdu, seq, status) = recv_pdu(&mut s).await;

    assert!(matches!(pdu, Pdu::BindReceiverResp(_)));
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_ROK);
}

#[tokio::test]
async fn bind_transceiver_accepted() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;

    send_pdu(
        &mut s,
        Pdu::BindTransceiver(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    let (pdu, seq, status) = recv_pdu(&mut s).await;

    assert!(matches!(pdu, Pdu::BindTransceiverResp(_)));
    assert_eq!(seq, 1);
    assert_eq!(status, CommandStatus::ESME_ROK);
}

#[tokio::test]
async fn double_bind_rejected() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;

    send_pdu(
        &mut s,
        Pdu::BindTransmitter(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    recv_pdu(&mut s).await;

    // Second bind on the same connection should be rejected.
    send_pdu(
        &mut s,
        Pdu::BindTransmitter(bind_body()),
        2,
        CommandStatus::ESME_ROK,
    )
    .await;
    let (pdu, _seq, status) = recv_pdu(&mut s).await;
    assert!(matches!(pdu, Pdu::GenericNack(_)));
    assert_eq!(status, CommandStatus::ESME_RALYBND);
}

// ── submit_sm ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn submit_sm_recorded_and_acknowledged() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;

    send_pdu(
        &mut s,
        Pdu::BindTransmitter(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    recv_pdu(&mut s).await;

    send_pdu(
        &mut s,
        Pdu::SubmitSm(submit_body("12345", "67890", b"Hello")),
        2,
        CommandStatus::ESME_ROK,
    )
    .await;
    let (pdu, seq, status) = recv_pdu(&mut s).await;

    assert_eq!(seq, 2);
    assert_eq!(status, CommandStatus::ESME_ROK);
    let Pdu::SubmitSmResp(resp) = pdu else {
        panic!("expected submit_sm_resp")
    };
    assert_eq!(resp.message_id, "1");

    let submitted = smsc.submitted();
    assert_eq!(submitted.len(), 1);
    assert_eq!(submitted[0].message_id, "1");
    assert_eq!(submitted[0].source_addr, "12345");
    assert_eq!(submitted[0].destination_addr, "67890");
    assert_eq!(submitted[0].short_message, b"Hello");
}

#[tokio::test]
async fn submit_sm_message_ids_increment() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;

    send_pdu(
        &mut s,
        Pdu::BindTransmitter(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    recv_pdu(&mut s).await;

    for i in 2..=4u32 {
        send_pdu(
            &mut s,
            Pdu::SubmitSm(submit_body("src", "dst", b"msg")),
            i,
            CommandStatus::ESME_ROK,
        )
        .await;
        recv_pdu(&mut s).await;
    }

    let submitted = smsc.submitted();
    assert_eq!(submitted.len(), 3);
    assert_eq!(submitted[0].message_id, "1");
    assert_eq!(submitted[1].message_id, "2");
    assert_eq!(submitted[2].message_id, "3");
}

// ── session rules (§2.1) ──────────────────────────────────────────────────────

#[tokio::test]
async fn rx_session_rejects_submit_sm() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;

    send_pdu(
        &mut s,
        Pdu::BindReceiver(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    recv_pdu(&mut s).await;

    send_pdu(
        &mut s,
        Pdu::SubmitSm(submit_body("src", "dst", b"x")),
        2,
        CommandStatus::ESME_ROK,
    )
    .await;
    let (pdu, _seq, status) = recv_pdu(&mut s).await;
    assert!(matches!(pdu, Pdu::GenericNack(_)));
    assert_eq!(status, CommandStatus::ESME_RINVBNDSTS);
}

#[tokio::test]
async fn unbound_submit_sm_rejected() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;

    send_pdu(
        &mut s,
        Pdu::SubmitSm(submit_body("src", "dst", b"x")),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    let (pdu, _seq, status) = recv_pdu(&mut s).await;
    assert!(matches!(pdu, Pdu::GenericNack(_)));
    assert_eq!(status, CommandStatus::ESME_RINVBNDSTS);
}

// ── enquire_link ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn enquire_link_answered() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;

    send_pdu(
        &mut s,
        Pdu::BindTransceiver(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    recv_pdu(&mut s).await;

    send_pdu(
        &mut s,
        Pdu::EnquireLink(HeaderOnlyBody),
        2,
        CommandStatus::ESME_ROK,
    )
    .await;
    let (pdu, seq, status) = recv_pdu(&mut s).await;

    assert!(matches!(pdu, Pdu::EnquireLinkResp(_)));
    assert_eq!(seq, 2);
    assert_eq!(status, CommandStatus::ESME_ROK);
}

// ── unbind ────────────────────────────────────────────────────────────────────

#[tokio::test]
async fn unbind_closes_session() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;

    send_pdu(
        &mut s,
        Pdu::BindTransmitter(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    recv_pdu(&mut s).await;

    send_pdu(
        &mut s,
        Pdu::Unbind(HeaderOnlyBody),
        2,
        CommandStatus::ESME_ROK,
    )
    .await;
    let (pdu, seq, status) = recv_pdu(&mut s).await;

    assert!(matches!(pdu, Pdu::UnbindResp(_)));
    assert_eq!(seq, 2);
    assert_eq!(status, CommandStatus::ESME_ROK);
}

// ── multi-session ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn rx_and_tx_on_separate_connections_receipt_arrives_on_rx() {
    let smsc = MockSmsc::start().await;

    // Connection A: RX (receives deliver_sm).
    let mut rx_conn = connect(smsc.port()).await;
    send_pdu(
        &mut rx_conn,
        Pdu::BindReceiver(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    recv_pdu(&mut rx_conn).await;

    // Connection B: TX (sends submit_sm).
    let mut tx_conn = connect(smsc.port()).await;
    send_pdu(
        &mut tx_conn,
        Pdu::BindTransmitter(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    recv_pdu(&mut tx_conn).await;

    send_pdu(
        &mut tx_conn,
        Pdu::SubmitSm(submit_body("12345", "67890", b"Hello")),
        2,
        CommandStatus::ESME_ROK,
    )
    .await;
    let (resp_pdu, _, _) = recv_pdu(&mut tx_conn).await;
    let Pdu::SubmitSmResp(resp) = resp_pdu else {
        panic!("expected submit_sm_resp")
    };

    // deliver_receipt must route to the RX connection.
    smsc.deliver_receipt(&resp.message_id).await.unwrap();

    let (pdu, _seq, status) = recv_pdu(&mut rx_conn).await;
    assert_eq!(status, CommandStatus::ESME_ROK);
    let Pdu::DeliverSm(deliver) = pdu else {
        panic!("expected deliver_sm on RX connection")
    };
    assert_eq!(deliver.esm_class, 0x04);
    assert_eq!(deliver.source_addr, "67890");
    assert_eq!(deliver.destination_addr, "12345");
}

#[tokio::test]
async fn trx_survives_other_connection_close() {
    let smsc = MockSmsc::start().await;

    // Connection A: TRX — the one we care about.
    let mut trx_conn = connect(smsc.port()).await;
    send_pdu(
        &mut trx_conn,
        Pdu::BindTransceiver(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    recv_pdu(&mut trx_conn).await;

    send_pdu(
        &mut trx_conn,
        Pdu::SubmitSm(submit_body("src", "dst", b"ping")),
        2,
        CommandStatus::ESME_ROK,
    )
    .await;
    let (resp_pdu, _, _) = recv_pdu(&mut trx_conn).await;
    let Pdu::SubmitSmResp(resp) = resp_pdu else {
        panic!("expected submit_sm_resp")
    };
    let message_id = resp.message_id.clone();

    // Connection B: TX — binds then unbinds cleanly so the session is
    // removed before we call deliver_receipt.
    {
        let mut other = connect(smsc.port()).await;
        send_pdu(
            &mut other,
            Pdu::BindTransmitter(bind_body()),
            1,
            CommandStatus::ESME_ROK,
        )
        .await;
        recv_pdu(&mut other).await;
        send_pdu(
            &mut other,
            Pdu::Unbind(HeaderOnlyBody),
            2,
            CommandStatus::ESME_ROK,
        )
        .await;
        recv_pdu(&mut other).await; // unbind_resp confirms session removed
    }

    // The TRX session must still be reachable.
    smsc.deliver_receipt(&message_id).await.unwrap();

    let (pdu, _seq, status) = recv_pdu(&mut trx_conn).await;
    assert_eq!(status, CommandStatus::ESME_ROK);
    let Pdu::DeliverSm(deliver) = pdu else {
        panic!("expected deliver_sm on TRX connection after other connection closed")
    };
    assert_eq!(deliver.esm_class, 0x04);
}

// ── deliver_receipt ───────────────────────────────────────────────────────────

#[tokio::test]
async fn deliver_receipt_sent_to_trx_session() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;

    // Bind as transceiver so we can submit and receive.
    send_pdu(
        &mut s,
        Pdu::BindTransceiver(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    recv_pdu(&mut s).await;

    // Submit a message so there is a known message_id.
    send_pdu(
        &mut s,
        Pdu::SubmitSm(submit_body("12345", "67890", b"Test")),
        2,
        CommandStatus::ESME_ROK,
    )
    .await;
    let (resp_pdu, _, _) = recv_pdu(&mut s).await;
    let Pdu::SubmitSmResp(resp) = resp_pdu else {
        panic!("expected submit_sm_resp")
    };
    let message_id = resp.message_id.clone();

    // Ask the mock to deliver a receipt for that message.
    smsc.deliver_receipt(&message_id).await.unwrap();

    // The ESME should receive a deliver_sm with esm_class=0x04 (delivery receipt).
    let (pdu, _seq, status) = recv_pdu(&mut s).await;
    assert_eq!(status, CommandStatus::ESME_ROK);
    let Pdu::DeliverSm(deliver) = pdu else {
        panic!("expected deliver_sm")
    };
    assert_eq!(deliver.esm_class, 0x04);
    // Addresses are swapped: original dst→src, original src→dst.
    assert_eq!(deliver.source_addr, "67890");
    assert_eq!(deliver.destination_addr, "12345");
    assert!(deliver.short_message.starts_with(b"id:"));
    assert!(
        deliver
            .short_message
            .windows(message_id.len())
            .any(|w| w == message_id.as_bytes())
    );
}

#[tokio::test]
async fn deliver_receipt_no_session_errors() {
    let smsc = MockSmsc::start().await;
    let result = smsc.deliver_receipt("1").await;
    assert!(matches!(
        result,
        Err(smppkit::testkit::MockError::NoActiveSession)
    ));
}

#[tokio::test]
async fn deliver_receipt_unknown_message_id_errors() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;

    send_pdu(
        &mut s,
        Pdu::BindTransceiver(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    recv_pdu(&mut s).await;

    let result = smsc.deliver_receipt("999").await;
    assert!(matches!(
        result,
        Err(smppkit::testkit::MockError::UnknownMessageId)
    ));
}

#[tokio::test]
async fn deliver_receipt_rejected_on_tx_session() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;

    // Bind as transmitter — cannot receive deliver_sm.
    send_pdu(
        &mut s,
        Pdu::BindTransmitter(bind_body()),
        1,
        CommandStatus::ESME_ROK,
    )
    .await;
    recv_pdu(&mut s).await;

    // Submit so there is a known message_id.
    send_pdu(
        &mut s,
        Pdu::SubmitSm(submit_body("src", "dst", b"x")),
        2,
        CommandStatus::ESME_ROK,
    )
    .await;
    recv_pdu(&mut s).await;

    let result = smsc.deliver_receipt("1").await;
    assert!(matches!(
        result,
        Err(smppkit::testkit::MockError::NoActiveSession)
    ));
}
