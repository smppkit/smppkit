//! Integration tests for the mock SMSC (feature `testkit`, §2.1).
//!
//! Each test connects a raw TCP client, exchanges PDUs at the wire level, and
//! verifies the mock's behaviour: bind acceptance, submit_sm recording,
//! deliver_sm delivery, and session-rule enforcement.

use smppkit::codec::{
    BindBody, CommandId, CommandStatus, DecodeError, DeliverSmResp, EsmClass, HEADER_LEN, Header,
    HeaderOnlyBody, MAX_PDU_LEN, Pdu, SubmitSm,
};
use smppkit::testkit::{MockError, MockEvent, MockEvents, MockSmsc};
use std::time::Duration;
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
    }
}

fn submit_body(src: &str, dst: &str, msg: &[u8]) -> SubmitSm {
    SubmitSm::new(src, dst, msg)
        .source_ton_npi(1, 1)
        .dest_ton_npi(1, 1)
        .registered_delivery(1)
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
    assert!(matches!(pdu, Pdu::BindTransmitterResp(_)));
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
    assert!(matches!(pdu, Pdu::SubmitSmResp(_)));
    assert_eq!(status, CommandStatus::ESME_RINVBNDSTS);
    assert!(smsc.submitted().is_empty());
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
    assert!(matches!(pdu, Pdu::SubmitSmResp(_)));
    assert_eq!(status, CommandStatus::ESME_RINVBNDSTS);
    assert!(smsc.submitted().is_empty());
}

/// A refused request gets its own response. Only an unknown command gets a
/// `generic_nack` (§4.3).
#[tokio::test]
async fn refused_requests_get_their_own_response() {
    let smsc = MockSmsc::start().await;
    let mut s = connect(smsc.port()).await;
    let ok = CommandStatus::ESME_ROK;
    let not_bound = CommandStatus::ESME_RINVBNDSTS;

    // Before the bind.
    send_pdu(&mut s, Pdu::EnquireLink(HeaderOnlyBody), 1, ok).await;
    let answer = recv_pdu(&mut s).await;
    assert_eq!(answer, (Pdu::EnquireLinkResp(HeaderOnlyBody), 1, not_bound));
    send_pdu(&mut s, Pdu::Unbind(HeaderOnlyBody), 2, ok).await;
    let answer = recv_pdu(&mut s).await;
    assert_eq!(answer, (Pdu::UnbindResp(HeaderOnlyBody), 2, not_bound));

    #[rustfmt::skip]
    s.write_all(&[
        0x00, 0x00, 0x00, 0x10, // command_length  = 16
        0x00, 0x00, 0x00, 0x99, // command_id      = not in the spec
        0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
        0x00, 0x00, 0x00, 0x03, // sequence_number = 3
    ])
    .await
    .unwrap();
    let nack = Pdu::GenericNack(HeaderOnlyBody);
    let answer = recv_pdu(&mut s).await;
    assert_eq!(answer, (nack, 3, CommandStatus::ESME_RINVCMDID));

    // Already bound: each kind of bind gets its own response.
    send_pdu(&mut s, Pdu::BindReceiver(bind_body()), 4, ok).await;
    assert_eq!(recv_pdu(&mut s).await.2, ok);
    send_pdu(&mut s, Pdu::BindReceiver(bind_body()), 5, ok).await;
    let (pdu, _, status) = recv_pdu(&mut s).await;
    assert!(matches!(pdu, Pdu::BindReceiverResp(_)));
    assert_eq!(status, CommandStatus::ESME_RALYBND);
    send_pdu(&mut s, Pdu::BindTransceiver(bind_body()), 6, ok).await;
    let (pdu, _, status) = recv_pdu(&mut s).await;
    assert!(matches!(pdu, Pdu::BindTransceiverResp(_)));
    assert_eq!(status, CommandStatus::ESME_RALYBND);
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
    assert_eq!(deliver.esm_class, EsmClass(0x04));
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
    assert_eq!(deliver.esm_class, EsmClass(0x04));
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
    assert_eq!(deliver.esm_class, EsmClass(0x04));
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

// ── receipt queue ─────────────────────────────────────────────────────────────

/// Binds and checks that the bind is accepted.
async fn bound(smsc: &MockSmsc, bind: fn(BindBody) -> Pdu, system_id: &str) -> TcpStream {
    let mut s = connect(smsc.port()).await;
    let body = BindBody {
        system_id: system_id.to_owned(),
        ..bind_body()
    };
    send_pdu(&mut s, bind(body), 1, CommandStatus::ESME_ROK).await;
    let (pdu, _, status) = recv_pdu(&mut s).await;
    // The bind response comes before any receipt.
    assert!(!matches!(pdu, Pdu::DeliverSm(_)));
    assert_eq!(status, CommandStatus::ESME_ROK);
    s
}

/// Submits a message and returns its `message_id`.
async fn submit(s: &mut TcpStream) -> String {
    let pdu = Pdu::SubmitSm(submit_body("1", "2", b"x"));
    send_pdu(s, pdu, 2, CommandStatus::ESME_ROK).await;
    let Pdu::SubmitSmResp(resp) = recv_pdu(s).await.0 else {
        panic!("expected submit_sm_resp")
    };
    resp.message_id
}

/// Waits for a receipt, answers with `status`, and returns its `message_id`.
async fn receive(s: &mut TcpStream, status: CommandStatus) -> String {
    let (pdu, seq, _) = tokio::time::timeout(Duration::from_secs(5), recv_pdu(s))
        .await
        .expect("a receipt should arrive");
    let Pdu::DeliverSm(sm) = pdu else {
        panic!("expected deliver_sm, got {pdu:?}")
    };
    let resp = Pdu::DeliverSmResp(DeliverSmResp {
        message_id: String::new(),
        tlvs: vec![],
    });
    send_pdu(s, resp, seq, status).await;
    sm.delivery_receipt().unwrap().message_id
}

/// Nothing is waiting on this session: the next PDU answers `enquire_link`.
async fn assert_quiet(s: &mut TcpStream) {
    send_pdu(
        s,
        Pdu::EnquireLink(HeaderOnlyBody),
        99,
        CommandStatus::ESME_ROK,
    )
    .await;
    let (pdu, seq, _) = recv_pdu(s).await;
    assert_eq!((pdu, seq), (Pdu::EnquireLinkResp(HeaderOnlyBody), 99));
}

async fn wait_for(events: &mut MockEvents, matches: impl Fn(&MockEvent) -> bool) {
    let wait = async { while !matches(&events.recv().await.unwrap()) {} };
    tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .expect("the event should happen");
}

fn disconnected(event: &MockEvent) -> bool {
    matches!(event, MockEvent::Disconnected { .. })
}

/// Receipts asked for while the ESME is away arrive after its next bind, in
/// order and only once.
#[tokio::test]
async fn receipts_wait_for_the_next_bind() {
    let ok = CommandStatus::ESME_ROK;
    for bind in [Pdu::BindTransceiver, Pdu::BindReceiver] {
        let smsc = MockSmsc::start().await;
        let mut events = smsc.events();
        let mut s = bound(&smsc, Pdu::BindTransceiver, "esme").await;
        let ids = [submit(&mut s).await, submit(&mut s).await];
        assert_eq!(smsc.submitted()[0].system_id, "esme");
        drop(s);
        wait_for(&mut events, disconnected).await;
        for id in &ids {
            smsc.deliver_receipt(id).await.unwrap();
            let queued = MockEvent::ReceiptQueued {
                system_id: "esme".to_owned(),
                message_id: id.clone(),
            };
            assert_eq!(events.recv().await, Some(queued));
        }

        // A transmitter cannot take them.
        let mut tx = bound(&smsc, Pdu::BindTransmitter, "esme").await;
        assert_quiet(&mut tx).await;

        let mut s = bound(&smsc, bind, "esme").await;
        assert_eq!(receive(&mut s, ok).await, ids[0]);
        assert_eq!(receive(&mut s, ok).await, ids[1]);
        drop(s);
        let mut s = bound(&smsc, bind, "esme").await;
        assert_quiet(&mut s).await;
    }
}

/// The connection drops before the `deliver_sm_resp`: the receipt comes back.
#[tokio::test]
async fn unacknowledged_receipt_is_sent_again() {
    let smsc = MockSmsc::start().await;
    let mut s = bound(&smsc, Pdu::BindTransceiver, "esme").await;
    let id = submit(&mut s).await;
    smsc.deliver_receipt(&id).await.unwrap();
    let (pdu, first_seq, _) = recv_pdu(&mut s).await;
    assert!(matches!(pdu, Pdu::DeliverSm(_)));
    drop(s);

    let mut s = bound(&smsc, Pdu::BindTransceiver, "esme").await;
    let (again, seq, _) = recv_pdu(&mut s).await;
    assert_eq!(again, pdu);
    assert_ne!(seq, first_seq);
}

/// Another session of the same ESME takes over at once, also after an unbind.
#[tokio::test]
async fn unacknowledged_receipt_moves_to_another_session() {
    let ok = CommandStatus::ESME_ROK;
    for unbind in [false, true] {
        let smsc = MockSmsc::start().await;
        let mut first = bound(&smsc, Pdu::BindTransceiver, "esme").await;
        let mut second = bound(&smsc, Pdu::BindReceiver, "esme").await;
        let id = submit(&mut first).await;
        smsc.deliver_receipt(&id).await.unwrap();
        assert!(matches!(recv_pdu(&mut first).await.0, Pdu::DeliverSm(_)));
        assert_quiet(&mut second).await;

        if unbind {
            send_pdu(&mut first, Pdu::Unbind(HeaderOnlyBody), 3, ok).await;
        } else {
            drop(first);
        }
        assert_eq!(receive(&mut second, ok).await, id);
    }
}

/// An ESME that answers with an error gets the receipt after its next bind, not
/// before.
#[tokio::test]
async fn refused_receipt_is_sent_again_after_the_next_bind() {
    let smsc = MockSmsc::start().await;
    let mut s = bound(&smsc, Pdu::BindTransceiver, "esme").await;
    let id = submit(&mut s).await;
    smsc.deliver_receipt(&id).await.unwrap();
    assert_eq!(receive(&mut s, CommandStatus::ESME_RMSGQFUL).await, id);
    // A new transmitter does not trigger it either.
    let _tx = bound(&smsc, Pdu::BindTransmitter, "esme").await;
    assert_quiet(&mut s).await;
    drop(s);

    let mut s = bound(&smsc, Pdu::BindTransceiver, "esme").await;
    assert_eq!(receive(&mut s, CommandStatus::ESME_ROK).await, id);
}

/// Each account only gets its own receipts, even if another one bound first.
#[tokio::test]
async fn receipts_go_to_the_account_that_submitted() {
    let ok = CommandStatus::ESME_ROK;
    let smsc = MockSmsc::start().await;
    let mut other = bound(&smsc, Pdu::BindTransceiver, "other").await;
    let mut esme = bound(&smsc, Pdu::BindTransceiver, "esme").await;
    let id = submit(&mut esme).await;
    let other_id = submit(&mut other).await;

    smsc.deliver_receipt(&id).await.unwrap();
    assert_eq!(receive(&mut esme, ok).await, id);
    smsc.deliver_receipt(&other_id).await.unwrap();
    assert_eq!(receive(&mut other, ok).await, other_id);

    // Same thing when the account is away.
    let mut events = smsc.events();
    drop(esme);
    wait_for(&mut events, disconnected).await;
    smsc.deliver_receipt(&id).await.unwrap();
    assert_quiet(&mut other).await;
    let mut esme = bound(&smsc, Pdu::BindTransceiver, "esme").await;
    assert_eq!(receive(&mut esme, ok).await, id);
    assert_quiet(&mut other).await;
}

// ── events and listen address ─────────────────────────────────────────────────

/// Every step of a session is reported, in order.
#[tokio::test]
async fn events_report_the_whole_session() {
    let smsc = MockSmsc::start().await;
    let mut events = smsc.events();
    let mut s = connect(smsc.port()).await;
    let peer = s.local_addr().unwrap();
    let ok = CommandStatus::ESME_ROK;

    send_pdu(&mut s, Pdu::BindTransmitter(bind_body()), 7, ok).await;
    let (bind_resp, _, _) = recv_pdu(&mut s).await;
    send_pdu(&mut s, Pdu::Unbind(HeaderOnlyBody), 8, ok).await;
    recv_pdu(&mut s).await;

    let received = |pdu, sequence_number| MockEvent::Received {
        peer,
        pdu,
        sequence_number,
        status: ok,
    };
    let sent = |pdu, sequence_number| MockEvent::Sent {
        peer,
        pdu,
        sequence_number,
        status: ok,
    };
    for expected in [
        MockEvent::Connected { peer },
        received(Pdu::BindTransmitter(bind_body()), 7),
        sent(bind_resp, 7),
        received(Pdu::Unbind(HeaderOnlyBody), 8),
        sent(Pdu::UnbindResp(HeaderOnlyBody), 8),
        MockEvent::Disconnected { peer },
    ] {
        assert_eq!(events.recv().await, Some(expected));
    }
}

// ── invalid PDUs ──────────────────────────────────────────────────────────────

/// A PDU with this body, valid or not, and `sequence_number` 9.
fn raw_pdu(command_id: CommandId, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    Header {
        command_length: u32::try_from(HEADER_LEN + body.len()).unwrap(),
        command_id,
        command_status: CommandStatus::ESME_ROK,
        sequence_number: 9,
    }
    .encode(&mut bytes);
    bytes.extend(body);
    bytes
}

/// The body of a `submit_sm`, then a TLV that announces 2 bytes and has one.
fn body_with_a_cut_tlv() -> Vec<u8> {
    let mut bytes = Vec::new();
    submit_body("1", "2", b"x").encode(1, &mut bytes).unwrap();
    bytes.extend([0x02, 0x04, 0x00, 0x02, 0x01]);
    bytes[HEADER_LEN..].to_vec()
}

#[tokio::test]
async fn invalid_bind_is_reported_and_refused() {
    let smsc = MockSmsc::start().await;
    let mut events = smsc.events();
    let mut s = connect(smsc.port()).await;
    let peer = s.local_addr().unwrap();

    // bind_transmitter whose one-byte body has no NUL terminator.
    #[rustfmt::skip]
    s.write_all(&[
        0x00, 0x00, 0x00, 0x11, // command_length  = 17
        0x00, 0x00, 0x00, 0x02, // command_id      = bind_transmitter
        0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
        0x00, 0x00, 0x00, 0x01, // sequence_number = 1
        0x41,                   // system_id       = "A", unterminated
    ])
    .await
    .unwrap();

    let (pdu, seq, status) = recv_pdu(&mut s).await;
    assert!(matches!(pdu, Pdu::BindTransmitterResp(_)), "{pdu:?}");
    assert_eq!((seq, status), (1, CommandStatus::ESME_RINVCMDLEN));

    assert_eq!(events.recv().await, Some(MockEvent::Connected { peer }));
    let error = DecodeError::MissingNul { field: "system_id" };
    assert_eq!(
        events.recv().await,
        Some(MockEvent::DecodeFailed { peer, error })
    );

    // The connection is still open, and not bound.
    send_pdu(
        &mut s,
        Pdu::BindTransmitter(bind_body()),
        2,
        CommandStatus::ESME_ROK,
    )
    .await;
    assert_eq!(recv_pdu(&mut s).await.2, CommandStatus::ESME_ROK);
}

#[tokio::test]
async fn invalid_body_is_refused_and_the_session_goes_on() {
    let smsc = MockSmsc::start().await;
    // The invalid requests do not count: this is for the valid one below.
    smsc.on_submit()
        .nth(1)
        .reply(CommandStatus::ESME_RTHROTTLED);
    let mut s = bound(&smsc, Pdu::BindTransceiver, "esme").await;

    for (command_id, body, status) in [
        (
            CommandId::SubmitSm,
            body_with_a_cut_tlv(),
            CommandStatus::ESME_RINVOPTPARSTREAM,
        ),
        (CommandId::SubmitSm, vec![], CommandStatus::ESME_RINVCMDLEN),
        (CommandId::QuerySm, vec![], CommandStatus::ESME_RINVCMDLEN),
        (CommandId::DataSm, vec![], CommandStatus::ESME_RINVCMDLEN),
    ] {
        s.write_all(&raw_pdu(command_id, &body)).await.unwrap();
        let (pdu, seq, got) = recv_pdu(&mut s).await;
        let response = CommandId::from(u32::from(command_id) | 0x8000_0000);
        assert_eq!((pdu.command_id(), seq, got), (response, 9, status));
    }
    assert!(smsc.submitted().is_empty());

    let pdu = Pdu::SubmitSm(submit_body("1", "2", b"x"));
    send_pdu(&mut s, pdu.clone(), 10, CommandStatus::ESME_ROK).await;
    assert_eq!(recv_pdu(&mut s).await.2, CommandStatus::ESME_RTHROTTLED);
    send_pdu(&mut s, pdu, 11, CommandStatus::ESME_ROK).await;
    assert_eq!(recv_pdu(&mut s).await.2, CommandStatus::ESME_ROK);
}

/// A request that is not in the version of the session has no response of its own.
#[tokio::test]
async fn invalid_body_of_a_request_from_a_later_version() {
    for (smsc, command_id) in [
        (MockSmsc::start_v33().await, CommandId::DataSm),
        (MockSmsc::start_v34().await, CommandId::BroadcastSm),
    ] {
        let mut s = bound(&smsc, Pdu::BindTransmitter, "esme").await;
        s.write_all(&raw_pdu(command_id, &[])).await.unwrap();
        let (pdu, seq, status) = recv_pdu(&mut s).await;
        assert!(matches!(pdu, Pdu::GenericNack(_)), "{pdu:?}");
        assert_eq!((seq, status), (9, CommandStatus::ESME_RINVCMDID));
    }
}

/// A response, or a PDU without a response, is never answered.
#[tokio::test]
async fn invalid_body_without_an_answer() {
    let smsc = MockSmsc::start().await;
    let mut events = smsc.events();
    let mut s = bound(&smsc, Pdu::BindTransceiver, "esme").await;
    for command_id in [
        CommandId::DeliverSmResp,
        CommandId::Outbind,
        CommandId::AlertNotification,
    ] {
        // One byte, without a NUL terminator.
        s.write_all(&raw_pdu(command_id, b"A")).await.unwrap();
        wait_for(&mut events, |e| matches!(e, MockEvent::DecodeFailed { .. })).await;
    }
    let enquire_link = Pdu::EnquireLink(HeaderOnlyBody);
    send_pdu(&mut s, enquire_link, 10, CommandStatus::ESME_ROK).await;
    let (pdu, seq, _) = recv_pdu(&mut s).await;
    assert_eq!((pdu, seq), (Pdu::EnquireLinkResp(HeaderOnlyBody), 10));
}

#[tokio::test]
async fn invalid_length_is_reported_then_disconnected() {
    // Just under the header length, and just over the largest PDU.
    for length in [15, MAX_PDU_LEN + 1] {
        let smsc = MockSmsc::start().await;
        let mut events = smsc.events();
        let mut s = connect(smsc.port()).await;
        let peer = s.local_addr().unwrap();

        let mut header = [0u8; 16];
        header[..4].copy_from_slice(&length.to_be_bytes());
        s.write_all(&header).await.unwrap();

        assert_eq!(events.recv().await, Some(MockEvent::Connected { peer }));
        let error = DecodeError::InvalidLength(length);
        assert_eq!(
            events.recv().await,
            Some(MockEvent::DecodeFailed { peer, error })
        );
        assert_eq!(events.recv().await, Some(MockEvent::Disconnected { peer }));
    }
}

#[tokio::test]
async fn start_on_uses_the_given_address() {
    let first = MockSmsc::start_on("127.0.0.1:0").await.unwrap();
    assert_eq!(first.addr().port(), first.port());
    // The port is taken: an error, not a panic.
    assert!(MockSmsc::start_on(first.addr()).await.is_err());
}

/// The decoder accepts an address over 20 characters, the encoder does not: the
/// receipt fails cleanly and the session goes on.
#[tokio::test]
async fn receipt_for_an_invalid_address_errors() {
    let smsc = MockSmsc::start().await;
    let ok = CommandStatus::ESME_ROK;
    let mut s = connect(smsc.port()).await;
    send_pdu(&mut s, Pdu::BindTransceiver(bind_body()), 1, ok).await;
    recv_pdu(&mut s).await;

    // Encode a valid submit_sm, then lengthen its source address by one.
    let mut wire = Vec::new();
    submit_body(&"1".repeat(20), "2", b"x")
        .encode(2, &mut wire)
        .unwrap();
    wire.insert(19, b'1'); // header (16), service_type, ton, npi
    wire[3] += 1; // command_length
    s.write_all(&wire).await.unwrap();
    recv_pdu(&mut s).await;

    assert!(matches!(
        smsc.deliver_receipt("1").await,
        Err(MockError::InvalidReceipt(_))
    ));
    send_pdu(&mut s, Pdu::EnquireLink(HeaderOnlyBody), 3, ok).await;
    assert!(matches!(recv_pdu(&mut s).await.0, Pdu::EnquireLinkResp(_)));
}

/// With several receivers bound, the oldest connection gets the receipt.
#[tokio::test]
async fn receipt_goes_to_the_oldest_receiver() {
    let smsc = MockSmsc::start().await;
    let ok = CommandStatus::ESME_ROK;
    let mut sessions = Vec::new();
    for _ in 0..8 {
        let mut s = connect(smsc.port()).await;
        send_pdu(&mut s, Pdu::BindTransceiver(bind_body()), 1, ok).await;
        recv_pdu(&mut s).await;
        sessions.push(s);
    }
    let oldest = &mut sessions[0];
    send_pdu(oldest, Pdu::SubmitSm(submit_body("1", "2", b"x")), 2, ok).await;
    recv_pdu(oldest).await;

    smsc.deliver_receipt("1").await.unwrap();
    let (pdu, _, _) = tokio::time::timeout(Duration::from_secs(5), recv_pdu(oldest))
        .await
        .expect("the oldest session should get the receipt");
    assert!(matches!(pdu, Pdu::DeliverSm(_)));
}

/// A `deliver_sm_resp` is accepted once, with the `sequence_number` of the
/// `deliver_sm`.
#[tokio::test]
async fn deliver_sm_resp_must_match_a_deliver_sm() {
    let smsc = MockSmsc::start().await;
    let ok = CommandStatus::ESME_ROK;
    let mut s = connect(smsc.port()).await;
    let peer = s.local_addr().unwrap();
    send_pdu(&mut s, Pdu::BindTransceiver(bind_body()), 1, ok).await;
    recv_pdu(&mut s).await;
    send_pdu(&mut s, Pdu::SubmitSm(submit_body("1", "2", b"x")), 2, ok).await;
    recv_pdu(&mut s).await;
    smsc.deliver_receipt("1").await.unwrap();
    let (_, deliver_seq, _) = recv_pdu(&mut s).await;

    let mut events = smsc.events();
    let resp = || {
        Pdu::DeliverSmResp(DeliverSmResp {
            message_id: String::new(),
            tlvs: vec![],
        })
    };
    // Wrong number, right one, right one again.
    for seq in [deliver_seq + 100, deliver_seq, deliver_seq] {
        send_pdu(&mut s, resp(), seq, ok).await;
    }
    for seq in [deliver_seq + 100, deliver_seq] {
        let (pdu, got, status) = recv_pdu(&mut s).await;
        assert!(matches!(pdu, Pdu::GenericNack(_)));
        assert_eq!((got, status), (seq, CommandStatus::ESME_RSYSERR));
    }
    let mut unexpected = Vec::new();
    while unexpected.len() < 2 {
        if let MockEvent::UnexpectedResponse {
            peer: p,
            sequence_number,
        } = events.recv().await.unwrap()
        {
            assert_eq!(p, peer);
            unexpected.push(sequence_number);
        }
    }
    assert_eq!(unexpected, [deliver_seq + 100, deliver_seq]);
}
