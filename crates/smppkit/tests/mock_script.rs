//! Scripted answers of the mock SMSC, seen from the client.

use std::time::Duration;

use smppkit::client::{Client, ClientError, Session};
use smppkit::codec::{CommandStatus, HeaderOnlyBody, Pdu, SubmitSm};
use smppkit::testkit::{MockEvent, MockSmsc};
use tokio::net::TcpStream;
use tokio::time::{Instant, timeout};

const OK: CommandStatus = CommandStatus::ESME_ROK;
const THROTTLED: CommandStatus = CommandStatus::ESME_RTHROTTLED;

fn message(text: &str) -> SubmitSm {
    SubmitSm::new("12345", "33600000000", text)
}

async fn client(smsc: &MockSmsc) -> Client<TcpStream> {
    Client::connect(smsc.addr())
        .await
        .unwrap()
        .request_timeout(Duration::from_millis(300))
        .bind_timeout(Duration::from_millis(300))
}

async fn session(smsc: &MockSmsc) -> Session {
    let client = client(smsc).await;
    client.bind_transceiver("esme", "pw").await.unwrap()
}

/// Submits `n` messages one by one: `true` for each accepted one, `false` for
/// each throttled one.
async fn submit_all(session: &Session, n: usize) -> Vec<bool> {
    let mut accepted = Vec::new();
    for _ in 0..n {
        accepted.push(match session.submit(message("hi")).await {
            Ok(_) => true,
            Err(ClientError::Rejected(THROTTLED)) => false,
            Err(e) => panic!("{e}"),
        });
    }
    accepted
}

fn texts(smsc: &MockSmsc) -> Vec<Vec<u8>> {
    let submitted = smsc.submitted().into_iter();
    submitted.map(|m| m.short_message).collect()
}

#[tokio::test]
async fn nth_and_first_choose_the_requests() {
    let smsc = MockSmsc::start().await;
    smsc.on_submit().nth(2).reply(THROTTLED);
    let session = session(&smsc).await;
    assert_eq!(submit_all(&session, 3).await, [true, false, true]);
    assert_eq!(smsc.submitted().len(), 2);

    // Counted from the creation of the rule.
    smsc.on_submit().first(2).reply(THROTTLED);
    assert_eq!(submit_all(&session, 3).await, [false, false, true]);
}

#[tokio::test]
async fn the_latest_matching_rule_wins() {
    let smsc = MockSmsc::start().await;
    let session = session(&smsc).await;
    smsc.on_submit().reply(THROTTLED);
    smsc.on_submit().nth(2).reply(OK);
    assert_eq!(submit_all(&session, 3).await, [false, true, false]);

    // Back to normal.
    smsc.on_submit().reply(OK);
    assert_eq!(submit_all(&session, 2).await, [true, true]);
}

#[tokio::test]
async fn requests_are_counted_on_all_connections() {
    let smsc = MockSmsc::start().await;
    smsc.on_submit().nth(2).reply(THROTTLED);
    let (first, second) = (session(&smsc).await, session(&smsc).await);
    assert_eq!(submit_all(&first, 1).await, [true]);
    assert_eq!(submit_all(&second, 1).await, [false]);
}

/// A request that the session rules forbid is refused as usual, and not counted.
#[tokio::test]
async fn forbidden_requests_do_not_count() {
    let smsc = MockSmsc::start().await;
    smsc.on_submit().nth(1).reply(THROTTLED);
    let receiver = client(&smsc).await.bind_receiver("esme", "pw").await;
    assert!(matches!(
        receiver.unwrap().submit(message("hi")).await,
        Err(ClientError::Rejected(CommandStatus::ESME_RINVBNDSTS))
    ));
    let session = session(&smsc).await;
    assert_eq!(submit_all(&session, 2).await, [false, true]);
}

#[tokio::test]
#[should_panic(expected = "counted from 1")]
async fn nth_zero_panics() {
    let smsc = MockSmsc::start().await;
    let _ = smsc.on_submit().nth(0);
}

/// Only the delayed answer is late: the next one overtakes it.
#[tokio::test]
async fn a_delay_does_not_block_the_other_requests() {
    let smsc = MockSmsc::start().await;
    let delay = Duration::from_millis(100);
    smsc.on_submit().nth(1).delay(delay).reply(OK);
    let session = session(&smsc).await;

    let start = Instant::now();
    let slow = async {
        let response = session.submit(message("slow")).await.unwrap();
        (response.message_id, start.elapsed())
    };
    let fast = async {
        let response = session.submit(message("fast")).await.unwrap();
        (response.message_id, start.elapsed())
    };
    let ((slow_id, slow_time), (fast_id, fast_time)) = tokio::join!(slow, fast);
    assert!(slow_time >= delay, "{slow_time:?}");
    assert!(fast_time < slow_time, "{fast_time:?} {slow_time:?}");
    // Numbered in the order of arrival.
    assert_eq!((slow_id.as_str(), fast_id.as_str()), ("1", "2"));
}

/// The response is lost, but the SMSC has the message.
#[tokio::test]
async fn submit_without_reply_times_out() {
    let smsc = MockSmsc::start().await;
    smsc.on_submit().nth(1).no_reply();
    let session = session(&smsc).await;
    assert!(matches!(
        session.submit(message("lost")).await,
        Err(ClientError::Timeout)
    ));
    session.submit(message("next")).await.unwrap();
    assert_eq!(texts(&smsc), [b"lost", b"next"]);
}

/// The connection is really closed, at once or after a delay, and the
/// application can connect again.
#[tokio::test]
async fn submit_then_disconnect() {
    for delay in [Duration::ZERO, Duration::from_millis(50)] {
        let smsc = MockSmsc::start().await;
        let mut events = smsc.events();
        smsc.on_submit().nth(1).delay(delay).disconnect();
        let broken = session(&smsc).await;
        assert!(matches!(
            broken.submit(message("cut")).await,
            Err(ClientError::Closed)
        ));
        let disconnected =
            async { while !matches!(events.recv().await, Some(MockEvent::Disconnected { .. })) {} };
        timeout(Duration::from_secs(5), disconnected).await.unwrap();
        // Waits for the reconnection.
        smsc.deliver_receipt("1").await.unwrap();

        let session = session(&smsc).await;
        let receipt = session.delivers().recv().await.unwrap().delivery_receipt();
        assert_eq!(receipt.unwrap().message_id, "1");
        session.submit(message("again")).await.unwrap();
        assert_eq!(texts(&smsc), [b"cut".as_slice(), b"again"]);
    }
}

/// The mock closes the connection by itself, even if the ESME keeps it open.
#[tokio::test]
async fn disconnect_does_not_wait_for_the_esme() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let smsc = MockSmsc::start().await;
    let mut events = smsc.events();
    smsc.on_bind().disconnect();

    let mut stream = TcpStream::connect(smsc.addr()).await.unwrap();
    #[rustfmt::skip]
    stream.write_all(&[
        0x00, 0x00, 0x00, 0x17, // command_length  = 23
        0x00, 0x00, 0x00, 0x02, // command_id      = bind_transmitter
        0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
        0x00, 0x00, 0x00, 0x01, // sequence_number = 1
        0x00,                   // system_id       = ""
        0x00,                   // password        = ""
        0x00,                   // system_type     = ""
        0x34,                   // interface_version
        0x00,                   // addr_ton
        0x00,                   // addr_npi
        0x00,                   // address_range   = ""
    ])
    .await
    .unwrap();
    let wait =
        async { while !matches!(events.recv().await, Some(MockEvent::Disconnected { .. })) {} };
    timeout(Duration::from_secs(5), wait).await.unwrap();
    assert_eq!(stream.read(&mut [0; 16]).await.unwrap(), 0);
}

#[tokio::test]
async fn bind_failures() {
    let smsc = MockSmsc::start().await;
    smsc.on_bind().nth(1).reply(CommandStatus::ESME_RINVPASWD);
    smsc.on_bind().nth(2).no_reply();
    smsc.on_bind().nth(3).disconnect();
    // Longer than the bind timeout of the client.
    smsc.on_bind()
        .nth(4)
        .delay(Duration::from_millis(600))
        .reply(OK);

    let bind = || async { client(&smsc).await.bind_transmitter("esme", "pw").await };
    assert!(matches!(
        bind().await,
        Err(ClientError::BindFailed(CommandStatus::ESME_RINVPASWD))
    ));
    assert!(matches!(bind().await, Err(ClientError::Timeout)));
    assert!(matches!(bind().await, Err(ClientError::Io(_))));
    assert!(matches!(bind().await, Err(ClientError::Timeout)));
    bind().await.unwrap();
}

/// A dead link is noticed by the client.
#[tokio::test]
async fn unanswered_enquire_link_closes_the_session() {
    let smsc = MockSmsc::start().await;
    smsc.on_enquire_link().no_reply();
    let session = client(&smsc)
        .await
        .enquire_link_interval(Duration::from_millis(20))
        .bind_transceiver("esme", "pw")
        .await
        .unwrap();
    let closed = timeout(Duration::from_secs(5), session.delivers().recv()).await;
    assert_eq!(closed.unwrap(), None);
}

#[tokio::test]
async fn unbind_failures() {
    let smsc = MockSmsc::start().await;
    let mut events = smsc.events();
    smsc.on_unbind().nth(1).reply(CommandStatus::ESME_RSYSERR);
    smsc.on_unbind().nth(2).no_reply();
    let delay = Duration::from_millis(50);
    smsc.on_unbind().nth(3).delay(delay).reply(OK);

    assert!(matches!(
        session(&smsc).await.unbind().await,
        Err(ClientError::Rejected(CommandStatus::ESME_RSYSERR))
    ));
    assert!(matches!(
        session(&smsc).await.unbind().await,
        Err(ClientError::Timeout)
    ));
    let last = session(&smsc).await;
    let start = Instant::now();
    last.unbind().await.unwrap();
    assert!(start.elapsed() >= delay);

    // Exactly two answers: the refusal and the delayed one.
    let mut answers = Vec::new();
    while answers.len() < 2 {
        if let Some(MockEvent::Sent {
            pdu: Pdu::UnbindResp(HeaderOnlyBody),
            status,
            ..
        }) = events.recv().await
        {
            answers.push(status);
        }
    }
    assert_eq!(answers, [CommandStatus::ESME_RSYSERR, OK]);
}

#[tokio::test]
async fn receipt_text_is_masked_on_demand() {
    let smsc = MockSmsc::start().await;
    let session = session(&smsc).await;
    let delivers = session.delivers();
    let id = session.submit(message("secret")).await.unwrap().message_id;

    for (mask, text) in [(false, "secret"), (true, "XXXXX"), (false, "secret")] {
        smsc.mask_receipt_text(mask);
        smsc.deliver_receipt(&id).await.unwrap();
        let receipt = delivers.recv().await.unwrap().delivery_receipt().unwrap();
        assert_eq!(receipt.message_id, id);
        assert_eq!(receipt.text.as_deref(), Some(text.as_bytes()));
    }
    assert_eq!(smsc.submitted()[0].short_message, b"secret");
}
