//! Reconnection of the client, against `MockSmsc`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use smppkit::client::{Client, ClientError, ConnectionState, Session};
use smppkit::codec::{CommandStatus, Pdu, SubmitSm};
use smppkit::testkit::{MockEvent, MockEvents, MockSmsc};
use tokio::net::TcpStream;
use tokio::time::timeout;

const LIMIT: Duration = Duration::from_secs(5);

fn message(text: &str) -> SubmitSm {
    SubmitSm::new("12345", "33600000000", text)
}

/// A client that reconnects after a very short delay.
async fn connect(addr: SocketAddr) -> Client<TcpStream> {
    Client::reconnecting(move || Client::connect(addr))
        .await
        .unwrap()
        .reconnect_delay(Duration::from_millis(20), Duration::from_millis(50))
}

async fn bound(smsc: &MockSmsc) -> Session {
    let client = connect(smsc.addr()).await;
    client.bind_transceiver("esme", "secret").await.unwrap()
}

async fn wait_connected(session: &Session) {
    timeout(LIMIT, session.wait_connected())
        .await
        .expect("no reconnection")
        .unwrap();
}

/// Waits until the mock has received `count` binds.
async fn wait_for_binds(events: &mut MockEvents, count: usize) {
    let mut seen = 0;
    while seen < count {
        let event = timeout(LIMIT, events.recv()).await.expect("no bind");
        if let Some(MockEvent::Received {
            pdu: Pdu::BindTransceiver(bind),
            ..
        }) = event
        {
            assert_eq!(bind.system_type, "VMA");
            assert_eq!(bind.password, "secret");
            seen += 1;
        }
    }
}

/// The message in flight fails and is never sent again. The session then works
/// as before, receipts included.
#[tokio::test]
async fn a_lost_connection_is_replaced() {
    let smsc = MockSmsc::start().await;
    let mut events = smsc.events();
    let session = connect(smsc.addr())
        .await
        .system_type("VMA")
        .bind_transceiver("esme", "secret")
        .await
        .unwrap();
    let delivers = session.delivers();
    let id = session.submit(message("one")).await.unwrap().message_id;
    assert!(matches!(session.state(), ConnectionState::Connected));

    smsc.on_submit().nth(1).disconnect();
    assert!(matches!(
        session.submit(message("lost")).await,
        Err(ClientError::Closed)
    ));
    // The delay before the reconnection leaves the time to see it.
    assert!(matches!(
        session.state(),
        ConnectionState::Reconnecting { .. }
    ));
    assert!(matches!(
        session.submit(message("too early")).await,
        Err(ClientError::NotConnected)
    ));

    wait_connected(&session).await;
    session.submit(message("two")).await.unwrap();
    // The SMSC had accepted the lost message: a second one would be a duplicate.
    let texts: Vec<_> = smsc
        .submitted()
        .into_iter()
        .map(|m| m.short_message)
        .collect();
    assert_eq!(texts, [&b"one"[..], b"lost", b"two"]);
    // Same bind on both connections.
    wait_for_binds(&mut events, 2).await;

    // The receiver obtained before still works.
    smsc.deliver_receipt(&id).await.unwrap();
    let receipt = timeout(LIMIT, delivers.recv()).await.unwrap().unwrap();
    assert_eq!(receipt.delivery_receipt().unwrap().message_id, id);
    session.unbind().await.unwrap();
}

/// A refused bind is tried again, and its error is visible.
#[tokio::test]
async fn refused_binds_are_retried() {
    let smsc = MockSmsc::start().await;
    let session = bound(&smsc).await;
    let mut states = session.states();
    smsc.on_bind().first(2).reply(CommandStatus::ESME_RALYBND);
    smsc.on_submit().nth(1).disconnect();
    let _ = session.submit(message("lost")).await;

    let mut seen = Vec::new();
    loop {
        match timeout(LIMIT, states.recv()).await.unwrap().unwrap() {
            ConnectionState::Connected if seen.is_empty() => {}
            ConnectionState::Connected => break,
            ConnectionState::Reconnecting {
                failed_attempts,
                last_error,
                ..
            } => {
                let refused = matches!(
                    last_error.as_deref(),
                    Some(ClientError::BindFailed(CommandStatus::ESME_RALYBND))
                );
                assert_eq!(refused, failed_attempts > 0, "{last_error:?}");
                seen.push(failed_attempts);
            }
            state => panic!("{state:?}"),
        }
    }
    assert_eq!(seen, [0, 1, 2]);
}

/// The first connection and the first bind are not retried.
#[tokio::test]
async fn the_first_failure_is_returned() {
    let smsc = MockSmsc::start().await;
    smsc.on_bind().nth(1).reply(CommandStatus::ESME_RINVPASWD);
    let client = connect(smsc.addr()).await;
    assert!(matches!(
        client.bind_transceiver("esme", "wrong").await,
        Err(ClientError::BindFailed(CommandStatus::ESME_RINVPASWD))
    ));

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    assert!(matches!(
        Client::reconnecting(move || Client::connect(addr)).await,
        Err(ClientError::Io(_))
    ));
}

/// `connect` can pick another SMSC each time.
#[tokio::test]
async fn failover_to_another_smsc() {
    let first = MockSmsc::start().await;
    let second = MockSmsc::start().await;
    let mut addrs = [first.addr(), second.addr()].into_iter().cycle();
    let session = Client::reconnecting(move || Client::connect(addrs.next().unwrap()))
        .await
        .unwrap()
        .reconnect_delay(Duration::from_millis(20), Duration::from_millis(50))
        .bind_transceiver("esme", "secret")
        .await
        .unwrap();
    first.on_submit().disconnect();
    let _ = session.submit(message("lost")).await;
    wait_connected(&session).await;
    session.submit(message("two")).await.unwrap();
    assert_eq!(second.submitted().len(), 1);
}

/// Messages that wait for the window or for the rate limit were not sent: the
/// error says so. The rate limit is still there on the new connection.
#[tokio::test]
async fn waiting_messages_are_not_connected() {
    let smsc = MockSmsc::start().await;
    let session = connect(smsc.addr())
        .await
        .window(2)
        .messages_per_second(5)
        .bind_transceiver("esme", "secret")
        .await
        .unwrap();
    let session = Arc::new(session);
    smsc.on_submit()
        .nth(1)
        .delay(Duration::from_millis(50))
        .disconnect();
    let submits: Vec<_> = (0..5)
        .map(|_| {
            let session = Arc::clone(&session);
            tokio::spawn(async move { session.submit(message("x")).await })
        })
        .collect();
    let (mut closed, mut not_connected) = (0, 0);
    for submit in submits {
        match submit.await.unwrap() {
            Err(ClientError::Closed) => closed += 1,
            Err(ClientError::NotConnected) => not_connected += 1,
            result => panic!("{result:?}"),
        }
    }
    assert_eq!((closed, not_connected), (1, 4));

    wait_connected(&session).await;
    let start = std::time::Instant::now();
    for _ in 0..3 {
        session.submit(message("x")).await.unwrap();
    }
    assert!(start.elapsed() >= Duration::from_millis(390));
}

/// `unbind` and a drop end the session for good, connected or not.
#[tokio::test]
async fn an_ended_session_does_not_reconnect() {
    for (connected, unbind) in [(true, true), (true, false), (false, true), (false, false)] {
        let smsc = MockSmsc::start().await;
        let session = bound(&smsc).await;
        let mut states = session.states();
        let delivers = session.delivers();
        assert!(matches!(
            states.recv().await,
            Some(ConnectionState::Connected)
        ));
        if !connected {
            smsc.on_submit().nth(1).disconnect();
            let _ = session.submit(message("lost")).await;
            assert!(matches!(
                states.recv().await,
                Some(ConnectionState::Reconnecting { .. })
            ));
        }
        let mut events = smsc.events();
        if unbind {
            session.unbind().await.unwrap();
        } else {
            drop(session);
        }
        let state = timeout(LIMIT, states.recv()).await.unwrap();
        assert!(matches!(state, Some(ConnectionState::Closed)), "{state:?}");
        assert!(states.recv().await.is_none());
        assert!(timeout(LIMIT, delivers.recv()).await.unwrap().is_none());

        // Far longer than the delay before a reconnection.
        let bind = async {
            while let Some(event) = events.recv().await {
                if let MockEvent::Received {
                    pdu: Pdu::BindTransceiver(_),
                    ..
                } = event
                {
                    return;
                }
            }
        };
        assert!(timeout(Duration::from_millis(200), bind).await.is_err());
    }
}

/// Without `reconnecting`, the state only goes from connected to closed.
#[tokio::test]
async fn a_plain_session_closes() {
    let smsc = MockSmsc::start().await;
    let session = Client::connect(smsc.addr())
        .await
        .unwrap()
        .bind_transceiver("esme", "secret")
        .await
        .unwrap();
    let mut states = session.states();
    session.wait_connected().await.unwrap();
    assert!(matches!(
        states.recv().await,
        Some(ConnectionState::Connected)
    ));
    smsc.on_submit().disconnect();
    for _ in 0..2 {
        assert!(matches!(
            session.submit(message("x")).await,
            Err(ClientError::Closed)
        ));
    }
    assert!(matches!(session.state(), ConnectionState::Closed));
    assert!(matches!(states.recv().await, Some(ConnectionState::Closed)));
    assert!(states.recv().await.is_none());
    assert!(matches!(
        session.wait_connected().await,
        Err(ClientError::Closed)
    ));
}
