//! Server and client of this crate together.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use smppkit::client::{Client, ClientError};
use smppkit::codec::{CommandStatus, DataSm, SmppVersion, SubmitSm};
use smppkit::server::{BindRequest, BindType, Handler, Limits, Server, Session};

/// What a message says about its session: id, account, type of bind.
type Seen = (u64, String, BindType);

/// Accepts the accounts whose password is their name, and numbers the messages.
#[derive(Clone, Default)]
struct Smsc(Arc<Mutex<Vec<Seen>>>);

impl Handler for Smsc {
    async fn bind(&self, request: &BindRequest) -> Result<Limits, CommandStatus> {
        if request.password == request.system_id {
            Ok(Limits::new())
        } else {
            Err(CommandStatus::ESME_RBINDFAIL)
        }
    }

    async fn submit(&self, session: &Session, _: SubmitSm) -> Result<String, CommandStatus> {
        let mut seen = self.0.lock().unwrap();
        seen.push((
            session.id(),
            session.system_id().to_owned(),
            session.bind_type(),
        ));
        Ok(seen.len().to_string())
    }
}

fn message() -> SubmitSm {
    SubmitSm::new("12345", "33600000000", "Hello")
}

/// 20 sessions of 2 accounts, 50 messages each, all at once.
#[tokio::test(flavor = "multi_thread")]
async fn many_sessions() {
    let smsc = Smsc::default();
    let server = Server::new(smsc.clone())
        .start("127.0.0.1:0")
        .await
        .unwrap();
    let addr = server.addr();

    let mut esmes = tokio::task::JoinSet::new();
    for i in 0..20 {
        esmes.spawn(async move {
            let account = ["alice", "bob"][i % 2];
            let client = Client::connect(addr).await.unwrap();
            let session = client.bind_transceiver(account, account).await.unwrap();
            assert_eq!(session.version(), SmppVersion::V3_4);
            let mut ids = Vec::new();
            for _ in 0..50 {
                ids.push(session.submit(message()).await.unwrap().message_id);
            }
            session.unbind().await.unwrap();
            ids
        });
    }
    let ids = esmes.join_all().await.concat();
    assert_eq!(ids.iter().collect::<BTreeSet<_>>().len(), 1000);

    let seen = smsc.0.lock().unwrap();
    let sessions: BTreeSet<_> = seen.iter().map(|(id, account, _)| (id, account)).collect();
    assert_eq!(sessions.len(), 20);
    let of = |name| {
        seen.iter()
            .filter(|(_, account, _)| account == name)
            .count()
    };
    assert_eq!((of("alice"), of("bob")), (500, 500));
}

#[tokio::test]
async fn bind_types_and_errors() {
    let smsc = Smsc::default();
    let server = Server::new(smsc.clone())
        .start("127.0.0.1:0")
        .await
        .unwrap();
    let connect = || async { Client::connect(server.addr()).await.unwrap() };

    let refused = connect().await.bind_transmitter("alice", "bob").await;
    assert!(matches!(
        refused.err(),
        Some(ClientError::BindFailed(CommandStatus::ESME_RBINDFAIL))
    ));

    let tx = connect().await.bind_transmitter("alice", "alice").await;
    let tx = tx.unwrap();
    assert_eq!(tx.submit(message()).await.unwrap().message_id, "1");
    let data = DataSm::new("12345", "33600000000", "Hello");
    assert_eq!(tx.submit_data(data).await.unwrap().message_id, "2");
    assert_eq!(smsc.0.lock().unwrap()[1].2, BindType::Transmitter);

    let rx = connect().await.bind_receiver("alice", "alice").await;
    assert!(matches!(
        rx.unwrap().submit(message()).await,
        Err(ClientError::Rejected(CommandStatus::ESME_RINVBNDSTS))
    ));

    drop(server);
    assert!(matches!(
        tx.submit(message()).await,
        Err(ClientError::Closed)
    ));
}

/// Skipped without IPv6, except in CI.
#[tokio::test]
async fn ipv6() {
    if std::net::TcpListener::bind("[::1]:0").is_err() && std::env::var_os("CI").is_none() {
        eprintln!("skipped: no IPv6 on this machine");
        return;
    }
    let server = Server::new(Smsc::default()).start("[::1]:0").await.unwrap();
    assert!(server.addr().is_ipv6());
    let client = Client::connect(server.addr()).await.unwrap();
    let session = client.bind_transceiver("alice", "alice").await.unwrap();
    assert_eq!(session.submit(message()).await.unwrap().message_id, "1");
}
