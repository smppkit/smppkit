//! An SMSC with several customers: each one has its password, its rate, its number of
//! connections and its sender, and its messages are counted.
//!
//! ```sh
//! cargo run -p smppkit --example accounts --features server
//! cargo run -p smppkit-cli -- send --host 127.0.0.1 --system-id alice --password secret-a \
//!     --from AliceShop --to 33600000000 --text "Hello"
//! ```
//!
//! It sends no receipt, so stop `send` with Ctrl-C. For receipts, see the `smsc` example.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use smppkit::codec::{CommandStatus, SubmitSm};
use smppkit::server::{BindRequest, Handler, Limits, Server, Session};

struct Account {
    system_id: &'static str,
    password: &'static str,
    /// The only source address that it can use.
    sender: &'static str,
    messages_per_second: u32,
    max_sessions: usize,
}

/// In a real SMSC, they come from a database, with hashed passwords.
const ACCOUNTS: [Account; 2] = [
    Account {
        system_id: "alice",
        password: "secret-a",
        sender: "AliceShop",
        messages_per_second: 5,
        max_sessions: 1,
    },
    Account {
        system_id: "bob",
        password: "secret-b",
        sender: "BobBank",
        messages_per_second: 100,
        max_sessions: 4,
    },
];

fn account(system_id: &str) -> Option<&'static Account> {
    ACCOUNTS.iter().find(|a| a.system_id == system_id)
}

#[derive(Default)]
struct MySmsc {
    last_id: AtomicU64,
    /// Messages accepted for each account, to bill them.
    accepted: Mutex<BTreeMap<String, u64>>,
}

impl Handler for MySmsc {
    async fn bind(&self, request: &BindRequest) -> Result<Limits, CommandStatus> {
        // The same error in both cases, to not tell which accounts exist.
        let account = account(&request.system_id)
            .filter(|a| a.password == request.password)
            .ok_or(CommandStatus::ESME_RBINDFAIL)?;
        // The server applies the limits. Above the rate, the customer gets
        // `ESME_RTHROTTLED`, and `submit` is not called.
        Ok(Limits::new()
            .messages_per_second(account.messages_per_second)
            .max_sessions(account.max_sessions)
            // All the sessions of the account, whatever their type.
            .count_by(()))
    }

    async fn submit(&self, session: &Session, message: SubmitSm) -> Result<String, CommandStatus> {
        let account = account(session.system_id()).ok_or(CommandStatus::ESME_RSYSERR)?;
        if message.source_addr != account.sender {
            return Err(CommandStatus::ESME_RINVSRCADR);
        }
        // A real SMSC stores the message before it answers.
        let id = self.last_id.fetch_add(1, Ordering::Relaxed) + 1;
        *self
            .accepted
            .lock()
            .unwrap()
            .entry(account.system_id.to_owned())
            .or_default() += 1;
        println!(
            "message {id} from {} for {}",
            account.system_id, message.destination_addr
        );
        Ok(id.to_string())
    }

    async fn bound(&self, session: &Session) {
        let accepted = self.accepted.lock().unwrap();
        let count = accepted.get(session.system_id()).unwrap_or(&0);
        println!("{} is connected, {count} messages", session.system_id());
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let server = Server::new(MySmsc::default())
        .start("127.0.0.1:2775")
        .await?;
    println!("listening on {}, Ctrl-C to stop", server.addr());
    tokio::signal::ctrl_c().await?;
    server.shutdown(Duration::from_secs(10)).await;
    Ok(())
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;
    use smppkit::client::{self, Client, ClientError};
    use smppkit::server::ServerHandle;

    async fn start() -> ServerHandle {
        let server = Server::new(MySmsc::default());
        server.start("127.0.0.1:0").await.unwrap()
    }

    async fn bind(
        server: &ServerHandle,
        system_id: &str,
        password: &str,
    ) -> Result<client::Session, ClientError> {
        let client = Client::connect(server.addr()).await?;
        client.bind_transceiver(system_id, password).await
    }

    #[tokio::test]
    async fn each_account_has_its_password_and_its_sessions() {
        let server = start().await;
        let refused = bind(&server, "alice", "secret-b").await.err();
        assert!(matches!(
            refused,
            Some(ClientError::BindFailed(CommandStatus::ESME_RBINDFAIL))
        ));

        let _alice = bind(&server, "alice", "secret-a").await.unwrap();
        assert!(bind(&server, "alice", "secret-a").await.is_err());
        let _bob = bind(&server, "bob", "secret-b").await.unwrap();
        assert!(bind(&server, "bob", "secret-b").await.is_ok());
    }

    #[tokio::test]
    async fn each_account_has_its_rate_and_its_sender() {
        let server = start().await;
        let alice = bind(&server, "alice", "secret-a").await.unwrap();
        let bob = bind(&server, "bob", "secret-b").await.unwrap();

        let from = |sender: &str| SubmitSm::new(sender, "33600000000", "Hello");
        let stolen = alice.submit(from("BobBank")).await;
        assert!(matches!(
            stolen,
            Err(ClientError::Rejected(CommandStatus::ESME_RINVSRCADR))
        ));

        let mut throttled = false;
        for _ in 0..20 {
            match alice.submit(from("AliceShop")).await {
                Ok(_) => {}
                Err(ClientError::Rejected(CommandStatus::ESME_RTHROTTLED)) => {
                    throttled = true;
                    break;
                }
                Err(e) => panic!("{e}"),
            }
        }
        assert!(throttled);

        // Bob is not slowed down by Alice.
        for _ in 0..20 {
            bob.submit(from("BobBank")).await.unwrap();
        }
    }
}
