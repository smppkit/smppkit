//! Relays messages: accepts your customers as an SMSC, sends their messages to the SMSC of
//! your operator, and brings the receipts back to the right customer.
//!
//! Try it with the mock SMSC as the operator, in three terminals:
//!
//! ```sh
//! cargo run -p smppkit-cli -- mock
//! cargo run -p smppkit --example relay --features server
//! cargo run -p smppkit-cli -- send --host 127.0.0.1 --port 2776 --system-id alice \
//!     --password secret --to 33600000000 --text "Hello"
//! ```
//!
//! Then type `receipt 1` in the first one.
//!
//! It keeps everything in memory: a receipt is lost if the customer is gone, or if the
//! relay restarts. A real relay stores the routes and the receipts, sends what waits in
//! `Handler::bound`, and forgets the routes that are too old.

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use smppkit::client::{self, Client, ClientError};
use smppkit::codec::{CommandStatus, SubmitSm};
use smppkit::receipt::MessageState;
use smppkit::server::{BindRequest, Handler, Limits, Server, ServerHandle, Session};

/// Which customer sent each message: `message_id` to `system_id`.
type Routes = Arc<Mutex<HashMap<String, String>>>;

struct Relay {
    operator: client::Session,
    routes: Routes,
}

impl Handler for Relay {
    async fn bind(&self, request: &BindRequest) -> Result<Limits, CommandStatus> {
        match (request.system_id.as_str(), request.password.as_str()) {
            ("alice" | "bob", "secret") => Ok(Limits::new().max_sessions(2)),
            _ => Err(CommandStatus::ESME_RBINDFAIL),
        }
    }

    async fn submit(&self, session: &Session, message: SubmitSm) -> Result<String, CommandStatus> {
        let wants_receipt = message.registered_delivery.wants_receipt();
        // Sent as it is: encoding, parts of a long message, validity period...
        let id = match self.operator.submit(message).await {
            Ok(resp) => resp.message_id,
            Err(e) => {
                eprintln!("message from {} not relayed: {e}", session.system_id());
                return Err(status_of(&e));
            }
        };
        println!("message {id} from {} relayed", session.system_id());
        // The customer gets the `message_id` of the operator, so the receipt already has
        // the right one. With several operators, two messages could get the same: give
        // your own, and change it in the receipts.
        if wants_receipt {
            let customer = session.system_id().to_owned();
            self.routes.lock().unwrap().insert(id.clone(), customer);
        }
        Ok(id)
    }
}

/// What to answer to the customer when the operator did not take the message.
fn status_of(error: &ClientError) -> CommandStatus {
    match error {
        // The reason of the operator, such as `ESME_RTHROTTLED`: the customer slows down.
        ClientError::Rejected(status) => *status,
        // Nothing was sent: the customer can send it again.
        ClientError::NotConnected => CommandStatus::ESME_RSYSERR,
        // After `Closed` or `Timeout`, the operator may have the message. Do not send it
        // again here: it could be delivered twice.
        _ => CommandStatus::ESME_RSUBMITFAIL,
    }
}

/// Starts the relay on `listen`, in front of the operator.
async fn start(operator: client::Session, listen: SocketAddr) -> io::Result<Arc<ServerHandle>> {
    let delivers = operator.delivers();
    let routes = Routes::default();
    let relay = Relay {
        operator,
        routes: routes.clone(),
    };
    let server = Arc::new(Server::new(relay).start(listen).await?);

    let handle = Arc::downgrade(&server);
    tokio::spawn(async move {
        while let Some(sm) = delivers.recv().await {
            let Some(server) = handle.upgrade() else {
                break;
            };
            // In its own task: a slow customer does not hold the others.
            tokio::spawn(relay_receipt(server, routes.clone(), sm));
        }
    });
    Ok(server)
}

/// Sends a receipt of the operator to the customer that sent the message.
async fn relay_receipt(server: Arc<ServerHandle>, routes: Routes, sm: SubmitSm) {
    let Some(receipt) = sm.delivery_receipt() else {
        // To relay these too, choose the customer from `sm.destination_addr`.
        println!("message from {} ignored: not a receipt", sm.source_addr);
        return;
    };
    let id = receipt.message_id;
    let Some(customer) = find_route(&routes, &id).await else {
        eprintln!("receipt {id} ignored: unknown message");
        return;
    };
    match server.deliver(&customer, sm).await {
        Ok(()) => println!("receipt {id} delivered to {customer}"),
        Err(e) => eprintln!("receipt {id} for {customer} lost: {e}"),
    }
    // Another receipt follows an intermediate one.
    if !matches!(
        receipt.state,
        None | Some(MessageState::Enroute | MessageState::Accepted)
    ) {
        routes.lock().unwrap().remove(&id);
    }
}

/// Finds the customer of a message. A fast operator can send the receipt just before
/// `submit` adds the route, so it tries for one second.
async fn find_route(routes: &Routes, id: &str) -> Option<String> {
    for _ in 0..10 {
        if let Some(customer) = routes.lock().unwrap().get(id) {
            return Some(customer.clone());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let operator = Client::reconnecting(|| Client::connect("127.0.0.1:2775"))
        .await?
        .bind_transceiver("esme", "secret")
        .await?;
    let server = start(operator, ([127, 0, 0, 1], 2776).into()).await?;
    println!("relaying from {}, Ctrl-C to stop", server.addr());

    tokio::signal::ctrl_c().await?;
    println!("stopping");
    server.shutdown(Duration::from_secs(10)).await;
    Ok(())
}

#[cfg(all(test, feature = "testkit"))]
mod tests {
    use super::*;
    use smppkit::codec::RegisteredDelivery;
    use smppkit::testkit::MockSmsc;

    async fn bind(addr: SocketAddr, system_id: &str) -> client::Session {
        let client = Client::connect(addr).await.unwrap();
        client.bind_transceiver(system_id, "secret").await.unwrap()
    }

    fn message(to: &str) -> SubmitSm {
        SubmitSm::new("12345", to, "Hello").registered_delivery(RegisteredDelivery::RECEIPT)
    }

    #[tokio::test]
    async fn each_customer_gets_its_receipts() {
        let operator = MockSmsc::start().await;
        let relay = start(
            bind(operator.addr(), "esme").await,
            ([127, 0, 0, 1], 0).into(),
        )
        .await
        .unwrap();
        let alice = bind(relay.addr(), "alice").await;
        let bob = bind(relay.addr(), "bob").await;

        let from_alice = alice.submit(message("33600000001")).await.unwrap();
        let from_bob = bob.submit(message("33600000002")).await.unwrap();
        let relayed = operator.submitted();
        assert_eq!(relayed.len(), 2);
        assert_eq!(relayed[0].destination_addr, "33600000001");
        assert_eq!(relayed[1].destination_addr, "33600000002");

        // In the other order.
        for (customer, id) in [(&bob, from_bob), (&alice, from_alice)] {
            operator.deliver_receipt(&id.message_id).await.unwrap();
            let delivers = customer.delivers();
            let received = tokio::time::timeout(Duration::from_secs(5), delivers.recv());
            let receipt = received.await.unwrap().unwrap().delivery_receipt().unwrap();
            assert_eq!(receipt.message_id, id.message_id);
            assert_eq!(receipt.state, Some(MessageState::Delivered));
        }
    }

    #[tokio::test]
    async fn the_customer_gets_the_error_of_the_operator() {
        let operator = MockSmsc::start().await;
        operator
            .on_submit()
            .nth(1)
            .reply(CommandStatus::ESME_RTHROTTLED);
        let relay = start(
            bind(operator.addr(), "esme").await,
            ([127, 0, 0, 1], 0).into(),
        )
        .await
        .unwrap();
        let alice = bind(relay.addr(), "alice").await;

        let refused = alice.submit(message("33600000001")).await;
        assert!(matches!(
            refused,
            Err(ClientError::Rejected(CommandStatus::ESME_RTHROTTLED))
        ));
    }
}
