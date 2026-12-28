//! A small SMSC: one account, and the messages go to the screen.
//!
//! ```sh
//! cargo run --example smsc --features server
//! cargo run -p smppkit-cli -- send --host 127.0.0.1 --system-id esme --password secret \
//!     --to 33600000000 --text "Hello"
//! ```
//!
//! It does not send receipts yet.

use std::sync::atomic::{AtomicU32, Ordering};

use smppkit::codec::{CommandStatus, SubmitSm};
use smppkit::server::{BindRequest, Handler, Server, Session};

#[derive(Default)]
struct MySmsc {
    last_id: AtomicU32,
}

impl Handler for MySmsc {
    async fn bind(&self, request: &BindRequest) -> Result<(), CommandStatus> {
        println!("bind: {request:?}");
        match (request.system_id.as_str(), request.password.as_str()) {
            ("esme", "secret") => Ok(()),
            _ => Err(CommandStatus::ESME_RBINDFAIL),
        }
    }

    async fn submit(&self, session: &Session, message: SubmitSm) -> Result<String, CommandStatus> {
        if message.destination_addr.is_empty() {
            return Err(CommandStatus::ESME_RINVDSTADR);
        }
        // A real SMSC stores the message before it answers.
        let id = self.last_id.fetch_add(1, Ordering::Relaxed) + 1;
        println!(
            "message {id} from {}: {} bytes for {}",
            session.system_id(),
            message.content().len(),
            message.destination_addr
        );
        Ok(id.to_string())
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let server = Server::new(MySmsc::default())
        .start("127.0.0.1:2775")
        .await?;
    println!("listening on {}, Ctrl-C to stop", server.addr());
    std::future::pending().await
}
