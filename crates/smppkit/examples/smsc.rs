//! A small SMSC: one account, the messages go to the screen, and their receipts come
//! back one second later.
//!
//! ```sh
//! cargo run --example smsc --features server
//! cargo run -p smppkit-cli -- send --host 127.0.0.1 --system-id esme --password secret \
//!     --to 33600000000 --text "Hello"
//! ```
//!
//! It keeps nothing: a receipt is lost if the ESME is gone. A real SMSC stores it, and
//! sends it in `Handler::bound`.

use std::pin::pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, SystemTime};

use smppkit::codec::{CommandStatus, SubmitSm};
use smppkit::receipt::{DeliveryReceipt, MessageState, format_date};
use smppkit::server::{BindRequest, Handler, Limits, Server, Session};
use tokio::sync::mpsc;

/// A message to send a receipt for.
struct Submitted {
    system_id: String,
    message_id: String,
    date: SystemTime,
    message: SubmitSm,
}

struct MySmsc {
    last_id: AtomicU32,
    submitted: mpsc::UnboundedSender<Submitted>,
}

impl Handler for MySmsc {
    async fn bind(&self, request: &BindRequest) -> Result<Limits, CommandStatus> {
        println!("bind: {request:?}");
        match (request.system_id.as_str(), request.password.as_str()) {
            ("esme", "secret") => Ok(Limits::new().max_sessions(2).messages_per_second(5)),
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
        if message.registered_delivery.wants_receipt() {
            let _ = self.submitted.send(Submitted {
                system_id: session.system_id().to_owned(),
                message_id: id.to_string(),
                date: SystemTime::now(),
                message,
            });
        }
        Ok(id.to_string())
    }
}

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let (tx, mut submitted) = mpsc::unbounded_channel();
    let smsc = MySmsc {
        last_id: AtomicU32::new(0),
        submitted: tx,
    };
    let server = Server::new(smsc).start("127.0.0.1:2775").await?;
    println!("listening on {}, Ctrl-C to stop", server.addr());

    let mut ctrl_c = pin!(tokio::signal::ctrl_c());
    loop {
        let sent = tokio::select! {
            Some(sent) = submitted.recv() => sent,
            _ = &mut ctrl_c => break,
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut receipt = DeliveryReceipt::new(sent.message_id, MessageState::Delivered);
        receipt.submit_date = Some(format_date(sent.date));
        receipt.done_date = Some(format_date(SystemTime::now()));
        let deliver = receipt.to_deliver_sm(&sent.message);
        match server.deliver(&sent.system_id, deliver).await {
            Ok(()) => println!("receipt {} delivered", receipt.message_id),
            Err(e) => println!("receipt {} lost: {e}", receipt.message_id),
        }
    }
    println!("stopping");
    let cut = server.shutdown(Duration::from_secs(10)).await;
    println!("stopped, {cut} connections cut");
    Ok(())
}
