//! Binds as a receiver and prints receipts and incoming messages.
//!
//! ```sh
//! cargo run -p smppkit --example receive
//! ```

use smppkit::client::Client;
use smppkit::reassembly::{Reassembled, Reassembler};
use smppkit::text::Encoding;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let session = Client::connect("127.0.0.1:2775")
        .await?
        .bind_receiver("esme", "secret")
        .await?;
    let delivers = session.delivers();

    // Long messages arrive in several parts.
    let mut reassembler = Reassembler::new();

    while let Some(sm) = delivers.recv().await {
        for message in reassembler.push(sm) {
            let sm = match message {
                Reassembled::Complete(sm) => sm,
                Reassembled::Incomplete(message) => {
                    println!(
                        "incomplete message: {} of {} parts",
                        message.parts.len(),
                        message.total
                    );
                    continue;
                }
            };
            if let Some(receipt) = sm.delivery_receipt() {
                println!("receipt {}: {:?}", receipt.message_id, receipt.state);
            } else {
                let text = Encoding::from_data_coding(sm.data_coding)
                    .map(|encoding| encoding.decode(&sm.short_message));
                println!("message from {}: {text:?}", sm.source_addr);
            }
        }
    }
    Ok(())
}
