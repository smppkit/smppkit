//! Sends one message and waits for its delivery receipts.
//!
//! Try it against the mock SMSC, in two terminals:
//!
//! ```sh
//! cargo run -p smppkit-cli -- mock
//! cargo run -p smppkit --example send -- 33600000000 "It works, even with emoji 🎉"
//! ```
//!
//! Then type `receipt 1` in the first one.

use smppkit::client::Client;
use smppkit::codec::{RegisteredDelivery, SubmitSm};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(to), Some(text)) = (args.next(), args.next()) else {
        return Err("usage: send <destination> <text>".into());
    };

    let session = Client::connect("127.0.0.1:2775")
        .await?
        .bind_transceiver("esme", "secret")
        .await?;
    let delivers = session.delivers();

    // One part per SMS, in GSM 7-bit or UCS-2 depending on the text.
    let parts = SubmitSm::new("12345", to, "")
        .registered_delivery(RegisteredDelivery::RECEIPT)
        .split_text(&text, 1)?;
    let mut waiting = parts.len();
    for part in parts {
        let response = session.submit(part).await?;
        println!("submitted: message_id={}", response.message_id);
    }

    while waiting > 0 {
        let Some(sm) = delivers.recv().await else {
            return Err("connection closed".into());
        };
        if let Some(receipt) = sm.delivery_receipt() {
            println!("{}: {:?}", receipt.message_id, receipt.state);
            waiting -= 1;
        }
    }

    session.unbind().await?;
    Ok(())
}
