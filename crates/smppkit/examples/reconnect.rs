//! Sends messages for as long as it runs, at 5 per second, and reconnects when the
//! connection is lost.
//!
//! Try it against the mock SMSC, in two terminals. Stop the mock and start it again:
//!
//! ```sh
//! cargo run -p smppkit-cli -- mock
//! cargo run -p smppkit --example reconnect
//! ```

use std::time::Duration;

use smppkit::client::{Client, ClientError, Session};
use smppkit::codec::{CommandStatus, SubmitSm};

#[tokio::main]
async fn main() -> Result<(), ClientError> {
    let session = Client::reconnecting(|| Client::connect("127.0.0.1:2775"))
        .await?
        .reconnect_delay(Duration::from_secs(1), Duration::from_secs(10))
        .messages_per_second(5)
        .bind_transceiver("esme", "secret")
        .await?;

    let mut states = session.states();
    tokio::spawn(async move {
        while let Some(state) = states.recv().await {
            println!("{state:?}");
        }
    });

    let mut n = 0_u64;
    loop {
        n += 1;
        let message = SubmitSm::new("12345", "33600000000", format!("message {n}"));
        match send(&session, message).await {
            Ok(id) => println!("message {n}: message_id={id}"),
            // The SMSC may have it. Sending it again could deliver it twice.
            Err(e @ (ClientError::Closed | ClientError::Timeout)) => {
                println!("message {n}: maybe sent ({e})");
            }
            Err(e) => println!("message {n}: failed ({e})"),
        }
    }
}

/// Sends a message, again if the SMSC has certainly not accepted it.
async fn send(session: &Session, message: SubmitSm) -> Result<String, ClientError> {
    loop {
        match session.submit(message.clone()).await {
            Ok(resp) => return Ok(resp.message_id),
            Err(ClientError::NotConnected) => session.wait_connected().await?,
            Err(ClientError::Rejected(CommandStatus::ESME_RTHROTTLED)) => {}
            Err(e) => return Err(e),
        }
    }
}
