//! Sends a one-time code that expires, and waits to know if it arrived.
//!
//! Try it against the mock SMSC, in two terminals:
//!
//! ```sh
//! cargo run -p smppkit-cli -- mock
//! cargo run -p smppkit --example otp -- 33600000000 493817
//! ```
//!
//! Then type `receipt 1` in the first one.

use std::time::{Duration, SystemTime};

use smppkit::client::{Client, ClientError, DeliverReceiver, Session};
use smppkit::codec::{RegisteredDelivery, SubmitSm, npi, ton};
use smppkit::receipt::{MessageState, format_absolute_time};

/// How long the code is valid. After that, the SMSC stops trying to deliver it: a phone
/// that was off does not get an old code.
const VALIDITY: Duration = Duration::from_secs(5 * 60);

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    // In your application, generate the code with a secure random generator.
    let (Some(phone), Some(code)) = (args.next(), args.next()) else {
        return Err("usage: otp <phone> <code>".into());
    };

    let session = Client::connect("127.0.0.1:2775")
        .await?
        .bind_transceiver("esme", "secret")
        .await?;
    let delivers = session.delivers();

    let id = send_code(&session, &phone, &code).await?;
    println!("code sent: message_id={id}");

    // A little more than the validity, for the receipt of an expired code to arrive.
    let limit = VALIDITY + Duration::from_secs(30);
    match tokio::time::timeout(limit, final_state(&delivers, &id)).await {
        Ok(Some(MessageState::Delivered)) => println!("code delivered"),
        Ok(Some(MessageState::Expired)) => println!("code expired: offer to send a new one"),
        Ok(Some(state)) => println!("code not delivered: {state:?}"),
        Ok(None) => println!("connection closed before the receipt"),
        Err(_) => println!("no receipt in time"),
    }

    session.unbind().await?;
    Ok(())
}

/// Sends the code and returns its `message_id`.
async fn send_code(session: &Session, phone: &str, code: &str) -> Result<String, ClientError> {
    let message = SubmitSm::new("MyApp", phone, format!("Your code is {code}"))
        .source_ton_npi(ton::ALPHANUMERIC, npi::UNKNOWN)
        .dest_ton_npi(ton::INTERNATIONAL, npi::ISDN)
        .validity_period(format_absolute_time(SystemTime::now() + VALIDITY))
        .registered_delivery(RegisteredDelivery::RECEIPT);
    Ok(session.submit(message).await?.message_id)
}

/// Waits for the receipt that tells how the message ended. `None` if the connection is
/// closed before.
async fn final_state(delivers: &DeliverReceiver, id: &str) -> Option<MessageState> {
    while let Some(sm) = delivers.recv().await {
        // Receipts of other messages come here too.
        let Some(receipt) = sm.delivery_receipt().filter(|r| r.message_id == id) else {
            continue;
        };
        match receipt.state {
            // Not the end: another receipt follows.
            None | Some(MessageState::Enroute | MessageState::Accepted) => {}
            state => return state,
        }
    }
    None
}

#[cfg(all(test, feature = "testkit"))]
mod tests {
    use super::*;
    use smppkit::codec::Pdu;
    use smppkit::testkit::{MockEvent, MockSmsc};

    #[tokio::test]
    async fn the_code_expires_and_its_receipt_arrives() {
        let smsc = MockSmsc::start().await;
        let mut events = smsc.events();
        let session = Client::connect(smsc.addr())
            .await
            .unwrap()
            .bind_transceiver("esme", "secret")
            .await
            .unwrap();
        let delivers = session.delivers();

        let before = format_absolute_time(SystemTime::now() + VALIDITY);
        let other = send_code(&session, "33600000001", "111111").await.unwrap();
        let id = send_code(&session, "33600000000", "493817").await.unwrap();
        let after = format_absolute_time(SystemTime::now() + VALIDITY);

        let sent = loop {
            if let MockEvent::Received {
                pdu: Pdu::SubmitSm(sm),
                ..
            } = events.recv().await.unwrap()
            {
                break sm;
            }
        };
        // The dates are in an order that sorts as text.
        assert!((before..=after).contains(&sent.validity_period));
        assert_eq!(smsc.submitted()[1].short_message, b"Your code is 493817");

        // The receipt of the other message is not taken for this one.
        smsc.deliver_receipt(&other).await.unwrap();
        let early = tokio::time::timeout(Duration::from_millis(200), final_state(&delivers, &id));
        assert!(early.await.is_err());
        smsc.deliver_receipt(&id).await.unwrap();
        assert_eq!(
            final_state(&delivers, &id).await,
            Some(MessageState::Delivered)
        );
    }
}
