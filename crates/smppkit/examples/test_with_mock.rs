//! Tests an application against [`MockSmsc`], without any operator.
//!
//! ```sh
//! cargo test -p smppkit --all-features --example test_with_mock
//! ```
//!
//! In your own project, enable the mock for tests only:
//!
//! ```toml
//! [dev-dependencies]
//! smppkit = { version = "0.1", features = ["testkit"] }
//! ```

use std::net::SocketAddr;

use smppkit::client::{Client, ClientError};
use smppkit::codec::{SubmitSm, npi, ton};
use smppkit::testkit::MockSmsc;

/// The application code under test.
async fn send_code(smsc: SocketAddr, phone: &str, code: u32) -> Result<String, ClientError> {
    let session = Client::connect(smsc)
        .await?
        .bind_transmitter("esme", "secret")
        .await?;
    let text = format!("Your code is {code}");
    let response = session
        .submit(SubmitSm::new("MyApp", phone, text).source_ton_npi(ton::ALPHANUMERIC, npi::UNKNOWN))
        .await?;
    session.unbind().await?;
    Ok(response.message_id)
}

#[tokio::main]
async fn main() -> Result<(), ClientError> {
    let smsc = MockSmsc::start().await;
    let id = send_code(smsc.addr(), "33600000000", 1234).await?;
    println!("message {id}: {:?}", smsc.submitted());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_code_is_sent() {
        let smsc = MockSmsc::start().await;

        send_code(smsc.addr(), "33600000000", 1234).await.unwrap();

        let sent = smsc.submitted();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].destination_addr, "33600000000");
        assert_eq!(sent[0].short_message, b"Your code is 1234");
    }
}
