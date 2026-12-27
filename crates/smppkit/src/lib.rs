//! # smppkit
//!
//! Simple, testable SMPP 3.4 client for Rust, with a built-in mock SMSC.
//!
//! Layout:
//! - [`codec`]: I/O-free encoding and decoding of SMPP 3.4 PDUs.
//! - [`receipt`]: delivery receipt parsing.
//! - [`text`]: GSM 03.38 and UCS-2 text, long message splitting.
//! - [`client`] (feature `client`): async ESME client on tokio.
//! - `testkit` (feature `testkit`): mock SMSC for tests.
//!
//! Send a message and wait for its receipt:
//!
#![cfg_attr(feature = "client", doc = "```no_run")]
#![cfg_attr(not(feature = "client"), doc = "```ignore")]
//! use smppkit::client::Client;
//! use smppkit::codec::SubmitSm;
//!
//! # #[tokio::main] async fn main() -> Result<(), smppkit::client::ClientError> {
//! let mut session = Client::connect("127.0.0.1:2775")
//!     .await?
//!     .bind_transceiver("esme", "secret")
//!     .await?;
//! let mut delivers = session.delivers();
//!
//! let message = SubmitSm::new("12345", "33600000000", b"Hello").registered_delivery(1);
//! let response = session.submit(message).await?;
//! println!("submitted: {}", response.message_id);
//!
//! if let Some(sm) = delivers.recv().await {
//!     println!("{:?}", sm.delivery_receipt());
//! }
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod codec;
pub mod receipt;
pub mod text;

#[cfg(feature = "client")]
pub mod client;

#[cfg(feature = "testkit")]
pub mod testkit;
