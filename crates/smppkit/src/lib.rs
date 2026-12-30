//! # smppkit
//!
//! Simple, testable SMPP client and server for Rust (3.3, 3.4 and 5.0), with a built-in mock SMSC.
//!
//! | You want to | Look at |
//! |---|---|
//! | Connect, send and receive | [`client`] |
#![cfg_attr(
    feature = "client",
    doc = "| Reconnect automatically, limit the rate | [`Client::reconnecting`](client::Client::reconnecting), [`Client::messages_per_second`](client::Client::messages_per_second) |"
)]
//! | Send accents, emoji or long texts | [`text`], [`SubmitSm::split_text`](codec::SubmitSm::split_text) |
//! | Join the parts of long incoming messages | [`reassembly`] |
#![cfg_attr(
    feature = "client",
    doc = "| Send one message to several numbers | [`Session::submit_multi`](client::Session::submit_multi) |"
)]
#![cfg_attr(
    feature = "client",
    doc = "| Follow, change or cancel a message | [`Session::query`](client::Session::query), [`Session::replace`](client::Session::replace), [`Session::cancel`](client::Session::cancel) |"
)]
//! | Know if a message was delivered | [`receipt`], [`SubmitSm::delivery_receipt`](codec::SubmitSm::delivery_receipt) |
#![cfg_attr(
    all(feature = "client", feature = "tls"),
    doc = "| Connect over TLS | [`Client::connect_tls`](client::Client::connect_tls), [`TlsConfig`](client::TlsConfig) |"
)]
#![cfg_attr(
    not(all(feature = "client", feature = "tls")),
    doc = "| Connect over TLS | `Client::connect_tls`, with the `client` and `tls` features |"
)]
//! | Hide phone numbers and texts in your logs | [`privacy`] |
//! | Test your application without an SMSC | `testkit` |
//! | Write an SMSC, or a gateway that ESMEs connect to | `server` |
//! | Encode or decode PDUs yourself | [`codec`] |
//!
//! # Features
//!
//! - `client` (default): the async client, on tokio.
//! - `server`: the async server, on tokio.
//! - `testkit`: the mock SMSC, on tokio. Enable it in `[dev-dependencies]`.
//! - `tls`: TLS for the client, the server and the mock SMSC, on rustls. Does not turn them on.
//!
//! A feature only adds things: it never turns another one on, nor changes its
//! behavior. Without any of them, there is no dependency at all: only [`codec`],
//! [`text`], [`receipt`], [`reassembly`] and [`privacy`].
//!
//! The client, the server and the mock SMSC work over IPv4 and IPv6.
//!
//! # Vocabulary
//!
//! SMPP is the protocol used to exchange SMS with operators and aggregators.
//! Your application is the *ESME*, the server is the *SMSC*. The ESME *binds*
//! (logs in) as a transmitter, a receiver or both, then exchanges *PDUs*
//! (protocol messages): `submit_sm` to send an SMS, `deliver_sm` to receive one,
//! or to receive a delivery receipt. Section numbers such as §4.4.1 refer to the
//! SMPP 3.4 specification, unless SMPP 5.0 is named.
//!
//! The version of a session is negotiated at bind time, see
//! [`SmppVersion`](codec::SmppVersion).
//!
//! # Example
//!
//! Send a message and wait for its receipt:
//!
#![cfg_attr(feature = "client", doc = "```no_run")]
#![cfg_attr(not(feature = "client"), doc = "```ignore")]
//! use smppkit::client::Client;
//! use smppkit::codec::{RegisteredDelivery, SubmitSm};
//!
//! # #[tokio::main] async fn main() -> Result<(), smppkit::client::ClientError> {
//! let session = Client::connect("127.0.0.1:2775")
//!     .await?
//!     .bind_transceiver("esme", "secret")
//!     .await?;
//! let delivers = session.delivers();
//!
//! let message = SubmitSm::new("12345", "33600000000", b"Hello")
//!     .registered_delivery(RegisteredDelivery::RECEIPT);
//! let response = session.submit(message).await?;
//! println!("submitted: {}", response.message_id);
//!
//! if let Some(sm) = delivers.recv().await {
//!     println!("{:?}", sm.delivery_receipt());
//! }
//! # Ok(())
//! # }
//! ```

#![cfg_attr(docsrs, feature(doc_cfg))]
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod codec;
pub mod privacy;
pub mod reassembly;
pub mod receipt;
pub mod text;

#[cfg(any(feature = "client", feature = "server", feature = "testkit"))]
mod session;

#[cfg(feature = "client")]
pub mod client;

#[cfg(feature = "server")]
pub mod server;

#[cfg(feature = "testkit")]
pub mod testkit;

/// The TLS library used by the `tls` feature, re-exported so that you can build
/// a rustls configuration without a version mismatch.
#[cfg(feature = "tls")]
pub use tokio_rustls;
