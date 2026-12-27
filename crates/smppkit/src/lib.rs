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

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod codec;
pub mod receipt;
pub mod text;

#[cfg(feature = "client")]
pub mod client;

#[cfg(feature = "testkit")]
pub mod testkit;
