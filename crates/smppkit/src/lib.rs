//! # smppkit
//!
//! Simple, testable SMPP 3.4 client for Rust, with a built-in mock SMSC.
//!
//! Layout:
//! - [`codec`]: I/O-free encoding and decoding of SMPP 3.4 PDUs.
//! - [`receipt`]: delivery receipt parsing.
//! - [`client`] (feature `client`): async ESME client on tokio.
//! - `testkit` (feature `testkit`): mock SMSC for tests.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod codec;
pub mod receipt;

#[cfg(feature = "client")]
pub mod client;

#[cfg(feature = "testkit")]
pub mod testkit;
