//! I/O-free SMPP 3.4 codec.
//!
//! Golden rule: decoding untrusted bytes never panics. Every failure is a
//! [`DecodeError`].

mod error;
mod header;
mod ids;

pub use error::DecodeError;
pub use header::{HEADER_LEN, Header, MAX_PDU_LEN};
pub use ids::{CommandId, CommandStatus};
