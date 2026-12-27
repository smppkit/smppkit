//! I/O-free SMPP 3.4 codec.
//!
//! Golden rule: decoding untrusted bytes never panics. Every failure is a
//! [`DecodeError`].

mod bind;
mod buf;
mod error;
mod header;
mod header_only;
mod ids;
mod pdu;
mod submit_sm;
mod tlv;
mod version;

pub use bind::{BindBody, BindResp};
pub use error::{DecodeError, EncodeError};
pub use header::{HEADER_LEN, Header, MAX_PDU_LEN};
pub use header_only::HeaderOnlyBody;
pub use ids::{CommandId, CommandStatus};
pub use pdu::Pdu;
pub use submit_sm::{DeliverSmResp, SubmitSm, SubmitSmResp};
pub use tlv::Tlv;
pub use version::SmppVersion;
