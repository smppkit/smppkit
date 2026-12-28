//! I/O-free SMPP 3.4 and 5.0 codec.
//!
//! Golden rule: decoding untrusted bytes never panics. Every failure is a
//! [`DecodeError`].
//!
//! [`Pdu`] encodes and decodes any PDU:
//!
//! ```
//! use smppkit::codec::{CommandStatus, DecodeError, Pdu, SubmitSm};
//!
//! let pdu = Pdu::SubmitSm(SubmitSm::new("12345", "33600000000", b"hello"));
//! let mut bytes = Vec::new();
//! pdu.encode(1, CommandStatus::ESME_ROK, &mut bytes).unwrap();
//!
//! let (decoded, sequence_number, _status) = Pdu::decode(&bytes).unwrap();
//! assert_eq!((decoded, sequence_number), (pdu, 1));
//!
//! // Not enough bytes yet: read more, then try again.
//! let result = Pdu::decode(&bytes[..20]);
//! assert_eq!(result, Err(DecodeError::Incomplete { needed: bytes.len() }));
//! ```

mod address;
mod alert_notification;
mod bind;
mod broadcast;
mod buf;
mod cancel_sm;
mod data_sm;
mod error;
mod fields;
mod header;
mod header_only;
mod ids;
mod message_resp;
mod outbind;
mod pdu;
mod query_sm;
mod replace_sm;
mod submit_multi;
mod submit_sm;
mod tlv;
mod version;

pub use address::{npi, ton};
pub use alert_notification::AlertNotification;
pub use bind::{BindBody, BindResp};
pub use broadcast::{
    BroadcastArea, BroadcastContentType, BroadcastInterval, BroadcastSm, BroadcastSmResp,
    CancelBroadcastSm, QueryBroadcastSm, QueryBroadcastSmResp,
};
pub use cancel_sm::CancelSm;
pub use data_sm::{DataSm, DataSmResp};
pub use error::{DecodeError, EncodeError};
pub use fields::{DataCoding, EsmClass, RegisteredDelivery};
pub use header::{DEFAULT_MAX_PDU_LEN, HEADER_LEN, Header, MAX_PDU_LEN};
pub use header_only::HeaderOnlyBody;
pub use ids::{CommandId, CommandStatus};
pub use outbind::Outbind;
pub use pdu::Pdu;
pub use query_sm::{QuerySm, QuerySmResp};
pub use replace_sm::ReplaceSm;
pub use submit_multi::{Destination, SubmitMulti, SubmitMultiResp, UnsuccessfulSme};
pub use submit_sm::{DeliverSmResp, SubmitSm, SubmitSmResp};
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) use tlv::DisplayTag;
pub use tlv::{Sar, Tlv};
pub use version::SmppVersion;
