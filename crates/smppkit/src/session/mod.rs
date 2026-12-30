//! What both ends of an SMPP session need: framing, sequence numbers, requests in
//! flight, keepalive. Private: only the features built on it are public.
//!
//! Dependencies go one way: `codec` <- `session` <- `client`, `server`, `testkit`. Nothing
//! here knows which end of the session it runs on. The mock SMSC only uses the
//! framing: it must be able to misbehave.

mod frame;
#[cfg(any(feature = "client", feature = "server"))]
mod link;

#[cfg(any(feature = "server", feature = "testkit"))]
pub(crate) use frame::body_error;
pub(crate) use frame::{Incoming, encode_pdu, read_pdu};
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) use link::{Link, LinkSettings, RequestError};
#[cfg(feature = "client")]
pub(crate) use link::{Response, WriteQueue};
