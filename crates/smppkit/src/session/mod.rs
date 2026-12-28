//! What both ends of an SMPP session need: framing, sequence numbers, requests in
//! flight, keepalive. Private: only the features built on it are public.
//!
//! Dependencies go one way: `codec` <- `session` <- `client`, `server`, `testkit`. Nothing
//! here knows which end of the session it runs on. The mock SMSC only uses the
//! framing: it must be able to misbehave.

mod frame;
#[cfg(any(feature = "client", feature = "server"))]
// Until the server sends messages too (#101).
#[cfg_attr(not(feature = "client"), allow(dead_code))]
mod link;

pub(crate) use frame::{Incoming, encode_pdu, read_pdu};
#[cfg(feature = "client")]
pub(crate) use link::RequestError;
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) use link::{Link, LinkSettings};
