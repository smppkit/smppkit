//! What both ends of an SMPP session need: framing, sequence numbers, requests in
//! flight, keepalive. Private: only the features built on it are public.
//!
//! Dependencies go one way: `codec` <- `session` <- `client`, `testkit`. Nothing
//! here knows which end of the session it runs on. The mock SMSC only uses the
//! framing: it must be able to misbehave.

mod frame;
#[cfg(feature = "client")]
mod link;

pub(crate) use frame::{Incoming, encode_pdu, read_pdu};
#[cfg(feature = "client")]
pub(crate) use link::{Link, LinkSettings, RequestError, write_loop};
