//! What both ends of an SMPP session need: framing, sequence numbers, requests in
//! flight, keepalive. Private: only the features built on it are public.
//!
//! Dependencies go one way: `codec` <- `session` <- `client`. Nothing here knows
//! which end of the session it runs on.

mod frame;
mod link;

pub(crate) use frame::{Incoming, encode_pdu, read_pdu};
pub(crate) use link::{Link, LinkSettings, RequestError, write_loop};
