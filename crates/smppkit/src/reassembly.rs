//! Joins the parts of long incoming messages.
//!
//! A text longer than one SMS arrives as several `deliver_sm`, in any order. Each
//! one says which message it belongs to, in a user data header (UDH) or in the
//! `sar_*` TLVs. A [`Reassembler`] keeps the parts until they are all there:
//!
//! ```
//! use smppkit::codec::SubmitSm;
//! use smppkit::reassembly::{Reassembled, Reassembler};
//! use smppkit::text::Encoding;
//!
//! let mut reassembler = Reassembler::new();
//! let text = "A long text. ".repeat(20);
//!
//! // Usually comes from `DeliverReceiver::recv`.
//! let parts = SubmitSm::new("33600000000", "12345", "").split_text(&text, 1)?;
//! assert_eq!(parts.len(), 2);
//!
//! for sm in parts {
//!     for message in reassembler.push(sm) {
//!         match message {
//!             Reassembled::Complete(sm) => {
//!                 let encoding = Encoding::from_data_coding(sm.data_coding).unwrap();
//!                 assert_eq!(encoding.decode(&sm.short_message), text);
//!             }
//!             Reassembled::Incomplete(message) => {
//!                 println!("{} of {} parts", message.parts.len(), message.total);
//!             }
//!         }
//!     }
//! }
//! # Ok::<(), smppkit::text::TextError>(())
//! ```
//!
//! A `Reassembler` does no I/O and is not tied to a session: keep the same one
//! when you reconnect, or share it between sessions that receive parts of the
//! same messages.

use std::collections::{BTreeMap, HashMap};
use std::mem::size_of;
use std::time::{Duration, Instant};

use crate::codec::{SubmitSm, Tlv};
use crate::text::UDHI;

/// Information elements for concatenation (3GPP TS 23.040 §9.2.3.24.1 and
/// §9.2.3.24.8).
const CONCAT_8_BIT: u8 = 0x00;
const CONCAT_16_BIT: u8 = 0x08;

/// What comes out of a [`Reassembler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Reassembled {
    /// A whole message.
    ///
    /// If it came in one PDU, it is unchanged. Otherwise it is the first part,
    /// with the content of all parts in `short_message`, which can then be longer
    /// than 254 bytes. The concatenation header, or the `sar_*` TLVs, are
    /// removed. If nothing else was in the header, `esm_class` loses its header
    /// flag and `short_message` is just the text.
    Complete(SubmitSm),
    /// A message given up before all its parts arrived.
    Incomplete(Incomplete),
}

/// A message with missing parts. See [`Reassembled::Incomplete`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Incomplete {
    /// The parts that did arrive, as received, in the order of the text.
    pub parts: Vec<SubmitSm>,
    /// Number of parts of the whole message.
    pub total: u8,
}

/// Joins the parts of long messages. See the [module documentation](self).
///
/// Parts belong together when they have the same addresses, `data_coding`,
/// reference and number of parts. A part received twice is ignored. If a part
/// comes again with another content, the sender is reusing the reference: the
/// old message is given up and a new one starts.
///
/// A part received again after its message is complete cannot be told from the
/// start of a new message: it waits, then comes out as incomplete.
///
/// The SMSC does not send a part again once it is acknowledged, so nothing is
/// dropped silently: a message that is given up comes out as
/// [`Reassembled::Incomplete`].
#[derive(Debug)]
pub struct Reassembler {
    timeout: Duration,
    max_bytes: usize,
    pending: HashMap<Key, Pending>,
    /// Sum of the sizes in `pending`.
    bytes: usize,
}

impl Default for Reassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl Reassembler {
    /// Creates a reassembler with the default limits: 10 minutes and 4 MiB.
    pub fn new() -> Self {
        Self {
            timeout: Duration::from_secs(10 * 60),
            max_bytes: 4 * 1024 * 1024,
            pending: HashMap::new(),
            bytes: 0,
        }
    }

    /// Sets how long to wait for the next missing part of a message, counted
    /// from the last part received. Default: 10 minutes.
    #[must_use]
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets how much memory the waiting parts can use, in bytes. Default: 4 MiB,
    /// which is several thousand parts.
    ///
    /// The size of a part is approximate: its fields and a fixed overhead. Above
    /// the limit, the messages that have waited longest for a part are given up.
    #[must_use]
    pub fn max_bytes(mut self, max_bytes: usize) -> Self {
        self.max_bytes = max_bytes;
        self
    }

    /// Adds a received `deliver_sm` and returns what is ready.
    ///
    /// That is nothing when other parts are missing, and `sm` itself when it is
    /// not a part: a short message, a delivery receipt, or a message whose
    /// concatenation fields are invalid. Messages given up, because of the
    /// timeout, the memory limit or a reused reference, come first.
    pub fn push(&mut self, sm: SubmitSm) -> Vec<Reassembled> {
        self.push_at(sm, Instant::now())
    }

    /// Gives up the messages that have waited too long, and returns them.
    ///
    /// [`Reassembler::push`] does it too. Call this at regular intervals if you
    /// want to know about them even when no message arrives.
    pub fn expire(&mut self) -> Vec<Incomplete> {
        self.expire_at(Instant::now())
    }

    /// Gives up all waiting messages and returns them, for example to save them
    /// before the application stops.
    pub fn drain(&mut self) -> Vec<Incomplete> {
        self.give_up(|_, _| true)
    }

    fn push_at(&mut self, sm: SubmitSm, now: Instant) -> Vec<Reassembled> {
        let mut out = self.expire_at(now);
        let complete = match concat(&sm).filter(|_| !sm.is_receipt()) {
            None => Some(sm),
            Some(concat) => self.add(sm, concat, now, &mut out),
        };
        out.into_iter()
            .map(Reassembled::Incomplete)
            .chain(complete.map(Reassembled::Complete))
            .collect()
    }

    /// Stores a part. Returns the message if it was the last one missing, and
    /// adds to `out` those given up.
    fn add(
        &mut self,
        sm: SubmitSm,
        concat: Concat,
        now: Instant,
        out: &mut Vec<Incomplete>,
    ) -> Option<SubmitSm> {
        let number = concat.number;
        let key = Key {
            source: (
                sm.source_addr_ton,
                sm.source_addr_npi,
                sm.source_addr.clone(),
            ),
            destination: (
                sm.dest_addr_ton,
                sm.dest_addr_npi,
                sm.destination_addr.clone(),
            ),
            data_coding: sm.data_coding,
            reference: concat.reference,
            total: concat.total,
        };
        if let Some(known) = self.pending.get(&key).and_then(|p| p.parts.get(&number)) {
            if text(known) == text(&sm) {
                return None;
            }
            out.extend(self.give_up(|k, _| *k == key));
        }

        let size = size_of_part(&sm);
        let total = usize::from(key.total);
        let pending = self.pending.entry(key.clone()).or_insert(Pending {
            parts: BTreeMap::new(),
            bytes: 0,
            last_part: now,
        });
        pending.parts.insert(number, sm);
        pending.bytes += size;
        pending.last_part = now;
        self.bytes += size;

        // Numbers go from 1 to `total`: all are there when the count is right.
        if pending.parts.len() == total {
            let pending = self.pending.remove(&key)?;
            self.bytes -= pending.bytes;
            return join(pending.parts);
        }
        while self.bytes > self.max_bytes {
            let Some(oldest) = self.pending.values().map(|p| p.last_part).min() else {
                break;
            };
            out.extend(self.give_up(|_, p| p.last_part == oldest));
        }
        None
    }

    /// Gives up the messages chosen by `which`, and returns them, the longest
    /// waiting first.
    fn give_up(&mut self, which: impl Fn(&Key, &Pending) -> bool) -> Vec<Incomplete> {
        let mut chosen: Vec<(Instant, Key)> = self
            .pending
            .iter()
            .filter(|(key, pending)| which(key, pending))
            .map(|(key, pending)| (pending.last_part, key.clone()))
            .collect();
        chosen.sort_by_key(|(last_part, _)| *last_part);
        chosen
            .into_iter()
            .filter_map(|(_, key)| {
                let pending = self.pending.remove(&key)?;
                self.bytes -= pending.bytes;
                Some(Incomplete {
                    parts: pending.parts.into_values().collect(),
                    total: key.total,
                })
            })
            .collect()
    }

    fn expire_at(&mut self, now: Instant) -> Vec<Incomplete> {
        let timeout = self.timeout;
        self.give_up(|_, p| now.saturating_duration_since(p.last_part) >= timeout)
    }
}

/// What the parts of one message have in common.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct Key {
    /// TON, NPI and address.
    source: (u8, u8, String),
    destination: (u8, u8, String),
    data_coding: u8,
    reference: Reference,
    total: u8,
}

/// Reference of a long message. The same number in another form is another
/// message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Reference {
    Udh8(u8),
    Udh16(u16),
    Sar(u16),
}

/// A message with missing parts.
#[derive(Debug)]
struct Pending {
    /// By part number, from 1.
    parts: BTreeMap<u8, SubmitSm>,
    bytes: usize,
    /// When the last new part arrived.
    last_part: Instant,
}

/// Concatenation fields of a part.
#[derive(Debug, Clone, Copy)]
struct Concat {
    reference: Reference,
    total: u8,
    number: u8,
}

/// Reads the concatenation fields: from the header, else from the TLVs.
///
/// Returns `None` if there are none, or if they are invalid: 3GPP TS 23.040
/// §9.2.3.24.1 says to ignore them when a number is 0 or above the total.
fn concat(sm: &SubmitSm) -> Option<Concat> {
    split_header(sm)
        .and_then(|(header, _)| {
            // If the element is repeated, the last one counts (§9.2.3.24).
            elements(header).filter_map(concat_element).last()
        })
        .or_else(|| concat_tlvs(sm))
        .filter(|c| c.number >= 1 && c.number <= c.total)
}

fn concat_element((id, data): (u8, &[u8])) -> Option<Concat> {
    let (reference, total, number) = match (id, data) {
        (CONCAT_8_BIT, &[reference, total, number]) => (Reference::Udh8(reference), total, number),
        (CONCAT_16_BIT, &[high, low, total, number]) => {
            let reference = u16::from_be_bytes([high, low]);
            (Reference::Udh16(reference), total, number)
        }
        _ => return None,
    };
    Some(Concat {
        reference,
        total,
        number,
    })
}

fn concat_tlvs(sm: &SubmitSm) -> Option<Concat> {
    let &[high, low] = sm.tlv_value(Tlv::SAR_MSG_REF_NUM)? else {
        return None;
    };
    let &[total] = sm.tlv_value(Tlv::SAR_TOTAL_SEGMENTS)? else {
        return None;
    };
    let &[number] = sm.tlv_value(Tlv::SAR_SEGMENT_SEQNUM)? else {
        return None;
    };
    Some(Concat {
        reference: Reference::Sar(u16::from_be_bytes([high, low])),
        total,
        number,
    })
}

/// Splits the content into the elements of its header and the text. `None` if
/// there is no header, or if it is longer than the content.
fn split_header(sm: &SubmitSm) -> Option<(&[u8], &[u8])> {
    if sm.esm_class & UDHI == 0 {
        return None;
    }
    let (&len, rest) = sm.content().split_first()?;
    rest.split_at_checked(usize::from(len))
}

/// The elements of a header: identifier, then data. Stops at a truncated one.
fn elements(mut header: &[u8]) -> impl Iterator<Item = (u8, &[u8])> {
    std::iter::from_fn(move || {
        let (&[id, len], rest) = header.split_first_chunk::<2>()?;
        let (data, rest) = rest.split_at_checked(usize::from(len))?;
        header = rest;
        Some((id, data))
    })
}

/// Content of a part, without its header.
fn text(sm: &SubmitSm) -> &[u8] {
    split_header(sm).map_or(sm.content(), |(_, text)| text)
}

/// Joins all the parts of a message into the first one.
fn join(parts: BTreeMap<u8, SubmitSm>) -> Option<SubmitSm> {
    let mut content: Vec<u8> = Vec::new();
    // The rest of the header can matter to the application, such as ports.
    let mut header = Vec::new();
    let first = parts.values().next()?;
    for (id, data) in split_header(first)
        .into_iter()
        .flat_map(|(h, _)| elements(h))
    {
        if concat_element((id, data)).is_none() {
            header.extend([id, u8::try_from(data.len()).ok()?]);
            header.extend_from_slice(data);
        }
    }
    if !header.is_empty() {
        content.push(u8::try_from(header.len()).ok()?);
        content.extend(&header);
    }
    for part in parts.values() {
        content.extend_from_slice(text(part));
    }

    let mut sm = parts.into_values().next()?;
    if header.is_empty() {
        sm.esm_class &= !UDHI;
    }
    if sm.short_message.is_empty() {
        // The content was there, and is now in `short_message`.
        sm.tlvs.retain(|t| t.tag != Tlv::MESSAGE_PAYLOAD);
    }
    sm.tlvs.retain(|t| {
        !matches!(
            t.tag,
            Tlv::SAR_MSG_REF_NUM | Tlv::SAR_TOTAL_SEGMENTS | Tlv::SAR_SEGMENT_SEQNUM
        )
    });
    sm.short_message = content;
    Some(sm)
}

/// Approximate memory used by a part: its variable fields, twice the addresses
/// for the key, and the structures.
fn size_of_part(sm: &SubmitSm) -> usize {
    let tlvs: usize = sm
        .tlvs
        .iter()
        .map(|t| size_of::<Tlv>() + t.value.len())
        .sum();
    size_of::<SubmitSm>()
        + size_of::<Key>()
        + size_of::<Pending>()
        + 2 * (sm.source_addr.len() + sm.destination_addr.len())
        + sm.service_type.len()
        + sm.schedule_delivery_time.len()
        + sm.validity_period.len()
        + sm.short_message.len()
        + tlvs
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECOND: Duration = Duration::from_secs(1);

    /// Part `number` of a two-part message.
    fn part(reference: u8, number: u8) -> SubmitSm {
        let header = [0x05, 0x00, 0x03, reference, 2, number];
        let mut sm = SubmitSm::new("33600000000", "12345", header);
        sm.esm_class = UDHI;
        sm
    }

    fn incomplete(parts: Vec<SubmitSm>) -> Incomplete {
        Incomplete { parts, total: 2 }
    }

    #[test]
    fn timeout_counts_from_the_last_part() {
        let start = Instant::now();
        let mut r = Reassembler::new().timeout(10 * SECOND);
        let mut first = part(1, 1);
        first.short_message[4] = 3; // three parts
        let mut second = part(1, 2);
        second.short_message[4] = 3;
        assert!(r.push_at(first.clone(), start).is_empty());
        assert!(r.push_at(second.clone(), start + 9 * SECOND).is_empty());
        // A duplicate does not extend the wait.
        assert!(r.push_at(first.clone(), start + 15 * SECOND).is_empty());

        let just_before = start + 19 * SECOND - Duration::from_nanos(1);
        assert!(r.expire_at(just_before).is_empty());
        let expected = Incomplete {
            parts: vec![first, second],
            total: 3,
        };
        assert_eq!(r.expire_at(start + 19 * SECOND), [expected]);
        assert!(r.expire_at(start + 99 * SECOND).is_empty());
        assert_eq!(r.bytes, 0);
    }

    #[test]
    fn push_expires_old_messages_first() {
        let start = Instant::now();
        let mut r = Reassembler::new().timeout(10 * SECOND);
        r.push_at(part(1, 1), start);
        // Too late for part 1: this starts a new message.
        assert_eq!(
            r.push_at(part(1, 2), start + 10 * SECOND),
            [Reassembled::Incomplete(incomplete(vec![part(1, 1)]))]
        );
        assert_eq!(r.drain(), [incomplete(vec![part(1, 2)])]);
    }

    #[test]
    fn memory_limit_gives_up_the_longest_waiting() {
        let start = Instant::now();
        let size = size_of_part(&part(1, 1));

        // Just enough for two parts.
        let mut r = Reassembler::new().max_bytes(2 * size);
        assert!(r.push_at(part(1, 1), start).is_empty());
        assert!(r.push_at(part(2, 1), start + SECOND).is_empty());
        assert_eq!(
            r.push_at(part(3, 1), start + 2 * SECOND),
            [Reassembled::Incomplete(incomplete(vec![part(1, 1)]))]
        );
        assert_eq!(r.bytes, 2 * size);

        // One byte short of two parts.
        let mut r = Reassembler::new().max_bytes(2 * size - 1);
        assert!(r.push_at(part(1, 1), start).is_empty());
        assert_eq!(
            r.push_at(part(2, 1), start + SECOND),
            [Reassembled::Incomplete(incomplete(vec![part(1, 1)]))]
        );

        // Not even one part.
        let mut r = Reassembler::new().max_bytes(size - 1);
        assert_eq!(
            r.push_at(part(1, 1), start),
            [Reassembled::Incomplete(incomplete(vec![part(1, 1)]))]
        );
        assert_eq!(r.bytes, 0);
    }

    #[test]
    fn size_counts_the_content() {
        let mut sm = part(1, 1);
        let before = size_of_part(&sm);
        sm.short_message.extend([0; 100]);
        let sm = sm.tlv(Tlv::MESSAGE_PAYLOAD, [0; 1000]);
        assert_eq!(size_of_part(&sm), before + 1100 + size_of::<Tlv>());
    }

    #[test]
    fn nothing_is_counted_after_completion() {
        let mut r = Reassembler::new();
        r.push(part(1, 1));
        assert_eq!(r.push(part(1, 2)).len(), 1);
        assert_eq!((r.bytes, r.pending.len()), (0, 0));
    }
}
