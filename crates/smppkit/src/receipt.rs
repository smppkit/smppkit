//! Delivery receipts: what happened to a submitted message.
//!
//! An SMSC reports the outcome of a message in a `deliver_sm`. The spec only
//! suggests a text format (Appendix B), so every SMSC has its own variant:
//! parsing is lenient, and each field that may be missing is an `Option`.
//!
//! ```
//! use smppkit::codec::{EsmClass, SubmitSm};
//! use smppkit::receipt::MessageState;
//!
//! // Usually comes from `DeliverReceiver::recv`.
//! let deliver = SubmitSm {
//!     esm_class: EsmClass::DELIVERY_RECEIPT,
//!     short_message: b"id:42 sub:001 dlvrd:001 submit date:2612271502 \
//!         done date:2612271503 stat:DELIVRD err:000 text:Hello".to_vec(),
//!     ..Default::default()
//! };
//!
//! let receipt = deliver.delivery_receipt().expect("this is a receipt");
//! assert_eq!(receipt.message_id, "42");
//! assert_eq!(receipt.state, Some(MessageState::Delivered));
//! ```
//!
//! An SMSC does the reverse with [`DeliveryReceipt::new`] and
//! [`DeliveryReceipt::to_deliver_sm`].

use std::time::{SystemTime, UNIX_EPOCH};

use crate::codec::{EsmClass, QueryBroadcastSmResp, QuerySmResp, Sar, SubmitSm, Tlv};

/// A delivery receipt: parsed with [`SubmitSm::delivery_receipt`], or created with
/// [`DeliveryReceipt::new`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DeliveryReceipt {
    /// Identifier of the message, as given in `submit_sm_resp`.
    ///
    /// Some SMSCs write it differently in the two places, for example in
    /// hexadecimal in the response and in decimal here. It is kept as received.
    pub message_id: String,
    /// State of the message.
    pub state: Option<MessageState>,
    /// `sub`: number of messages submitted.
    pub submitted: Option<u32>,
    /// `dlvrd`: number of messages delivered.
    pub delivered: Option<u32>,
    /// `submit date` as received, usually `YYMMDDhhmm`. The time zone is not
    /// specified: ask the SMSC operator.
    pub submit_date: Option<String>,
    /// `done date` as received, when the message reached its final state. Same
    /// format as `submit_date`.
    pub done_date: Option<String>,
    /// `err`: network or SMSC error code. The values are SMSC-specific.
    pub error: Option<String>,
    /// `text`: first bytes of the original message, in its own encoding.
    pub text: Option<Vec<u8>>,
}

/// State of a submitted message (§5.2.28, Appendix B, and §4.7.15 of SMPP 5.0).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MessageState {
    /// Scheduled for later. New in SMPP 5.0: before, such a message is `Enroute`.
    Scheduled,
    /// Still on its way.
    Enroute,
    /// Delivered to the destination.
    Delivered,
    /// The validity period ended before delivery.
    Expired,
    /// Deleted before delivery.
    Deleted,
    /// Cannot be delivered.
    Undeliverable,
    /// Accepted: read by customer service on behalf of the subscriber.
    Accepted,
    /// The SMSC does not know.
    Unknown,
    /// Rejected.
    Rejected,
    /// Accepted by the SMSC, but ignored on purpose. New in SMPP 5.0.
    Skipped,
    /// A value that is not in the spec, as received.
    Other(String),
}

impl MessageState {
    /// Value of `message_state`, in the TLV (§5.3.2.35) or in `query_sm_resp`.
    ///
    /// A value that is not in the spec gives [`MessageState::Other`], with the
    /// number as text.
    pub fn from_code(code: u8) -> Self {
        match code {
            0 => Self::Scheduled,
            1 => Self::Enroute,
            2 => Self::Delivered,
            3 => Self::Expired,
            4 => Self::Deleted,
            5 => Self::Undeliverable,
            6 => Self::Accepted,
            7 => Self::Unknown,
            8 => Self::Rejected,
            9 => Self::Skipped,
            other => Self::Other(other.to_string()),
        }
    }

    /// The reverse of [`MessageState::from_code`]. `None` for a word that is not in
    /// the spec.
    pub fn code(&self) -> Option<u8> {
        Some(match self {
            Self::Scheduled => 0,
            Self::Enroute => 1,
            Self::Delivered => 2,
            Self::Expired => 3,
            Self::Deleted => 4,
            Self::Undeliverable => 5,
            Self::Accepted => 6,
            Self::Unknown => 7,
            Self::Rejected => 8,
            Self::Skipped => 9,
            Self::Other(value) => return value.parse().ok(),
        })
    }

    /// The 7-letter form of Appendix B, or the full word for the states of SMPP 5.0.
    fn as_text(&self) -> &str {
        match self {
            Self::Scheduled => "SCHEDULED",
            Self::Enroute => "ENROUTE",
            Self::Delivered => "DELIVRD",
            Self::Expired => "EXPIRED",
            Self::Deleted => "DELETED",
            Self::Undeliverable => "UNDELIV",
            Self::Accepted => "ACCEPTD",
            Self::Unknown => "UNKNOWN",
            Self::Rejected => "REJECTD",
            Self::Skipped => "SKIPPED",
            Self::Other(value) => value,
        }
    }

    /// Value of the `stat` text field: the 7-letter form of Appendix B, or the
    /// full word that some SMSCs send.
    fn from_text(text: &str) -> Self {
        match text.to_ascii_uppercase().as_str() {
            "SCHEDULED" => Self::Scheduled,
            "ENROUTE" | "EN_ROUTE" => Self::Enroute,
            "DELIVRD" | "DELIVERED" => Self::Delivered,
            "EXPIRED" => Self::Expired,
            "DELETED" => Self::Deleted,
            "UNDELIV" | "UNDELIVERABLE" => Self::Undeliverable,
            "ACCEPTD" | "ACCEPTED" => Self::Accepted,
            "UNKNOWN" => Self::Unknown,
            "REJECTD" | "REJECTED" => Self::Rejected,
            "SKIPPED" => Self::Skipped,
            _ => Self::Other(text.to_owned()),
        }
    }
}

impl QuerySmResp {
    /// The answer to a `query_sm`, for an SMSC. Set `final_date` too if the state is
    /// final.
    ///
    /// A [`MessageState::Other`] that is not a number becomes [`MessageState::Unknown`].
    ///
    /// ```
    /// use std::time::SystemTime;
    /// use smppkit::codec::QuerySmResp;
    /// use smppkit::receipt::{MessageState, format_absolute_time};
    ///
    /// let mut resp = QuerySmResp::new("42", &MessageState::Delivered);
    /// resp.final_date = format_absolute_time(SystemTime::now());
    /// assert_eq!(resp.state(), MessageState::Delivered);
    /// ```
    pub fn new(message_id: impl Into<String>, state: &MessageState) -> Self {
        const UNKNOWN: u8 = 7;
        Self {
            message_id: message_id.into(),
            message_state: state.code().unwrap_or(UNKNOWN),
            ..Self::default()
        }
    }

    /// State of the message: `message_state` as a [`MessageState`].
    pub fn state(&self) -> MessageState {
        MessageState::from_code(self.message_state)
    }
}

impl QueryBroadcastSmResp {
    /// State of the broadcast: the `message_state` TLV. `None` if it is missing.
    pub fn state(&self) -> Option<MessageState> {
        let tlv = self.tlvs.iter().find(|t| t.tag == Tlv::MESSAGE_STATE)?;
        tlv.value.first().copied().map(MessageState::from_code)
    }
}

impl Tlv {
    /// `message_state` (§5.3.2.35): the state of the message in a receipt. `None`
    /// for a [`MessageState::Other`] that is not a number.
    pub fn message_state(state: &MessageState) -> Option<Self> {
        Some(Self {
            tag: Self::MESSAGE_STATE,
            value: vec![state.code()?],
        })
    }
}

impl SubmitSm {
    /// Reads this `deliver_sm` as a delivery receipt.
    ///
    /// Returns `None` if it is a regular incoming message, or a receipt that
    /// does not say which message it is about. The PDU is a receipt when
    /// `esm_class` says so (receipt or intermediate notification, §5.2.12) or
    /// when it has a `receipted_message_id` TLV.
    ///
    /// The `receipted_message_id` and `message_state` TLVs win over the text.
    /// For an SMSC that marks its receipts in no way at all, call
    /// [`DeliveryReceipt::parse_text`] on the message.
    pub fn delivery_receipt(&self) -> Option<DeliveryReceipt> {
        if !self.is_receipt() {
            return None;
        }

        let mut receipt = parse_fields(self.content());
        if let Some(id) = self.receipted_message_id() {
            receipt.message_id = id;
        }
        if let Some(state) = self.message_state() {
            receipt.state = Some(state);
        }
        (!receipt.message_id.is_empty()).then_some(receipt)
    }

    /// Whether this is marked as a receipt, even one that cannot be read.
    pub(crate) fn is_receipt(&self) -> bool {
        matches!(
            self.esm_class.message_type(),
            EsmClass::DELIVERY_RECEIPT | EsmClass::INTERMEDIATE_NOTIFICATION
        ) || self.receipted_message_id().is_some()
    }

    /// Value of the `receipted_message_id` TLV (§5.3.2.12), unless it is empty.
    pub fn receipted_message_id(&self) -> Option<String> {
        self.tlv_value(Tlv::RECEIPTED_MESSAGE_ID)
            .map(|v| v.split(|&b| b == 0).next().unwrap_or_default())
            .map(|v| String::from_utf8_lossy(v).trim().to_owned())
            .filter(|id| !id.is_empty())
    }

    /// Value of the `message_state` TLV (§5.3.2.35).
    ///
    /// [`SubmitSm::delivery_receipt`] also reads the state in the text.
    pub fn message_state(&self) -> Option<MessageState> {
        let &code = self.tlv_value(Tlv::MESSAGE_STATE)?.first()?;
        Some(MessageState::from_code(code))
    }

    /// Values of the `sar_*` TLVs (§5.3.2.22 to §5.3.2.24), as received. `None` if
    /// one is missing, or does not have the right length.
    ///
    /// A [`Reassembler`](crate::reassembly::Reassembler) uses them to join the
    /// parts.
    pub fn sar(&self) -> Option<Sar> {
        let &[high, low] = self.tlv_value(Tlv::SAR_MSG_REF_NUM)? else {
            return None;
        };
        let &[total_segments] = self.tlv_value(Tlv::SAR_TOTAL_SEGMENTS)? else {
            return None;
        };
        let &[segment_seqnum] = self.tlv_value(Tlv::SAR_SEGMENT_SEQNUM)? else {
            return None;
        };
        Some(Sar {
            msg_ref_num: u16::from_be_bytes([high, low]),
            total_segments,
            segment_seqnum,
        })
    }

    /// Content of the message: `short_message` or, when it is empty, the
    /// `message_payload` TLV (§5.3.2.32).
    ///
    /// Prefer it to `short_message` for incoming messages: an SMSC uses the TLV
    /// for a long content, and always in a `data_sm`.
    ///
    /// ```
    /// use smppkit::codec::{DataSm, SubmitSm};
    ///
    /// let sm = SubmitSm::from(DataSm::new("33600000000", "12345", b"hello"));
    /// assert_eq!(sm.content(), b"hello");
    /// assert!(sm.short_message.is_empty());
    /// ```
    pub fn content(&self) -> &[u8] {
        match self.tlv_value(Tlv::MESSAGE_PAYLOAD) {
            Some(payload) if self.short_message.is_empty() => payload,
            _ => &self.short_message,
        }
    }

    /// Raw value of the first optional parameter with this tag (§5.3), including a
    /// vendor-specific one.
    ///
    /// ```
    /// use smppkit::codec::SubmitSm;
    ///
    /// let sm = SubmitSm::new("12345", "33600000000", b"hello").tlv(0x1400, [7]);
    /// assert_eq!(sm.tlv_value(0x1400), Some(&[7][..]));
    /// ```
    pub fn tlv_value(&self, tag: u16) -> Option<&[u8]> {
        self.tlvs
            .iter()
            .find(|t| t.tag == tag)
            .map(|t| t.value.as_slice())
    }
}

impl DeliveryReceipt {
    /// Parses the text of a receipt (Appendix B):
    ///
    /// `id:… sub:… dlvrd:… submit date:… done date:… stat:… err:… text:…`
    ///
    /// Fields may be in any order (`text` last), missing, or in any case.
    /// Returns `None` without a non-empty `id`.
    pub fn parse_text(text: &[u8]) -> Option<Self> {
        Some(parse_fields(text)).filter(|r| !r.message_id.is_empty())
    }

    /// A receipt to send, for one message. Counts it as delivered if `state` says
    /// so, with the error code `000`. The dates and the text are missing: set the
    /// fields to add them.
    ///
    /// ```
    /// use std::time::SystemTime;
    /// use smppkit::codec::SubmitSm;
    /// use smppkit::receipt::{DeliveryReceipt, MessageState, format_date};
    ///
    /// let message = SubmitSm::new("12345", "33600000000", b"Hello");
    ///
    /// let mut receipt = DeliveryReceipt::new("42", MessageState::Delivered);
    /// receipt.done_date = Some(format_date(SystemTime::now()));
    /// let deliver = receipt.to_deliver_sm(&message);
    /// assert_eq!(deliver.destination_addr, "12345");
    /// assert_eq!(deliver.delivery_receipt(), Some(receipt));
    /// ```
    pub fn new(message_id: impl Into<String>, state: MessageState) -> Self {
        Self {
            message_id: message_id.into(),
            submitted: Some(1),
            delivered: Some(u32::from(state == MessageState::Delivered)),
            state: Some(state),
            submit_date: None,
            done_date: None,
            error: Some("000".to_owned()),
            text: None,
        }
    }

    /// Writes the text of the receipt, in the format of Appendix B. Leaves out the
    /// fields that are `None`. The reverse of [`DeliveryReceipt::parse_text`].
    pub fn to_text(&self) -> Vec<u8> {
        let count = |n: Option<u32>| n.map(|n| format!("{n:03}"));
        let mut text = format!("id:{}", self.message_id);
        for (key, value) in [
            ("sub", count(self.submitted)),
            ("dlvrd", count(self.delivered)),
            ("submit date", self.submit_date.clone()),
            ("done date", self.done_date.clone()),
            ("stat", self.state.as_ref().map(|s| s.as_text().to_owned())),
            ("err", self.error.clone()),
        ] {
            if let Some(value) = value {
                text.push_str(&format!(" {key}:{value}"));
            }
        }
        let mut text = text.into_bytes();
        if let Some(start) = &self.text {
            text.extend_from_slice(b" text:");
            text.extend_from_slice(start);
        }
        text
    }

    /// The `deliver_sm` that carries this receipt to the sender of `message`: from
    /// its destination address to its source address.
    ///
    /// The `receipted_message_id` and `message_state` TLVs (§5.3.2.12, §5.3.2.35)
    /// repeat the text. The server leaves them out for an SMPP 3.3 ESME.
    pub fn to_deliver_sm(&self, message: &SubmitSm) -> SubmitSm {
        let mut tlvs = vec![Tlv::receipted_message_id(&self.message_id)];
        tlvs.extend(self.state.as_ref().and_then(Tlv::message_state));
        SubmitSm {
            source_addr_ton: message.dest_addr_ton,
            source_addr_npi: message.dest_addr_npi,
            source_addr: message.destination_addr.clone(),
            dest_addr_ton: message.source_addr_ton,
            dest_addr_npi: message.source_addr_npi,
            destination_addr: message.source_addr.clone(),
            esm_class: EsmClass::DELIVERY_RECEIPT,
            short_message: self.to_text(),
            tlvs,
            ..SubmitSm::default()
        }
    }
}

/// Formats a time as `YYMMDDhhmm` in UTC, for the dates of a receipt (Appendix B).
pub fn format_date(time: SystemTime) -> String {
    let secs = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (hour, minute) = (secs / 3600 % 24, secs / 60 % 60);
    // Days to civil date. Years start in March, so that the leap day comes last.
    let days = secs / 86_400 + 719_468; // since 0000-03-01
    let era = days / 146_097;
    let day_of_era = days % 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = (shifted_month + 2) % 12 + 1;
    let year = era * 400 + year_of_era + u64::from(month <= 2);
    format!("{:02}{month:02}{day:02}{hour:02}{minute:02}", year % 100)
}

/// Formats a time as `YYMMDDhhmmss000+`, the absolute time of SMPP in UTC (§7.1.1): for
/// `final_date`, `schedule_delivery_time` and `validity_period`.
pub fn format_absolute_time(time: SystemTime) -> String {
    let secs = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    // Tenths of a second, then the offset from UTC.
    format!("{}{:02}000+", format_date(time), secs % 60)
}

/// Parses what can be; `message_id` is empty when missing.
fn parse_fields(bytes: &[u8]) -> DeliveryReceipt {
    // `text` runs to the end: whatever it contains is not a field. It may be in
    // any encoding, so it is cut out as bytes before anything else.
    let (fields, text) = match find_key(bytes, b"text:") {
        Some(at) => {
            let (fields, rest) = bytes.split_at(at);
            (fields, rest.get(b"text:".len()..))
        }
        None => (bytes, None),
    };

    let keys: [&[u8]; 7] = [
        b"id:",
        b"sub:",
        b"dlvrd:",
        b"submit date:",
        b"done date:",
        b"stat:",
        b"err:",
    ];
    let found = keys.map(|key| find_key(fields, key).map(|at| (at, at + key.len())));
    // A value runs from its key to the next key.
    let [id, sub, dlvrd, submit_date, done_date, stat, err] = found.map(|position| {
        let (_, start) = position?;
        let end = found
            .iter()
            .flatten()
            .map(|&(at, _)| at)
            .filter(|&at| at >= start)
            .min()
            .unwrap_or(fields.len());
        let value = String::from_utf8_lossy(fields.get(start..end)?)
            .trim_matches(|c: char| c.is_whitespace() || c == '\0')
            .to_owned();
        (!value.is_empty()).then_some(value)
    });

    DeliveryReceipt {
        message_id: id.unwrap_or_default(),
        state: stat.map(|s| MessageState::from_text(&s)),
        submitted: sub.and_then(|s| s.parse().ok()),
        delivered: dlvrd.and_then(|s| s.parse().ok()),
        submit_date,
        done_date,
        error: err,
        text: text.map(<[u8]>::to_vec),
    }
}

/// Splits a receipt after its `text:` key: what precedes, key included, and the
/// text itself. `None` without that field.
pub(crate) fn split_at_text(receipt: &[u8]) -> Option<(&[u8], &[u8])> {
    let key = b"text:";
    receipt.split_at_checked(find_key(receipt, key)? + key.len())
}

/// Position of the first `key`, in any case, at the start of a word.
fn find_key(bytes: &[u8], key: &[u8]) -> Option<usize> {
    let mut previous = b' ';
    bytes
        .windows(key.len())
        .zip(bytes)
        .position(|(window, &first)| {
            let word_start = previous.is_ascii_whitespace();
            previous = first;
            word_start && window.eq_ignore_ascii_case(key)
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn receipt_dates() {
        for (secs, expected) in [
            (0, "7001010000"),
            (951_782_340, "0002282359"),   // the day before a leap day
            (951_782_400, "0002290000"),   // 2000-02-29
            (1_798_761_599, "2612312359"), // last second of 2026
            (1_798_761_600, "2701010000"),
        ] {
            assert_eq!(
                format_date(UNIX_EPOCH + Duration::from_secs(secs)),
                expected
            );
        }
    }

    #[test]
    fn absolute_times() {
        for (secs, expected) in [(0, "700101000000000+"), (1_798_761_599, "261231235959000+")] {
            let time = UNIX_EPOCH + Duration::from_secs(secs);
            assert_eq!(format_absolute_time(time), expected);
        }
    }
}
