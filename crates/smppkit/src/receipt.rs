//! Delivery receipts: what happened to a submitted message.
//!
//! An SMSC reports the outcome of a message in a `deliver_sm`. The spec only
//! suggests a text format (Appendix B), so every SMSC has its own variant:
//! parsing is lenient, and each field that may be missing is an `Option`.
//!
//! ```
//! use smppkit::codec::SubmitSm;
//! use smppkit::receipt::MessageState;
//!
//! // Usually comes from `DeliverReceiver::recv`.
//! let deliver = SubmitSm {
//!     esm_class: 0x04,
//!     short_message: b"id:42 sub:001 dlvrd:001 submit date:2612271502 \
//!         done date:2612271503 stat:DELIVRD err:000 text:Hello".to_vec(),
//!     ..Default::default()
//! };
//!
//! let receipt = deliver.delivery_receipt().expect("this is a receipt");
//! assert_eq!(receipt.message_id, "42");
//! assert_eq!(receipt.state, Some(MessageState::Delivered));
//! ```

use crate::codec::{QuerySmResp, SubmitSm, Tlv};

/// Mask and values of the message type in `esm_class` (§5.2.12).
const MESSAGE_TYPE_MASK: u8 = 0b0011_1100;
const DELIVERY_RECEIPT: u8 = 0b0000_0100;
const INTERMEDIATE_NOTIFICATION: u8 = 0b0010_0000;

/// A parsed delivery receipt. See [`SubmitSm::delivery_receipt`].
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

/// State of a submitted message (§5.2.28, Appendix B).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MessageState {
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
    /// A value that is not in the spec, as received.
    Other(String),
}

impl MessageState {
    /// Value of `message_state`, in the TLV (§5.3.2.35) or in `query_sm_resp`.
    fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Enroute,
            2 => Self::Delivered,
            3 => Self::Expired,
            4 => Self::Deleted,
            5 => Self::Undeliverable,
            6 => Self::Accepted,
            7 => Self::Unknown,
            8 => Self::Rejected,
            other => Self::Other(other.to_string()),
        }
    }

    /// Value of the `stat` text field: the 7-letter form of Appendix B, or the
    /// full word that some SMSCs send.
    fn from_text(text: &str) -> Self {
        match text.to_ascii_uppercase().as_str() {
            "ENROUTE" | "EN_ROUTE" => Self::Enroute,
            "DELIVRD" | "DELIVERED" => Self::Delivered,
            "EXPIRED" => Self::Expired,
            "DELETED" => Self::Deleted,
            "UNDELIV" | "UNDELIVERABLE" => Self::Undeliverable,
            "ACCEPTD" | "ACCEPTED" => Self::Accepted,
            "UNKNOWN" => Self::Unknown,
            "REJECTD" | "REJECTED" => Self::Rejected,
            _ => Self::Other(text.to_owned()),
        }
    }
}

impl QuerySmResp {
    /// State of the message: `message_state` as a [`MessageState`].
    pub fn state(&self) -> MessageState {
        MessageState::from_code(self.message_state)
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
        if let Some(&code) = self.tlv_value(Tlv::MESSAGE_STATE).and_then(<[u8]>::first) {
            receipt.state = Some(MessageState::from_code(code));
        }
        (!receipt.message_id.is_empty()).then_some(receipt)
    }

    /// Whether this is marked as a receipt, even one that cannot be read.
    pub(crate) fn is_receipt(&self) -> bool {
        matches!(
            self.esm_class & MESSAGE_TYPE_MASK,
            DELIVERY_RECEIPT | INTERMEDIATE_NOTIFICATION
        ) || self.receipted_message_id().is_some()
    }

    /// Value of the `receipted_message_id` TLV, unless it is empty.
    fn receipted_message_id(&self) -> Option<String> {
        self.tlv_value(Tlv::RECEIPTED_MESSAGE_ID)
            .map(|v| v.split(|&b| b == 0).next().unwrap_or_default())
            .map(|v| String::from_utf8_lossy(v).trim().to_owned())
            .filter(|id| !id.is_empty())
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

    pub(crate) fn tlv_value(&self, tag: u16) -> Option<&[u8]> {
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
