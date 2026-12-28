use std::fmt;

use super::tlv::DisplayTag;

/// Error returned when bytes cannot be decoded as an SMPP PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Not enough bytes yet for framing (header or PDU length). `needed` is the
    /// total length required.
    Incomplete {
        /// Total number of bytes required.
        needed: usize,
    },
    /// `command_length` is smaller than a header or larger than [`super::MAX_PDU_LEN`].
    InvalidLength(u32),
    /// A C-Octet String field had no NUL terminator within the remaining buffer.
    MissingNul {
        /// Name of the field that was missing a NUL terminator.
        field: &'static str,
    },
    /// A fixed-size field read ran past the end of the PDU body.
    Truncated {
        /// Name of the field that caused the truncation.
        field: &'static str,
    },
    /// A field has a value that the spec does not define, so that the bytes after
    /// it cannot be read.
    InvalidValue {
        /// Name of the field.
        field: &'static str,
        /// Value received.
        value: u8,
    },
    /// A TLV optional parameter record was truncated.
    Tlv {
        /// Tag of the failing record, or `None` if the tag itself is truncated.
        tag: Option<u16>,
    },
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete { needed } => write!(f, "incomplete PDU, {needed} bytes needed"),
            Self::InvalidLength(len) => write!(f, "invalid command_length {len}"),
            Self::MissingNul { field } => {
                write!(f, "C-Octet String field `{field}` missing NUL terminator")
            }
            Self::Truncated { field } => {
                write!(f, "PDU body truncated at field `{field}`")
            }
            Self::InvalidValue { field, value } => {
                write!(f, "field `{field}` has an invalid value: {value}")
            }
            Self::Tlv { tag: Some(tag) } => write!(f, "TLV {} is truncated", DisplayTag(*tag)),
            Self::Tlv { tag: None } => write!(f, "TLV tag is truncated"),
        }
    }
}

impl std::error::Error for DecodeError {}

// ── EncodeError ───────────────────────────────────────────────────────────────

/// Error returned when PDU fields fail validation during encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeError {
    /// A C-Octet String field exceeded its spec maximum length.
    FieldTooLong {
        /// Field name.
        field: &'static str,
        /// Maximum allowed characters (excluding NUL).
        max: usize,
        /// Actual length.
        actual: usize,
    },
    /// A C-Octet String field contained a NUL byte.
    NulInField {
        /// Field name.
        field: &'static str,
    },
    /// A TLV optional parameter value exceeded the 65535-byte wire maximum (§5.3).
    TlvValueTooLong {
        /// Tag of the failing TLV.
        tag: u16,
        /// Actual value length in bytes.
        actual: usize,
    },
    /// `short_message` exceeded the 254-byte maximum (§4.4.1).
    MessageTooLong {
        /// Actual length.
        actual: usize,
    },
    /// A list has too few or too many items, for example the destinations of a
    /// `submit_multi` (§5.2.24).
    InvalidCount {
        /// Name of the field that holds the count.
        field: &'static str,
        /// Minimum number of items.
        min: usize,
        /// Maximum number of items.
        max: usize,
        /// Actual number of items.
        actual: usize,
    },
    /// The encoded PDU would exceed [`super::MAX_PDU_LEN`], or the limit of the
    /// client session (smppkit limits, not spec limits).
    PduTooLong {
        /// Maximum allowed length in bytes, header included.
        max: u32,
        /// Actual encoded length in bytes.
        actual: usize,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FieldTooLong { field, max, actual } => write!(
                f,
                "field `{field}` is too long: max {max} chars, got {actual}"
            ),
            Self::NulInField { field } => {
                write!(f, "field `{field}` contains a NUL byte")
            }
            Self::TlvValueTooLong { tag, actual } => {
                write!(
                    f,
                    "TLV {} is too long: max 65535 bytes, got {actual}",
                    DisplayTag(*tag)
                )
            }
            Self::MessageTooLong { actual } => {
                write!(f, "short_message is too long: max 254 bytes, got {actual}")
            }
            Self::InvalidCount {
                field,
                min,
                max,
                actual,
            } => write!(f, "`{field}` must be {min} to {max}, got {actual}"),
            Self::PduTooLong { max, actual } => {
                write!(f, "PDU is too long: max {max} bytes, got {actual}")
            }
        }
    }
}

impl std::error::Error for EncodeError {}
