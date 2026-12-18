use std::fmt;

/// Error returned when bytes cannot be decoded as an SMPP PDU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Not enough bytes yet. `needed` is the total length required.
    Incomplete {
        /// Total number of bytes required.
        needed: usize,
    },
    /// `command_length` is smaller than a header or larger than [`super::MAX_PDU_LEN`].
    InvalidLength(u32),
    /// A C-Octet String field had no NUL terminator within the remaining buffer.
    MissingNul,
    /// A C-Octet String field contained bytes that are not valid UTF-8.
    InvalidUtf8,
    /// A TLV optional parameter record was truncated or malformed.
    Tlv,
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete { needed } => write!(f, "incomplete PDU, {needed} bytes needed"),
            Self::InvalidLength(len) => write!(f, "invalid command_length {len}"),
            Self::MissingNul => write!(f, "C-Octet String missing NUL terminator"),
            Self::InvalidUtf8 => write!(f, "C-Octet String contains invalid UTF-8"),
            Self::Tlv => write!(f, "TLV optional parameter record is truncated or malformed"),
        }
    }
}

impl std::error::Error for DecodeError {}

// ── EncodeError ───────────────────────────────────────────────────────────────

/// Error returned when PDU fields fail validation during encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EncodeError {
    /// A TLV optional parameter value exceeded the 65535-byte wire maximum (§5.3).
    TlvValueTooLong {
        /// Actual value length in bytes.
        actual: usize,
    },
    /// `short_message` exceeded the 254-byte maximum (§4.2.1).
    MessageTooLong {
        /// Actual length.
        actual: usize,
    },
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TlvValueTooLong { actual } => {
                write!(f, "TLV value is too long: max 65535 bytes, got {actual}")
            }
            Self::MessageTooLong { actual } => {
                write!(f, "short_message is too long: max 254 bytes, got {actual}")
            }
        }
    }
}

impl std::error::Error for EncodeError {}
