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
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Incomplete { needed } => write!(f, "incomplete PDU, {needed} bytes needed"),
            Self::InvalidLength(len) => write!(f, "invalid command_length {len}"),
        }
    }
}

impl std::error::Error for DecodeError {}
