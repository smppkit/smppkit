use super::{CommandId, CommandStatus, DecodeError};

/// Length of the SMPP PDU header in bytes.
pub const HEADER_LEN: usize = 16;

/// Largest PDU accepted by the decoder. The spec sets no limit; this guards
/// against a peer announcing a huge `command_length`.
pub const MAX_PDU_LEN: u32 = 64 * 1024;

/// SMPP PDU header (spec section 3.2): four big-endian `u32` fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// Total PDU length, header included.
    pub command_length: u32,
    /// Which PDU this is.
    pub command_id: CommandId,
    /// Result code, meaningful in responses only.
    pub command_status: CommandStatus,
    /// Correlates a request with its response.
    pub sequence_number: u32,
}

impl Header {
    /// Decodes a header from the start of `buf`.
    ///
    /// Returns [`DecodeError::Incomplete`] if fewer than [`HEADER_LEN`] bytes
    /// are available. Never panics.
    pub fn decode(buf: &[u8]) -> Result<Self, DecodeError> {
        let Some(bytes) = buf.get(..HEADER_LEN) else {
            return Err(DecodeError::Incomplete { needed: HEADER_LEN });
        };
        let word =
            |i: usize| u32::from_be_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]]);
        let command_length = word(0);
        if (command_length as usize) < HEADER_LEN || command_length > MAX_PDU_LEN {
            return Err(DecodeError::InvalidLength(command_length));
        }
        Ok(Self {
            command_length,
            command_id: CommandId::from(word(4)),
            command_status: CommandStatus(word(8)),
            sequence_number: word(12),
        })
    }

    /// Appends the 16 header bytes to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.command_length.to_be_bytes());
        out.extend_from_slice(&u32::from(self.command_id).to_be_bytes());
        out.extend_from_slice(&self.command_status.0.to_be_bytes());
        out.extend_from_slice(&self.sequence_number.to_be_bytes());
    }
}
