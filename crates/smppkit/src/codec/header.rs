use super::{CommandId, CommandStatus, DecodeError, EncodeError};

/// Length of the SMPP PDU header in bytes.
pub const HEADER_LEN: usize = 16;

/// Largest PDU that the codec encodes or decodes, header included. The spec sets
/// no limit; this guards against a peer announcing a huge `command_length`.
///
/// The client has a lower limit by default, see [`DEFAULT_MAX_PDU_LEN`].
pub const MAX_PDU_LEN: u32 = 64 * 1024;

/// Largest PDU that a client session sends or accepts by default, header
/// included. It bounds the memory that a peer can use.
///
/// A mobile network carries at most 140 bytes per message part, so an SMS is far
/// below. Only a large `message_payload` TLV (§5.3.2.32) needs more.
pub const DEFAULT_MAX_PDU_LEN: u32 = 4096;

/// `command_length` of a PDU whose body has `body_len` bytes.
pub(super) fn command_length(body_len: usize) -> Result<u32, EncodeError> {
    let actual = body_len.saturating_add(HEADER_LEN);
    u32::try_from(actual)
        .ok()
        .filter(|&n| n <= MAX_PDU_LEN)
        .ok_or(EncodeError::PduTooLong {
            max: MAX_PDU_LEN,
            actual,
        })
}

/// Appends a whole PDU: a header, then `body`. Writes nothing on error.
pub(super) fn write_pdu(
    out: &mut Vec<u8>,
    command_id: CommandId,
    command_status: CommandStatus,
    sequence_number: u32,
    body: &[u8],
) -> Result<(), EncodeError> {
    Header {
        command_length: command_length(body.len())?,
        command_id,
        command_status,
        sequence_number,
    }
    .encode(out);
    out.extend_from_slice(body);
    Ok(())
}

/// Appends a whole PDU, with the body that `write_body` appends to `out`. No copy,
/// unlike [`write_pdu`]: for the PDUs sent for each message. Writes nothing on error.
pub(super) fn write_pdu_with(
    out: &mut Vec<u8>,
    command_id: CommandId,
    command_status: CommandStatus,
    sequence_number: u32,
    write_body: impl FnOnce(&mut Vec<u8>) -> Result<(), EncodeError>,
) -> Result<(), EncodeError> {
    let start = out.len();
    Header {
        command_length: 0, // known after the body
        command_id,
        command_status,
        sequence_number,
    }
    .encode(out);
    let body_start = out.len();
    let written = write_body(out).and_then(|()| command_length(out.len() - body_start));
    match written {
        Ok(len) => {
            out[start..start + 4].copy_from_slice(&len.to_be_bytes());
            Ok(())
        }
        Err(e) => {
            out.truncate(start);
            Err(e)
        }
    }
}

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
