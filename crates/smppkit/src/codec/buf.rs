use super::{DecodeError, Tlv};

/// Cursor-based reader over a byte slice. Used by PDU body decoders.
pub(super) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(super) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(super) fn read_u8(&mut self) -> Result<u8, DecodeError> {
        match self.buf.get(self.pos) {
            Some(&b) => {
                self.pos += 1;
                Ok(b)
            }
            None => Err(DecodeError::Incomplete {
                needed: self.pos + 1,
            }),
        }
    }

    /// Reads a NUL-terminated UTF-8 string and advances past the NUL.
    pub(super) fn read_cstr(&mut self) -> Result<String, DecodeError> {
        let rest = self.buf.get(self.pos..).unwrap_or(&[]);
        let nul = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(DecodeError::MissingNul)?;
        let s = std::str::from_utf8(&rest[..nul])
            .map_err(|_| DecodeError::InvalidUtf8)?
            .to_owned();
        self.pos += nul + 1;
        Ok(s)
    }

    /// Reads exactly `len` bytes and returns a slice into the original buffer.
    pub(super) fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], DecodeError> {
        match self.buf.get(self.pos..self.pos + len) {
            Some(slice) => {
                self.pos += len;
                Ok(slice)
            }
            None => Err(DecodeError::Incomplete {
                needed: self.pos + len,
            }),
        }
    }

    /// Reads all remaining bytes as a sequence of TLV records (§5.3).
    ///
    /// Any truncation or malformed record returns [`DecodeError::Tlv`].
    pub(super) fn read_tlvs(&mut self) -> Result<Vec<Tlv>, DecodeError> {
        let rest = self.buf.get(self.pos..).unwrap_or(&[]);
        let tlvs = Tlv::decode_all(rest)?;
        self.pos = self.buf.len();
        Ok(tlvs)
    }
}
