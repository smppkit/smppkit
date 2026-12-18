use super::{DecodeError, EncodeError, Tlv};

/// Cursor-based reader over a byte slice. Used by PDU body decoders.
pub(super) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// Creates a new reader over `buf` starting at position 0.
    pub(super) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Returns the number of unread bytes remaining.
    pub(super) fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// Reads a single byte from the named field.
    ///
    /// Body truncation returns [`DecodeError::Truncated`], not `Incomplete`.
    pub(super) fn read_u8(&mut self, field: &'static str) -> Result<u8, DecodeError> {
        match self.buf.get(self.pos) {
            Some(&b) => {
                self.pos += 1;
                Ok(b)
            }
            None => Err(DecodeError::Truncated { field }),
        }
    }

    /// Reads a NUL-terminated UTF-8 string and advances past the NUL.
    pub(super) fn read_cstr(&mut self, field: &'static str) -> Result<String, DecodeError> {
        let rest = self.buf.get(self.pos..).unwrap_or(&[]);
        let nul = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(DecodeError::MissingNul { field })?;
        let s = std::str::from_utf8(&rest[..nul])
            .map_err(|_| DecodeError::InvalidUtf8 { field })?
            .to_owned();
        self.pos += nul + 1;
        Ok(s)
    }

    /// Reads exactly `len` bytes and returns a slice into the original buffer.
    ///
    /// Body truncation returns [`DecodeError::Truncated`], not `Incomplete`.
    pub(super) fn read_bytes(
        &mut self,
        len: usize,
        field: &'static str,
    ) -> Result<&'a [u8], DecodeError> {
        match self.buf.get(self.pos..self.pos + len) {
            Some(slice) => {
                self.pos += len;
                Ok(slice)
            }
            None => Err(DecodeError::Truncated { field }),
        }
    }

    /// Reads all remaining bytes as a sequence of TLV records.
    ///
    /// Each record is `tag` (2 bytes BE) + `length` (2 bytes BE) + `value`
    /// (`length` bytes). Any truncation or malformed record returns
    /// [`DecodeError::Tlv`](super::DecodeError::Tlv).
    pub(super) fn read_tlvs(&mut self) -> Result<Vec<Tlv>, DecodeError> {
        let mut tlvs = Vec::new();
        while self.remaining() > 0 {
            if self.remaining() < 4 {
                return Err(DecodeError::Tlv);
            }
            let tag_bytes = self
                .buf
                .get(self.pos..self.pos + 2)
                .ok_or(DecodeError::Tlv)?;
            let tag = u16::from_be_bytes([tag_bytes[0], tag_bytes[1]]);
            self.pos += 2;
            let len_bytes = self
                .buf
                .get(self.pos..self.pos + 2)
                .ok_or(DecodeError::Tlv)?;
            let vlen = u16::from_be_bytes([len_bytes[0], len_bytes[1]]) as usize;
            self.pos += 2;
            let value = self
                .buf
                .get(self.pos..self.pos + vlen)
                .ok_or(DecodeError::Tlv)?
                .to_vec();
            self.pos += vlen;
            tlvs.push(Tlv { tag, value });
        }
        Ok(tlvs)
    }
}

/// Validates a C-Octet String field for encoding.
///
/// Returns [`EncodeError::FieldTooLong`] if `s.len() > max_chars`, or
/// [`EncodeError::NulInField`] if `s` contains a NUL byte.
pub(super) fn validate_cstr(
    field: &'static str,
    s: &str,
    max_chars: usize,
) -> Result<(), EncodeError> {
    if s.len() > max_chars {
        return Err(EncodeError::FieldTooLong {
            field,
            max: max_chars,
            actual: s.len(),
        });
    }
    if s.contains('\0') {
        return Err(EncodeError::NulInField { field });
    }
    Ok(())
}
