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

    /// Reads a big-endian `u32` from the named field.
    pub(super) fn read_u32(&mut self, field: &'static str) -> Result<u32, DecodeError> {
        let rest = self.buf.get(self.pos..).unwrap_or(&[]);
        let bytes = rest
            .first_chunk::<4>()
            .ok_or(DecodeError::Truncated { field })?;
        self.pos += bytes.len();
        Ok(u32::from_be_bytes(*bytes))
    }

    /// Reads a NUL-terminated string and advances past the NUL.
    ///
    /// The spec only allows ASCII (§3.1), but some SMSCs send accents, for
    /// example in an alphanumeric sender. Bytes that are not valid UTF-8 are
    /// read as Latin-1, where every byte is a character: one accent must not
    /// make the whole message unreadable.
    pub(super) fn read_cstr(&mut self, field: &'static str) -> Result<String, DecodeError> {
        let rest = self.buf.get(self.pos..).unwrap_or(&[]);
        let nul = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(DecodeError::MissingNul { field })?;
        let bytes = &rest[..nul];
        let s = match std::str::from_utf8(bytes) {
            Ok(s) => s.to_owned(),
            Err(_) => bytes.iter().copied().map(char::from).collect(),
        };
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

    /// Reads `sm_length` and the `short_message` it announces (§5.2.21, §5.2.22).
    pub(super) fn read_short_message(&mut self) -> Result<Vec<u8>, DecodeError> {
        let len = usize::from(self.read_u8("sm_length")?);
        Ok(self.read_bytes(len, "short_message")?.to_vec())
    }

    /// Reads all remaining bytes as a sequence of TLV records (§3.2.4, §5.3).
    ///
    /// A truncated record returns
    /// [`DecodeError::Tlv`](super::DecodeError::Tlv).
    pub(super) fn read_tlvs(&mut self) -> Result<Vec<Tlv>, DecodeError> {
        let rest = self.buf.get(self.pos..).unwrap_or(&[]);
        let tlvs = Tlv::decode_all(rest)?;
        self.pos = self.buf.len();
        Ok(tlvs)
    }

    /// Ends the decoding of a PDU that has no optional parameters.
    ///
    /// Remaining bytes must be well-formed TLV records, which are ignored: a
    /// receiver ignores optional parameters it does not expect (§3.3). Anything
    /// else is a [`DecodeError::Tlv`](super::DecodeError::Tlv).
    pub(super) fn ignore_unexpected_tlvs(&mut self) -> Result<(), DecodeError> {
        self.read_tlvs().map(drop)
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

/// Validates a C-Octet String field and appends it with its NUL.
pub(super) fn write_cstr(
    out: &mut Vec<u8>,
    field: &'static str,
    s: &str,
    max_chars: usize,
) -> Result<(), EncodeError> {
    validate_cstr(field, s, max_chars)?;
    out.extend_from_slice(s.as_bytes());
    out.push(0);
    Ok(())
}

/// Appends the optional parameters, at the end of a body.
pub(super) fn write_tlvs(out: &mut Vec<u8>, tlvs: &[Tlv]) -> Result<(), EncodeError> {
    tlvs.iter().try_for_each(|tlv| tlv.encode(out))
}

/// Appends `sm_length` and `short_message` (§5.2.21, §5.2.22), at most 254 bytes.
pub(super) fn write_short_message(out: &mut Vec<u8>, message: &[u8]) -> Result<(), EncodeError> {
    let actual = message.len();
    let len = u8::try_from(actual)
        .ok()
        .filter(|&len| len <= 254)
        .ok_or(EncodeError::MessageTooLong { actual })?;
    out.push(len);
    out.extend_from_slice(message);
    Ok(())
}
