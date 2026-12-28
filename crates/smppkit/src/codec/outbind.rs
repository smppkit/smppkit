//! `outbind` (§4.1.7.1).

use super::{
    CommandId, CommandStatus, DecodeError, EncodeError,
    buf::{Reader, write_cstr},
    header::write_pdu,
};

/// `outbind` PDU body (§4.1.7.1): the SMSC connects to the ESME and asks it to
/// send a `bind_receiver` on that connection.
///
/// It has no response. No optional parameters in SMPP 3.4. TLVs sent by a peer
/// anyway are ignored on decode (§3.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Outbind {
    /// SMSC identifier (§5.2.1). Max 15 chars.
    pub system_id: String,
    /// Password with which the ESME can authenticate the SMSC (§5.2.2). Max 8
    /// chars.
    pub password: String,
}

impl Outbind {
    /// Decodes the PDU body (the bytes after the 16-byte header). Never panics
    /// on untrusted input.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        let pdu = Self {
            system_id: r.read_cstr("system_id")?,
            password: r.read_cstr("password")?,
        };
        r.ignore_unexpected_tlvs()?;
        Ok(pdu)
    }

    /// Serialises the full PDU (header + body) into `out`.
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode(&self, sequence_number: u32, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        let mut body = Vec::new();
        write_cstr(&mut body, "system_id", &self.system_id, 15)?;
        write_cstr(&mut body, "password", &self.password, 8)?;
        write_pdu(
            out,
            CommandId::Outbind,
            CommandStatus::ESME_ROK,
            sequence_number,
            &body,
        )
    }
}
