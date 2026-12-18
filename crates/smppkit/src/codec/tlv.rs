/// A TLV (Tag-Length-Value) optional parameter (§5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tlv {
    /// Tag identifying the parameter (§5.3).
    pub tag: u16,
    /// Raw value bytes.
    pub value: Vec<u8>,
}

impl Tlv {
    /// Appends this TLV to `out` in wire format.
    pub(super) fn encode(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.tag.to_be_bytes());
        out.extend_from_slice(&(self.value.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.value);
    }
}
