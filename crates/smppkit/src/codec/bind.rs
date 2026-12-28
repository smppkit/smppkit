//! Bind request (§4.1.1 / §4.1.2 / §4.1.5) and bind response (§4.1.1.1 / §4.1.2.1 / §4.1.5.1).
//!
//! All three bind variants (`bind_transmitter`, `bind_receiver`,
//! `bind_transceiver`) carry identical bodies on the wire, so they share
//! [`BindBody`] for decoding and dispatch to the right command_id on encoding.
//! Responses likewise share [`BindResp`].
//!
//! # ESME roles and allowed operations (§2.1)
//!
//! The bind variant chosen at session setup determines which PDUs the ESME may
//! exchange for the lifetime of that session:
//!
//! | Bind variant | ESME may send | ESME may receive |
//! |---|---|---|
//! | `bind_transmitter` (TX) | `submit_sm`, `data_sm` | — |
//! | `bind_receiver` (RX) | — | `deliver_sm`, `data_sm` |
//! | `bind_transceiver` (TRX) | `submit_sm`, `data_sm` | `deliver_sm`, `data_sm` |
//!
//! This codec layer is stateless and does not enforce these rules. Enforcement
//! is the responsibility of the session layer (the `client` feature).

use super::{
    CommandId, CommandStatus, DecodeError, EncodeError, HEADER_LEN, Header, Tlv,
    buf::{Reader, validate_cstr},
    header::command_length,
};

// ── request ──────────────────────────────────────────────────────────────────

/// Body shared by all three bind request PDUs (§4.1.1 Table 4-1).
///
/// Bind requests have no optional parameters in SMPP 3.4. TLVs sent by a peer
/// anyway are ignored on decode (§3.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindBody {
    /// ESME identifier (§5.2.1). Max 15 chars.
    pub system_id: String,
    /// Authentication password (§5.2.2). Max 8 chars.
    pub password: String,
    /// ESME type or sub-type (§5.2.3). Max 12 chars.
    pub system_type: String,
    /// SMPP version supported. `0x34` for SMPP 3.4 (§5.2.4).
    pub interface_version: u8,
    /// TON for the ESME address (§5.2.5).
    pub addr_ton: u8,
    /// NPI for the ESME address (§5.2.6).
    pub addr_npi: u8,
    /// ESME address range (§5.2.7). Max 40 chars.
    pub address_range: String,
}

impl BindBody {
    /// Decodes the PDU body (bytes after the 16-byte header) into a
    /// [`BindBody`]. Valid for `bind_transmitter`, `bind_receiver`, and
    /// `bind_transceiver`. Never panics on untrusted input.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(body);
        let system_id = r.read_cstr("system_id")?;
        let password = r.read_cstr("password")?;
        let system_type = r.read_cstr("system_type")?;
        let interface_version = r.read_u8("interface_version")?;
        let addr_ton = r.read_u8("addr_ton")?;
        let addr_npi = r.read_u8("addr_npi")?;
        let address_range = r.read_cstr("address_range")?;
        r.ignore_unexpected_tlvs()?;
        Ok(Self {
            system_id,
            password,
            system_type,
            interface_version,
            addr_ton,
            addr_npi,
            address_range,
        })
    }

    /// Serialises as a `bind_transmitter` PDU (§4.1.1).
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode_transmitter(
        &self,
        sequence_number: u32,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(CommandId::BindTransmitter, sequence_number, out)
    }

    /// Serialises as a `bind_receiver` PDU (§4.1.2).
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode_receiver(
        &self,
        sequence_number: u32,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(CommandId::BindReceiver, sequence_number, out)
    }

    /// Serialises as a `bind_transceiver` PDU (§4.1.5).
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode_transceiver(
        &self,
        sequence_number: u32,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(CommandId::BindTransceiver, sequence_number, out)
    }

    fn encode_with(
        &self,
        command_id: CommandId,
        sequence_number: u32,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        validate_cstr("system_id", &self.system_id, 15)?;
        validate_cstr("password", &self.password, 8)?;
        validate_cstr("system_type", &self.system_type, 12)?;
        validate_cstr("address_range", &self.address_range, 40)?;

        let mut body = Vec::new();
        body.extend_from_slice(self.system_id.as_bytes());
        body.push(0);
        body.extend_from_slice(self.password.as_bytes());
        body.push(0);
        body.extend_from_slice(self.system_type.as_bytes());
        body.push(0);
        body.push(self.interface_version);
        body.push(self.addr_ton);
        body.push(self.addr_npi);
        body.extend_from_slice(self.address_range.as_bytes());
        body.push(0);

        Header {
            command_length: u32::try_from(HEADER_LEN + body.len()).expect("PDU length fits u32"),
            command_id,
            command_status: CommandStatus::ESME_ROK,
            sequence_number,
        }
        .encode(out);
        out.extend_from_slice(&body);
        Ok(())
    }
}

// ── response ──────────────────────────────────────────────────────────────────

/// Body shared by all three bind response PDUs (§4.1.1.1 Table 4-2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindResp {
    /// SMSC identifier echoed back to the ESME (§5.2.1). Max 15 chars.
    pub system_id: String,
    /// Optional TLV parameters: `sc_interface_version` (§5.3.2.25).
    pub tlvs: Vec<Tlv>,
}

impl BindResp {
    /// Decodes the PDU body (bytes after the 16-byte header) into a
    /// [`BindResp`]. Valid for all three bind response variants. Never panics
    /// on untrusted input.
    ///
    /// An empty body (some SMSCs send this on error) is accepted and returns
    /// `system_id == ""`.
    pub fn decode_body(body: &[u8]) -> Result<Self, DecodeError> {
        if body.is_empty() {
            return Ok(Self {
                system_id: String::new(),
                tlvs: vec![],
            });
        }
        let mut r = Reader::new(body);
        let system_id = r.read_cstr("system_id")?;
        let tlvs = r.read_tlvs()?;
        Ok(Self { system_id, tlvs })
    }

    /// Serialises as a `bind_transmitter_resp` PDU (§4.1.1.1).
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode_transmitter_resp(
        &self,
        sequence_number: u32,
        status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(CommandId::BindTransmitterResp, sequence_number, status, out)
    }

    /// Serialises as a `bind_receiver_resp` PDU (§4.1.2.1).
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode_receiver_resp(
        &self,
        sequence_number: u32,
        status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(CommandId::BindReceiverResp, sequence_number, status, out)
    }

    /// Serialises as a `bind_transceiver_resp` PDU (§4.1.5.1).
    ///
    /// Returns [`EncodeError`] if any field fails validation.
    pub fn encode_transceiver_resp(
        &self,
        sequence_number: u32,
        status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        self.encode_with(CommandId::BindTransceiverResp, sequence_number, status, out)
    }

    fn encode_with(
        &self,
        command_id: CommandId,
        sequence_number: u32,
        status: CommandStatus,
        out: &mut Vec<u8>,
    ) -> Result<(), EncodeError> {
        validate_cstr("system_id", &self.system_id, 15)?;

        let mut body = Vec::new();
        body.extend_from_slice(self.system_id.as_bytes());
        body.push(0);
        for tlv in &self.tlvs {
            tlv.encode(&mut body)?;
        }

        Header {
            command_length: command_length(body.len())?,
            command_id,
            command_status: status,
            sequence_number,
        }
        .encode(out);
        out.extend_from_slice(&body);
        Ok(())
    }
}
