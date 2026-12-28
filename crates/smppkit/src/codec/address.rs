//! Types and numbering plans of addresses.

/// Values of the type of number fields, `*_ton` (§5.2.5).
///
/// Operators do not all expect the same values, above all for short codes: check
/// the documentation of yours.
///
/// ```
/// use smppkit::codec::{SubmitSm, npi, ton};
///
/// let sm = SubmitSm::new("MyShop", "33612345678", b"hello")
///     .source_ton_npi(ton::ALPHANUMERIC, npi::UNKNOWN)
///     .dest_ton_npi(ton::INTERNATIONAL, npi::ISDN);
/// ```
pub mod ton {
    /// Unknown: the SMSC decides.
    pub const UNKNOWN: u8 = 0;
    /// International number, with the country code: `33612345678`.
    pub const INTERNATIONAL: u8 = 1;
    /// National number, without the country code.
    pub const NATIONAL: u8 = 2;
    /// Specific to the network, often used for short codes.
    pub const NETWORK_SPECIFIC: u8 = 3;
    /// Subscriber number.
    pub const SUBSCRIBER_NUMBER: u8 = 4;
    /// Sender name: `MyShop`. Usually goes with [`npi::UNKNOWN`](super::npi::UNKNOWN).
    pub const ALPHANUMERIC: u8 = 5;
    /// Abbreviated number.
    pub const ABBREVIATED: u8 = 6;
}

/// Values of the numbering plan fields, `*_npi` (§5.2.6).
///
/// See [`ton`] for an example.
pub mod npi {
    /// Unknown: the SMSC decides.
    pub const UNKNOWN: u8 = 0;
    /// ISDN (E.163/E.164): regular phone numbers.
    pub const ISDN: u8 = 1;
    /// Data (X.121).
    pub const DATA: u8 = 3;
    /// Telex (F.69).
    pub const TELEX: u8 = 4;
    /// Land mobile (E.212).
    pub const LAND_MOBILE: u8 = 6;
    /// National.
    pub const NATIONAL: u8 = 8;
    /// Private.
    pub const PRIVATE: u8 = 9;
    /// ERMES.
    pub const ERMES: u8 = 10;
    /// Internet (IP).
    pub const INTERNET: u8 = 14;
    /// WAP client identifier.
    pub const WAP_CLIENT_ID: u8 = 18;
}
