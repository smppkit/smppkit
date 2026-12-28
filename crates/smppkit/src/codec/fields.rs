//! Typed one-byte fields: `esm_class`, `registered_delivery` and `data_coding`.
//!
//! Each type keeps the byte as it is on the wire, so that no value is refused or
//! lost: reserved, vendor-specific or from a later version of SMPP.

use std::ops::BitOr;

/// Conversions from and to the raw byte.
macro_rules! raw_byte {
    ($($name:ident)*) => {
        $(
            impl From<u8> for $name {
                fn from(value: u8) -> Self {
                    Self(value)
                }
            }

            impl From<$name> for u8 {
                fn from(value: $name) -> Self {
                    value.0
                }
            }
        )*
    };
}

raw_byte!(EsmClass RegisteredDelivery DataCoding);

/// `esm_class` (§5.2.12): mode and type of a message, and what its content starts
/// with.
///
/// It holds a mode, a type and flags. Combine one of each with `|`:
///
/// ```
/// use smppkit::codec::EsmClass;
///
/// let esm_class = EsmClass::STORE_AND_FORWARD | EsmClass::UDHI;
/// assert_eq!(esm_class, EsmClass(0x43));
/// assert_eq!(esm_class.mode(), EsmClass::STORE_AND_FORWARD);
/// assert!(esm_class.has_udh());
/// ```
///
/// Any other value can be written directly: `EsmClass(0x3C)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct EsmClass(pub u8);

impl EsmClass {
    /// Regular message, in the default mode of the SMSC.
    pub const DEFAULT: Self = Self(0x00);

    /// Mode: datagram, without retry.
    pub const DATAGRAM: Self = Self(0x01);
    /// Mode: forward (transaction). The response comes after the delivery attempt.
    pub const FORWARD: Self = Self(0x02);
    /// Mode: store and forward, the default of most SMSCs.
    pub const STORE_AND_FORWARD: Self = Self(0x03);

    /// Type, from the SMSC: delivery receipt.
    pub const DELIVERY_RECEIPT: Self = Self(0x04);
    /// Type: delivery acknowledgement of the receiving device or application.
    pub const DELIVERY_ACK: Self = Self(0x08);
    /// Type: manual acknowledgement of the user.
    pub const USER_ACK: Self = Self(0x10);
    /// Type, from the SMSC: conversation abort (Korean CDMA).
    pub const CONVERSATION_ABORT: Self = Self(0x18);
    /// Type, from the SMSC: intermediate delivery notification.
    pub const INTERMEDIATE_NOTIFICATION: Self = Self(0x20);

    /// Flag: the content starts with a user data header (GSM).
    pub const UDHI: Self = Self(0x40);
    /// Flag: reply path (GSM).
    pub const REPLY_PATH: Self = Self(0x80);

    /// The mode alone (bits 1 and 0), to compare with
    /// [`EsmClass::STORE_AND_FORWARD`] and the others. Only means something in a
    /// message to the SMSC.
    pub fn mode(self) -> Self {
        Self(self.0 & 0b0000_0011)
    }

    /// The type of message alone (bits 5 to 2), to compare with
    /// [`EsmClass::DELIVERY_RECEIPT`] and the others.
    /// [`EsmClass::DEFAULT`] is a regular message.
    pub fn message_type(self) -> Self {
        Self(self.0 & 0b0011_1100)
    }

    /// Whether the content starts with a user data header.
    pub fn has_udh(self) -> bool {
        self.0 & Self::UDHI.0 != 0
    }

    /// Whether the reply path flag is set.
    pub fn has_reply_path(self) -> bool {
        self.0 & Self::REPLY_PATH.0 != 0
    }

    /// Same value without the [`EsmClass::UDHI`] flag.
    pub(crate) fn without_udh(self) -> Self {
        Self(self.0 & !Self::UDHI.0)
    }
}

impl BitOr for EsmClass {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// `registered_delivery` (§5.2.17): the receipts and acknowledgements that the
/// sender asks for.
///
/// Combine a receipt with the other requests with `|`:
///
/// ```
/// use smppkit::codec::{RegisteredDelivery, SubmitSm};
///
/// let sm = SubmitSm::new("12345", "33600000000", b"hello").registered_delivery(
///     RegisteredDelivery::RECEIPT | RegisteredDelivery::INTERMEDIATE_NOTIFICATION,
/// );
/// assert_eq!(sm.registered_delivery, RegisteredDelivery(0x11));
/// assert!(sm.registered_delivery.wants_receipt());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct RegisteredDelivery(pub u8);

impl RegisteredDelivery {
    /// Nothing is asked for.
    pub const NONE: Self = Self(0x00);

    /// Receipt from the SMSC, whether the message is delivered or not.
    pub const RECEIPT: Self = Self(0x01);
    /// Receipt from the SMSC, only if the message is not delivered.
    pub const RECEIPT_ON_FAILURE: Self = Self(0x02);

    /// Delivery acknowledgement of the receiving device or application.
    pub const DELIVERY_ACK: Self = Self(0x04);
    /// Manual acknowledgement of the user.
    pub const USER_ACK: Self = Self(0x08);

    /// Intermediate notifications. Not all SMSCs support them.
    pub const INTERMEDIATE_NOTIFICATION: Self = Self(0x10);

    /// The receipt alone (bits 1 and 0), to compare with
    /// [`RegisteredDelivery::RECEIPT`] and the others.
    pub fn receipt(self) -> Self {
        Self(self.0 & 0b0000_0011)
    }

    /// Whether a receipt from the SMSC is asked for, in some cases at least.
    pub fn wants_receipt(self) -> bool {
        self.receipt() != Self::NONE
    }
}

impl BitOr for RegisteredDelivery {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// `data_coding` (§5.2.19): how the content is encoded.
///
/// [`Encoding`](crate::text::Encoding) decodes the usual ones. The values without
/// a constant are reserved, or set the class of a GSM message: write them
/// directly, such as `DataCoding(0xF0)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct DataCoding(pub u8);

impl DataCoding {
    /// Default alphabet of the SMSC, usually GSM 03.38.
    pub const DEFAULT: Self = Self(0x00);
    /// IA5 (ASCII).
    pub const ASCII: Self = Self(0x01);
    /// 8-bit binary, first of the two values (TDMA, CDMA). On GSM, see
    /// [`DataCoding::BINARY`].
    pub const BINARY_TDMA: Self = Self(0x02);
    /// Latin-1 (ISO-8859-1).
    pub const LATIN_1: Self = Self(0x03);
    /// 8-bit binary.
    pub const BINARY: Self = Self(0x04);
    /// JIS (X 0208-1990).
    pub const JIS: Self = Self(0x05);
    /// Cyrillic (ISO-8859-5).
    pub const CYRILLIC: Self = Self(0x06);
    /// Latin and Hebrew (ISO-8859-8).
    pub const HEBREW: Self = Self(0x07);
    /// UCS-2, big-endian.
    pub const UCS2: Self = Self(0x08);
    /// Pictogram encoding.
    pub const PICTOGRAM: Self = Self(0x09);
    /// ISO-2022-JP (music codes).
    pub const ISO_2022_JP: Self = Self(0x0A);
    /// Extended Kanji JIS (X 0212-1990).
    pub const EXTENDED_KANJI: Self = Self(0x0D);
    /// Korean, KS C 5601.
    pub const KS_C_5601: Self = Self(0x0E);
}
