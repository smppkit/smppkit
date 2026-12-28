//! Message text: GSM 03.38 and UCS-2 encoding, long message splitting.
//!
//! An SMS carries 140 bytes. That is 160 characters of the GSM 7-bit alphabet,
//! or 70 UCS-2 characters as soon as one character is outside that alphabet.
//! Longer texts are sent in several parts, which the phone joins again thanks to
//! a header (UDH) in each part.
//!
//! [`SubmitSm::split_text`] takes care of all this:
//!
//! ```
//! use smppkit::codec::{DataCoding, SubmitSm};
//!
//! let template = SubmitSm::new("12345", "33600000000", "");
//! // Pick a new reference for each long message sent to the same phone.
//! let parts = template.split_text("It works, even with emoji 🎉", 1)?;
//! assert_eq!(parts.len(), 1);
//! assert_eq!(parts[0].data_coding, DataCoding::UCS2); // `🎉` is not in the GSM alphabet
//! // for part in parts { session.submit(part).await?; }
//! # Ok::<(), smppkit::text::TextError>(())
//! ```
//!
//! A broadcast is never split: see [`BroadcastSm::text`].

use std::fmt;

use crate::codec::{BroadcastSm, DataCoding, EsmClass, SubmitSm, Tlv};

/// Escape to the GSM extension table.
const ESC: u8 = 0x1B;

/// GSM 03.38 default alphabet; the index is the code. `0x1B` is the escape to
/// [`GSM_EXTENSION`].
#[rustfmt::skip]
const GSM_BASIC: [char; 128] = [
    '@', '£', '$', '¥', 'è', 'é', 'ù', 'ì', 'ò', 'Ç', '\n', 'Ø', 'ø', '\r', 'Å', 'å',
    'Δ', '_', 'Φ', 'Γ', 'Λ', 'Ω', 'Π', 'Ψ', 'Σ', 'Θ', 'Ξ', '\u{1B}', 'Æ', 'æ', 'ß', 'É',
    ' ', '!', '"', '#', '¤', '%', '&', '\'', '(', ')', '*', '+', ',', '-', '.', '/',
    '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ':', ';', '<', '=', '>', '?',
    '¡', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O',
    'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'Ä', 'Ö', 'Ñ', 'Ü', '§',
    '¿', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
    'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'ä', 'ö', 'ñ', 'ü', 'à',
];

/// GSM 03.38 extension table: sent as [`ESC`] then the code, so these
/// characters count twice.
const GSM_EXTENSION: [(char, u8); 10] = [
    ('\u{0C}', 0x0A),
    ('^', 0x14),
    ('{', 0x28),
    ('}', 0x29),
    ('\\', 0x2F),
    ('[', 0x3C),
    ('~', 0x3D),
    (']', 0x3E),
    ('|', 0x40),
    ('€', 0x65),
];

/// Encoding of a message text, given by `data_coding` (§5.2.19).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Encoding {
    /// GSM 03.38 7-bit alphabet, one character per byte: the SMSC packs them.
    ///
    /// Sent as `data_coding` 0, the "SMSC default alphabet". On nearly all
    /// SMSCs this is GSM 03.38, but some use Latin-1 or ASCII instead: if
    /// accents or `@` arrive wrong, check this with the operator.
    Gsm7,
    /// UCS-2, big-endian. Characters outside the basic plane, such as emoji, are
    /// sent as UTF-16 surrogate pairs, which phones understand.
    Ucs2,
}

impl Encoding {
    /// Picks the most compact encoding that can hold all of `text`.
    pub fn for_text(text: &str) -> Self {
        if text.chars().all(|c| gsm_char(c).is_some()) {
            Self::Gsm7
        } else {
            Self::Ucs2
        }
    }

    /// Value of the `data_coding` field.
    pub fn data_coding(self) -> DataCoding {
        match self {
            Self::Gsm7 => DataCoding::DEFAULT,
            Self::Ucs2 => DataCoding::UCS2,
        }
    }

    /// Encoding for a received `data_coding`, or `None` if smppkit does not
    /// handle it.
    pub fn from_data_coding(data_coding: DataCoding) -> Option<Self> {
        match data_coding {
            DataCoding::DEFAULT => Some(Self::Gsm7),
            DataCoding::UCS2 => Some(Self::Ucs2),
            _ => None,
        }
    }

    /// Encodes a text, without splitting it: for the content of a `broadcast_sm` or
    /// a `data_sm`. `None` if the alphabet lacks one of its characters, which never
    /// happens with the encoding of [`Encoding::for_text`].
    ///
    /// ```
    /// use smppkit::text::Encoding;
    ///
    /// let text = "10 €";
    /// assert_eq!(Encoding::for_text(text).encode(text).unwrap(), b"10 \x1Be");
    /// assert_eq!(Encoding::Gsm7.encode("ê"), None);
    /// ```
    pub fn encode(self, text: &str) -> Option<Vec<u8>> {
        let chars: Option<Vec<_>> = text.chars().map(|c| self.encode_char(c)).collect();
        chars.map(|chars| chars.concat())
    }

    /// Decodes a message text, without its user data header if it has one.
    ///
    /// Never fails: what cannot be decoded becomes `U+FFFD`.
    pub fn decode(self, bytes: &[u8]) -> String {
        match self {
            Self::Gsm7 => decode_gsm(bytes),
            Self::Ucs2 => {
                let units = bytes.chunks(2).map(|pair| match pair {
                    [high, low] => u16::from_be_bytes([*high, *low]),
                    _ => 0xFFFD,
                });
                char::decode_utf16(units)
                    .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                    .collect()
            }
        }
    }

    /// Encodes one character, or returns `None` if the alphabet lacks it.
    fn encode_char(self, c: char) -> Option<Vec<u8>> {
        match self {
            Self::Gsm7 => gsm_char(c),
            Self::Ucs2 => Some(
                c.encode_utf16(&mut [0; 2])
                    .iter()
                    .flat_map(|unit| unit.to_be_bytes())
                    .collect(),
            ),
        }
    }

    /// Bytes available in a message sent alone, and in each part of a long one
    /// (6 bytes of the 140 are taken by the header).
    fn capacity(self) -> (usize, usize) {
        match self {
            Self::Gsm7 => (160, 153),
            Self::Ucs2 => (140, 134),
        }
    }
}

fn gsm_char(c: char) -> Option<Vec<u8>> {
    if let Some((_, code)) = GSM_EXTENSION.iter().find(|(e, _)| *e == c) {
        return Some(vec![ESC, *code]);
    }
    let code = u8::try_from(GSM_BASIC.iter().position(|&b| b == c)?).ok()?;
    (code != ESC).then(|| vec![code])
}

fn decode_gsm(bytes: &[u8]) -> String {
    let basic = |b: u8| {
        GSM_BASIC
            .get(usize::from(b))
            .copied()
            .unwrap_or(char::REPLACEMENT_CHARACTER)
    };
    let mut out = String::new();
    let mut bytes = bytes.iter().copied();
    while let Some(b) = bytes.next() {
        if b != ESC {
            out.push(basic(b));
            continue;
        }
        match bytes.next() {
            // GSM 03.38: an unknown extension shows the basic character.
            Some(code) if code != ESC => out.push(
                GSM_EXTENSION
                    .iter()
                    .find(|(_, e)| *e == code)
                    .map_or_else(|| basic(code), |(c, _)| *c),
            ),
            _ => out.push(char::REPLACEMENT_CHARACTER),
        }
    }
    out
}

/// Error returned by [`split`] and [`SubmitSm::split_text`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum TextError {
    /// The text needs more than 255 parts, the most a header can number.
    TooManyParts {
        /// Number of parts needed.
        parts: usize,
    },
}

impl fmt::Display for TextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyParts { parts } => {
                write!(f, "text is too long: {parts} parts needed, max 255")
            }
        }
    }
}

impl std::error::Error for TextError {}

/// One SMS worth of text, ready for the fields of a [`SubmitSm`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextPart {
    /// Value for `esm_class`: [`EsmClass::UDHI`] if `short_message` starts with a
    /// header, else [`EsmClass::DEFAULT`].
    pub esm_class: EsmClass,
    /// Value for `data_coding`.
    pub data_coding: DataCoding,
    /// Value for `short_message`: the header, if any, then the encoded text.
    pub short_message: Vec<u8>,
}

/// Encodes `text` and splits it into as few SMS as possible.
///
/// The encoding is picked by [`Encoding::for_text`]. A text that fits in one SMS
/// gives a single part without a header. Otherwise each part starts with a
/// concatenation header (8-bit reference, 3GPP TS 23.040 §9.2.3.24.1) with
/// `reference`: use a different value for each long message sent to the same
/// phone, or it may mix them up. A character is never cut in two.
pub fn split(text: &str, reference: u8) -> Result<Vec<TextPart>, TextError> {
    let encoding = Encoding::for_text(text);
    let (single, multi) = encoding.capacity();
    let chars: Vec<Vec<u8>> = text
        .chars()
        .filter_map(|c| encoding.encode_char(c))
        .collect();
    let data_coding = encoding.data_coding();

    if chars.iter().map(Vec::len).sum::<usize>() <= single {
        return Ok(vec![TextPart {
            esm_class: EsmClass::DEFAULT,
            data_coding,
            short_message: chars.concat(),
        }]);
    }

    let mut chunks = vec![Vec::new()];
    for c in chars {
        match chunks.last_mut() {
            Some(chunk) if chunk.len() + c.len() <= multi => chunk.extend(c),
            _ => chunks.push(c),
        }
    }
    let total = u8::try_from(chunks.len()).map_err(|_| TextError::TooManyParts {
        parts: chunks.len(),
    })?;
    Ok((1..=total)
        .zip(chunks)
        .map(|(number, chunk)| {
            // Header length, then: concatenation (0x00), 3 bytes, reference,
            // number of parts, number of this part.
            let mut short_message = vec![0x05, 0x00, 0x03, reference, total, number];
            short_message.extend(chunk);
            TextPart {
                esm_class: EsmClass::UDHI,
                data_coding,
                short_message,
            }
        })
        .collect())
}

impl SubmitSm {
    /// Copies this message once per part of `text`, ready to submit in order.
    ///
    /// `short_message` and `data_coding` are replaced, and `esm_class` gets the
    /// header flag when there are several parts. All other fields are kept. See
    /// [`split`] for the choice of encoding and of `reference`.
    pub fn split_text(&self, text: &str, reference: u8) -> Result<Vec<Self>, TextError> {
        let parts = split(text, reference)?;
        Ok(parts
            .into_iter()
            .map(|part| Self {
                esm_class: self.esm_class.without_udh() | part.esm_class,
                data_coding: part.data_coding,
                short_message: part.short_message,
                ..self.clone()
            })
            .collect())
    }
}

impl BroadcastSm {
    /// Sets the text of the message: the `message_payload` TLV, with the
    /// `data_coding` that fits, picked by [`Encoding::for_text`]. It is never split.
    ///
    /// ```
    /// use smppkit::codec::{BroadcastArea, BroadcastContentType, BroadcastSm, DataCoding};
    ///
    /// let area = BroadcastArea::name("Paris");
    /// let broadcast = BroadcastSm::new("12345", area, BroadcastContentType::WEATHER, "")
    ///     .text("Storm tonight 🌩");
    /// assert_eq!(broadcast.data_coding, DataCoding::UCS2);
    /// assert_eq!(broadcast.decode_text().unwrap(), "Storm tonight 🌩");
    /// ```
    #[must_use]
    pub fn text(mut self, text: &str) -> Self {
        let encoding = Encoding::for_text(text);
        // `for_text` picks an encoding that has every character.
        let payload = Tlv::message_payload(encoding.encode(text).unwrap_or_default());
        self.data_coding = encoding.data_coding();
        match self.tlvs.iter_mut().find(|tlv| tlv.tag == payload.tag) {
            Some(tlv) => *tlv = payload,
            None => self.tlvs.push(payload),
        }
        self
    }

    /// The text of the message, decoded according to `data_coding`. `None` if
    /// smppkit does not handle this encoding: see [`BroadcastSm::content`] for the
    /// bytes.
    ///
    /// Empty if the message is a predefined one, see
    /// [`BroadcastSm::sm_default_msg_id`].
    pub fn decode_text(&self) -> Option<String> {
        Encoding::from_data_coding(self.data_coding).map(|e| e.decode(self.content()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gsm_tables_have_no_duplicate() {
        let mut all: Vec<char> = GSM_BASIC.to_vec();
        all.extend(GSM_EXTENSION.iter().map(|(c, _)| *c));
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), 138);
    }

    #[test]
    fn every_gsm_character_round_trips() {
        let basic = GSM_BASIC.iter().filter(|&&c| c != '\u{1B}');
        for &c in basic.chain(GSM_EXTENSION.iter().map(|(c, _)| c)) {
            let bytes = gsm_char(c).unwrap();
            assert_eq!(decode_gsm(&bytes), c.to_string());
        }
        assert_eq!(gsm_char('\u{1B}'), None);
    }
}
