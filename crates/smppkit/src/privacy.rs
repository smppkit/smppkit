//! Hiding phone numbers and message texts, for logs.
//!
//! Nothing here changes what is sent to the SMSC: mask the values when you
//! print them, not in the PDUs.
//!
//! ```
//! use smppkit::codec::SubmitSm;
//! use smppkit::privacy::mask_number;
//!
//! let sm = SubmitSm::new("MyShop", "33612345678", b"Hello");
//! let line = format!("to={}", mask_number(&sm.destination_addr, 5));
//! assert_eq!(line, "to=336123XXXXX");
//! ```

use crate::receipt::split_at_text;

/// What replaces a text. Always the same length, to not reveal the original one.
const MASKED_TEXT: &[u8] = b"XXXXX";

/// From this many digits, an address is a phone number even if it also
/// contains letters.
const MIN_NUMBER_DIGITS: usize = 7;

/// Replaces the last `digits` digits of a phone number with `X`.
///
/// A number with fewer digits is masked entirely. Other characters, such as a
/// leading `+`, are kept. A sender name such as `MyShop` or `Shop24` is not
/// masked: that is an address with letters and fewer than 7 digits.
///
/// ```
/// use smppkit::privacy::mask_number;
///
/// assert_eq!(mask_number("+33612345678", 4), "+3361234XXXX");
/// assert_eq!(mask_number("12345", 5), "XXXXX");
/// assert_eq!(mask_number("Shop24", 5), "Shop24");
/// ```
pub fn mask_number(address: &str, digits: usize) -> String {
    let total = address.chars().filter(char::is_ascii_digit).count();
    if total < MIN_NUMBER_DIGITS && address.chars().any(char::is_alphabetic) {
        return address.to_owned();
    }
    let mut visible = total.saturating_sub(digits);
    address
        .chars()
        .map(|c| {
            if !c.is_ascii_digit() {
                c
            } else if visible > 0 {
                visible -= 1;
                c
            } else {
                'X'
            }
        })
        .collect()
}

/// Replaces the `text:` field of a delivery receipt (Appendix B), which holds the
/// start of the original message, with `XXXXX`.
///
/// The other fields are kept. A receipt without `text:`, or with an empty one, is
/// returned as is.
///
/// ```
/// use smppkit::privacy::mask_receipt_text;
///
/// let receipt = b"id:42 stat:DELIVRD err:000 text:Your code is 1234";
/// assert_eq!(
///     mask_receipt_text(receipt),
///     b"id:42 stat:DELIVRD err:000 text:XXXXX"
/// );
/// ```
pub fn mask_receipt_text(receipt: &[u8]) -> Vec<u8> {
    match split_at_text(receipt) {
        Some((fields, text)) if !text.is_empty() => [fields, MASKED_TEXT].concat(),
        _ => receipt.to_vec(),
    }
}
