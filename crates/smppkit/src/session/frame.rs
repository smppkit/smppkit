//! PDUs on a byte stream (§3.2): one at a time, with a length limit.

use std::io;

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::codec::{CommandStatus, DecodeError, EncodeError, HEADER_LEN, Header, Pdu};

/// What [`read_pdu`] found on the stream.
#[derive(Debug, PartialEq)]
pub(crate) enum Incoming {
    /// A PDU, its `sequence_number` and its `command_status`.
    Pdu(Pdu, u32, CommandStatus),
    /// A PDU over the limit of the session. Its body was skipped.
    TooLong(Header),
    /// A `command_length` that cannot be right: the next PDU cannot be found.
    Invalid(DecodeError),
    /// A PDU with an invalid body. The next PDU is still readable.
    InvalidBody(Header, DecodeError),
}

/// Reads one PDU of at most `max_pdu_len` bytes, header included.
pub(crate) async fn read_pdu<R: AsyncRead + Unpin>(
    reader: &mut R,
    max_pdu_len: u32,
) -> io::Result<Incoming> {
    let mut hdr_buf = [0u8; HEADER_LEN];
    reader.read_exact(&mut hdr_buf).await?;
    let header = match Header::decode(&hdr_buf) {
        Ok(header) => header,
        Err(e) => return Ok(Incoming::Invalid(e)),
    };
    let Ok(len) = usize::try_from(header.command_length) else {
        let error = DecodeError::InvalidLength(header.command_length);
        return Ok(Incoming::Invalid(error));
    };

    if header.command_length > max_pdu_len {
        skip(reader, len - HEADER_LEN).await?;
        return Ok(Incoming::TooLong(header));
    }

    let mut full = vec![0u8; len];
    full[..HEADER_LEN].copy_from_slice(&hdr_buf);
    reader.read_exact(&mut full[HEADER_LEN..]).await?;

    Ok(match Pdu::decode(&full) {
        Ok((pdu, seq, status)) => Incoming::Pdu(pdu, seq, status),
        Err(e) => Incoming::InvalidBody(header, e),
    })
}

/// Reads `len` bytes and drops them, without holding them all in memory.
async fn skip<R: AsyncRead + Unpin>(reader: &mut R, mut len: usize) -> io::Result<()> {
    let mut chunk = [0u8; 512];
    while len > 0 {
        let n = len.min(chunk.len());
        reader.read_exact(&mut chunk[..n]).await?;
        len -= n;
    }
    Ok(())
}

/// Status that says why a body is invalid.
#[cfg(any(feature = "server", feature = "testkit"))]
pub(crate) fn body_error(e: &DecodeError) -> CommandStatus {
    match e {
        DecodeError::Tlv { .. } => CommandStatus::ESME_RINVOPTPARSTREAM,
        _ => CommandStatus::ESME_RINVCMDLEN,
    }
}

/// Encodes one PDU of at most `max` bytes, header included.
pub(crate) fn encode_pdu(
    pdu: &Pdu,
    seq: u32,
    status: CommandStatus,
    max: u32,
) -> Result<Vec<u8>, EncodeError> {
    let mut buf = Vec::new();
    pdu.encode(seq, status, &mut buf)?;
    let actual = buf.len();
    if u32::try_from(actual).is_ok_and(|n| n <= max) {
        Ok(buf)
    } else {
        Err(EncodeError::PduTooLong { max, actual })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::{HeaderOnlyBody, SubmitSm};

    const OK: CommandStatus = CommandStatus::ESME_ROK;

    fn submit_sm() -> (Pdu, Vec<u8>, u32) {
        let pdu = Pdu::SubmitSm(SubmitSm::new("12345", "33600000000", b"Hello"));
        let mut bytes = Vec::new();
        pdu.encode(7, OK, &mut bytes).unwrap();
        let len = u32::try_from(bytes.len()).unwrap();
        (pdu, bytes, len)
    }

    #[tokio::test]
    async fn read_limit() {
        let (pdu, mut bytes, len) = submit_sm();
        Pdu::EnquireLink(HeaderOnlyBody)
            .encode(8, OK, &mut bytes)
            .unwrap();

        let at_limit = read_pdu(&mut bytes.as_slice(), len).await.unwrap();
        assert_eq!(at_limit, Incoming::Pdu(pdu, 7, OK));

        // Over the limit, the body is skipped: the next PDU is still readable.
        let mut stream = bytes.as_slice();
        let over = read_pdu(&mut stream, len - 1).await.unwrap();
        assert!(matches!(over, Incoming::TooLong(h) if h.sequence_number == 7));
        let next = read_pdu(&mut stream, len - 1).await.unwrap();
        assert_eq!(next, Incoming::Pdu(Pdu::EnquireLink(HeaderOnlyBody), 8, OK));
    }

    #[tokio::test]
    async fn truncated_stream_is_an_error() {
        let (_, bytes, len) = submit_sm();
        for end in 0..bytes.len() {
            for max in [len, len - 1] {
                assert!(read_pdu(&mut &bytes[..end], max).await.is_err(), "{end}");
            }
        }
    }

    #[tokio::test]
    async fn invalid_length() {
        let (_, mut bytes, _) = submit_sm();
        bytes[..4].copy_from_slice(&15u32.to_be_bytes());
        assert_eq!(
            read_pdu(&mut bytes.as_slice(), 4096).await.unwrap(),
            Incoming::Invalid(DecodeError::InvalidLength(15))
        );
    }

    #[tokio::test]
    async fn invalid_body() {
        let (pdu, valid, len) = submit_sm();
        let mut bytes = valid.clone();
        // `sm_length`: one byte more than the message has.
        let sm_length = bytes.len() - b"Hello".len() - 1;
        bytes[sm_length] += 1;
        bytes.extend(&valid);

        let mut stream = bytes.as_slice();
        let invalid = read_pdu(&mut stream, len).await.unwrap();
        assert!(matches!(invalid, Incoming::InvalidBody(h, _) if h.sequence_number == 7));
        let next = read_pdu(&mut stream, len).await.unwrap();
        assert_eq!(next, Incoming::Pdu(pdu, 7, OK));
    }

    #[test]
    fn encode_limit() {
        let (pdu, bytes, len) = submit_sm();
        assert_eq!(encode_pdu(&pdu, 7, OK, len), Ok(bytes.clone()));
        assert_eq!(
            encode_pdu(&pdu, 7, OK, len - 1),
            Err(EncodeError::PduTooLong {
                max: len - 1,
                actual: bytes.len()
            })
        );
    }
}
