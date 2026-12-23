//! Shared PDU framing helper.

use tokio::io::AsyncReadExt;

/// Reads one complete PDU from `rd` by first reading the 4-byte `command_length`
/// then reading the remaining body bytes.
pub(crate) async fn read_frame<R: AsyncReadExt + Unpin>(rd: &mut R) -> std::io::Result<Vec<u8>> {
    let mut hdr = [0u8; 16];
    rd.read_exact(&mut hdr).await?;
    let cmd_len = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    let total = usize::try_from(cmd_len)
        .ok()
        .filter(|&n| (16..=65_536).contains(&n))
        .ok_or_else(|| std::io::Error::other("bad cmd_len"))?;
    let mut buf = hdr.to_vec();
    buf.resize(total, 0);
    if total > 16 {
        rd.read_exact(&mut buf[16..]).await?;
    }
    Ok(buf)
}
