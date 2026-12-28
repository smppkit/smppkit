//! `smppkit send` — bind, submit one message, wait for its delivery receipts.

use std::time::{SystemTime, UNIX_EPOCH};

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::{Duration, Instant, timeout_at};

use smppkit::codec::{
    BindBody, CommandStatus, DeliverSmResp, HeaderOnlyBody, Pdu, SubmitSm, npi, ton,
};

use smppkit::receipt::DeliveryReceipt;

use crate::framing::read_frame;

/// How long to wait for a response, then for the receipts.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(30);

pub async fn run(
    stream: impl AsyncRead + AsyncWrite,
    system_id: &str,
    password: &str,
    from: &str,
    to: &str,
    text: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let (rd, mut wr) = tokio::io::split(stream);
    let mut rd = BufReader::new(rd);
    let mut seq: u32 = 0;

    // ── bind as transceiver ──────────────────────────────────────────────────
    send_pdu(
        &mut wr,
        Pdu::BindTransceiver(BindBody {
            system_id: system_id.to_owned(),
            password: password.to_owned(),
            system_type: String::new(),
            interface_version: 0x34,
            addr_ton: 0,
            addr_npi: 0,
            address_range: String::new(),
        }),
        next_seq(&mut seq),
        CommandStatus::ESME_ROK,
    )
    .await?;

    let (resp, _, status) = recv_pdu(&mut rd).await?;
    match resp {
        Pdu::BindTransceiverResp(r) if status == CommandStatus::ESME_ROK => {
            println!("bound  system_id={:?}", r.system_id);
        }
        _ => return Err(format!("bind failed: command_status={status}").into()),
    }

    // ── submit, then wait for one receipt per part ───────────────────────────
    let (source_ton, source_npi) = source_ton_npi(from);
    let parts = SubmitSm::new(from, to, "")
        .source_ton_npi(source_ton, source_npi)
        .dest_ton_npi(ton::INTERNATIONAL, npi::ISDN)
        .registered_delivery(1) // request delivery receipt
        .split_text(text, message_reference())?;
    let total = parts.len();
    if total > 1 {
        println!("long message: {total} parts");
    }
    let mut parts = parts.into_iter();
    let mut submitted = 0;
    let mut receipts = 0;

    if let Some(part) = parts.next() {
        send_pdu(
            &mut wr,
            Pdu::SubmitSm(part),
            next_seq(&mut seq),
            CommandStatus::ESME_ROK,
        )
        .await?;
    }
    let mut deadline = Instant::now() + RESPONSE_TIMEOUT;

    while submitted < total || receipts < total {
        let (pdu, pdu_seq, status) =
            timeout_at(deadline, recv_pdu(&mut rd))
                .await
                .map_err(|_| {
                    format!("timeout: {submitted}/{total} submitted, {receipts}/{total} receipts")
                })??;
        match pdu {
            Pdu::SubmitSmResp(r) => {
                if status != CommandStatus::ESME_ROK {
                    return Err(format!("submit failed: command_status={status}").into());
                }
                submitted += 1;
                println!("submitted  message_id={:?}", r.message_id);
                match parts.next() {
                    Some(part) => {
                        send_pdu(
                            &mut wr,
                            Pdu::SubmitSm(part),
                            next_seq(&mut seq),
                            CommandStatus::ESME_ROK,
                        )
                        .await?;
                    }
                    None => println!("waiting for {total} delivery receipt(s)..."),
                }
                deadline = Instant::now() + RESPONSE_TIMEOUT;
            }

            Pdu::DeliverSm(sm) => {
                send_pdu(
                    &mut wr,
                    Pdu::DeliverSmResp(DeliverSmResp {
                        message_id: String::new(),
                    }),
                    pdu_seq,
                    CommandStatus::ESME_ROK,
                )
                .await?;
                // Not compared with message_id: some SMSCs write it in another
                // base in receipts.
                if let Some(receipt) = sm.delivery_receipt() {
                    receipts += 1;
                    println!("receipt: {}", describe_receipt(&receipt));
                } else {
                    println!(
                        "deliver_sm (not a receipt): {:?}",
                        String::from_utf8_lossy(&sm.short_message)
                    );
                }
            }

            Pdu::EnquireLink(_) => {
                send_pdu(
                    &mut wr,
                    Pdu::EnquireLinkResp(HeaderOnlyBody),
                    pdu_seq,
                    CommandStatus::ESME_ROK,
                )
                .await?;
            }

            Pdu::GenericNack(_) => {
                return Err(format!("SMSC sent generic_nack: command_status={status}").into());
            }

            _ => {}
        }
    }

    // Unbind cleanly before exiting.
    let _ = send_pdu(
        &mut wr,
        Pdu::Unbind(HeaderOnlyBody),
        next_seq(&mut seq),
        CommandStatus::ESME_ROK,
    )
    .await;
    let _ = wr.shutdown().await;
    Ok(())
}

// ── helpers ───────────────────────────────────────────────────────────────────

/// TON and NPI that fit a source address. Up to 6 digits, it is a short code.
fn source_ton_npi(from: &str) -> (u8, u8) {
    let is_number = from
        .strip_prefix('+')
        .unwrap_or(from)
        .bytes()
        .all(|b| b.is_ascii_digit());
    match from.len() {
        0 => (ton::UNKNOWN, npi::UNKNOWN),
        _ if !is_number => (ton::ALPHANUMERIC, npi::UNKNOWN),
        1..=6 => (ton::NETWORK_SPECIFIC, npi::UNKNOWN),
        _ => (ton::INTERNATIONAL, npi::ISDN),
    }
}

/// Reference shared by the parts of a long message. Taken from the clock, so
/// that two runs in a row are unlikely to use the same one.
fn message_reference() -> u8 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos().to_be_bytes()[1])
}

fn describe_receipt(receipt: &DeliveryReceipt) -> String {
    let mut line = format!("message_id={:?}", receipt.message_id);
    if let Some(state) = &receipt.state {
        line += &format!(" state={state:?}");
    }
    if let Some(error) = &receipt.error {
        line += &format!(" err={error}");
    }
    if let Some(date) = &receipt.done_date {
        line += &format!(" done={date}");
    }
    line
}

fn next_seq(seq: &mut u32) -> u32 {
    *seq += 1;
    *seq
}

async fn send_pdu(
    wr: &mut (impl AsyncWrite + Unpin),
    pdu: Pdu,
    seq: u32,
    status: CommandStatus,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut buf = Vec::new();
    pdu.encode(seq, status, &mut buf)?;
    wr.write_all(&buf).await?;
    wr.flush().await?;
    Ok(())
}

async fn recv_pdu(
    rd: &mut (impl AsyncRead + Unpin),
) -> Result<(Pdu, u32, CommandStatus), Box<dyn std::error::Error>> {
    let frame = read_frame(rd).await?;
    let (pdu, seq, status) = Pdu::decode(&frame)?;
    Ok((pdu, seq, status))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_ton_npi_fits_the_address() {
        for (from, expected) in [
            ("", (0, 0)),
            ("MyShop", (5, 0)),
            ("Shop24", (5, 0)),
            ("12345", (3, 0)),
            ("123456", (3, 0)),
            ("1234567", (1, 1)),
            ("33612345678", (1, 1)),
            ("+33612345678", (1, 1)),
        ] {
            assert_eq!(source_ton_npi(from), expected, "{from}");
        }
    }
}
