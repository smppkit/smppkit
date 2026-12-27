//! `smppkit send` — bind, submit one message, wait for delivery receipt.

use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::time::{Duration, timeout};

use smppkit::codec::{BindBody, CommandStatus, DeliverSmResp, HeaderOnlyBody, Pdu, SubmitSm};

use smppkit::receipt::DeliveryReceipt;

use crate::framing::read_frame;

pub async fn run(
    host: &str,
    port: u16,
    system_id: &str,
    password: &str,
    from: &str,
    to: &str,
    text: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    println!("connecting to {host}:{port}...");
    let stream = TcpStream::connect(format!("{host}:{port}")).await?;
    let (rd, wr) = stream.into_split();
    let mut rd = BufReader::new(rd);
    let mut wr = wr;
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
        _ => return Err(format!("bind failed: {status:?}").into()),
    }

    // ── submit ───────────────────────────────────────────────────────────────
    let mut short_message = text.as_bytes().to_vec();
    if short_message.len() > 254 {
        eprintln!("warning: message truncated to 254 bytes");
        short_message.truncate(254);
    }

    send_pdu(
        &mut wr,
        Pdu::SubmitSm(SubmitSm {
            service_type: String::new(),
            source_addr_ton: 1,
            source_addr_npi: 1,
            source_addr: from.to_owned(),
            dest_addr_ton: 1,
            dest_addr_npi: 1,
            destination_addr: to.to_owned(),
            esm_class: 0,
            protocol_id: 0,
            priority_flag: 0,
            schedule_delivery_time: String::new(),
            validity_period: String::new(),
            registered_delivery: 1, // request delivery receipt
            replace_if_present_flag: 0,
            data_coding: 0,
            sm_default_msg_id: 0,
            short_message,
            tlvs: vec![],
        }),
        next_seq(&mut seq),
        CommandStatus::ESME_ROK,
    )
    .await?;

    let (resp, _, status) = recv_pdu(&mut rd).await?;
    let message_id = match resp {
        Pdu::SubmitSmResp(r) if status == CommandStatus::ESME_ROK => {
            println!("submitted  message_id={:?}", r.message_id);
            r.message_id
        }
        _ => return Err(format!("submit failed: {status:?}").into()),
    };

    // ── wait for delivery receipt (30 s timeout) ─────────────────────────────
    println!("waiting for delivery receipt for message_id={message_id:?}...");

    timeout(Duration::from_secs(30), async {
        loop {
            let (pdu, pdu_seq, _) = recv_pdu(&mut rd).await?;
            match pdu {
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

                    // Not compared with message_id: some SMSCs write it in
                    // another base in receipts.
                    if let Some(receipt) = sm.delivery_receipt() {
                        println!("receipt: {}", describe_receipt(&receipt));
                        // Unbind cleanly before exiting.
                        let _ = send_pdu(
                            &mut wr,
                            Pdu::Unbind(HeaderOnlyBody),
                            next_seq(&mut seq),
                            CommandStatus::ESME_ROK,
                        )
                        .await;
                        return Ok(());
                    }
                    println!(
                        "deliver_sm (not a receipt): {:?}",
                        String::from_utf8_lossy(&sm.short_message)
                    );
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
                    return Err("SMSC sent generic_nack".into());
                }

                _ => {}
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), Box<dyn std::error::Error>>(())
    })
    .await
    .map_err(|_| "timeout: no delivery receipt after 30 s")?
}

// ── helpers ───────────────────────────────────────────────────────────────────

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
    wr: &mut OwnedWriteHalf,
    pdu: Pdu,
    seq: u32,
    status: CommandStatus,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut buf = Vec::new();
    pdu.encode(seq, status, &mut buf)?;
    wr.write_all(&buf).await?;
    Ok(())
}

async fn recv_pdu(
    rd: &mut BufReader<OwnedReadHalf>,
) -> Result<(Pdu, u32, CommandStatus), Box<dyn std::error::Error>> {
    let frame = read_frame(rd).await?;
    let (pdu, seq, status) = Pdu::decode(&frame)?;
    Ok((pdu, seq, status))
}
