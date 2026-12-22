//! `smppkit mock` — logging mock SMSC.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

use smppkit::codec::{BindResp, CommandStatus, HeaderOnlyBody, Pdu, SubmitSmResp};

pub async fn run(host: &str, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind(format!("{host}:{port}")).await?;
    let local = listener.local_addr()?;
    println!("mock SMSC listening on {local}  (Ctrl-C to stop)");

    let next_msg_id = Arc::new(AtomicU32::new(1));
    while let Ok((stream, peer)) = listener.accept().await {
        let counter = Arc::clone(&next_msg_id);
        tokio::spawn(handle_conn(stream, peer, counter));
    }
    Ok(())
}

async fn handle_conn(stream: tokio::net::TcpStream, peer: SocketAddr, next_msg_id: Arc<AtomicU32>) {
    println!("[{peer}] connected");
    let (rd, mut wr) = stream.into_split();
    let mut rd = BufReader::new(rd);
    let mut bind: Option<BindKind> = None;

    loop {
        let frame = match read_frame(&mut rd).await {
            Ok(f) => f,
            Err(_) => break,
        };
        let (pdu, seq, _) = match Pdu::decode(&frame) {
            Ok(r) => r,
            Err(e) => {
                println!("[{peer}] ← <decode error: {e:?}>");
                break;
            }
        };

        let (resp, close) = dispatch(&pdu, seq, &mut bind, &next_msg_id, peer);
        if let Some(bytes) = resp {
            if wr.write_all(&bytes).await.is_err() {
                break;
            }
        }
        if close {
            break;
        }
    }

    println!("[{peer}] disconnected");
}

#[derive(Clone, Copy)]
enum BindKind {
    Tx,
    Rx,
    Trx,
}

fn dispatch(
    pdu: &Pdu,
    seq: u32,
    bind: &mut Option<BindKind>,
    next_msg_id: &AtomicU32,
    peer: SocketAddr,
) -> (Option<Vec<u8>>, bool) {
    match pdu {
        Pdu::BindTransmitter(b) | Pdu::BindReceiver(b) | Pdu::BindTransceiver(b) => {
            if bind.is_some() {
                println!("[{peer}] ← bind  already bound  → generic_nack ESME_RALYBND");
                return (
                    Some(encode(
                        Pdu::GenericNack(HeaderOnlyBody),
                        seq,
                        CommandStatus::ESME_RALYBND,
                    )),
                    false,
                );
            }
            let (kind, name, resp) = match pdu {
                Pdu::BindTransmitter(_) => (
                    BindKind::Tx,
                    "bind_transmitter",
                    Pdu::BindTransmitterResp(bind_resp()),
                ),
                Pdu::BindReceiver(_) => (
                    BindKind::Rx,
                    "bind_receiver",
                    Pdu::BindReceiverResp(bind_resp()),
                ),
                _ => (
                    BindKind::Trx,
                    "bind_transceiver",
                    Pdu::BindTransceiverResp(bind_resp()),
                ),
            };
            *bind = Some(kind);
            println!("[{peer}] ← {name}  system_id={:?}", b.system_id);
            println!("[{peer}] → {name}_resp  system_id=\"MockSMSC\"");
            (Some(encode(resp, seq, CommandStatus::ESME_ROK)), false)
        }

        Pdu::SubmitSm(sm) => {
            if !matches!(bind, Some(BindKind::Tx | BindKind::Trx)) {
                println!("[{peer}] ← submit_sm  not TX/TRX  → generic_nack ESME_RINVBNDSTS");
                return (
                    Some(encode(
                        Pdu::GenericNack(HeaderOnlyBody),
                        seq,
                        CommandStatus::ESME_RINVBNDSTS,
                    )),
                    false,
                );
            }
            let msg_id = next_msg_id.fetch_add(1, Ordering::Relaxed).to_string();
            let text = String::from_utf8_lossy(&sm.short_message);
            println!(
                "[{peer}] ← submit_sm  from={:?} to={:?} msg={text:?}",
                sm.source_addr, sm.destination_addr,
            );
            println!("[{peer}] → submit_sm_resp  message_id={msg_id:?}");
            let resp = Pdu::SubmitSmResp(SubmitSmResp {
                message_id: msg_id,
                tlvs: vec![],
            });
            (Some(encode(resp, seq, CommandStatus::ESME_ROK)), false)
        }

        Pdu::EnquireLink(_) => {
            if bind.is_none() {
                println!("[{peer}] ← enquire_link  not bound  → generic_nack ESME_RINVBNDSTS");
                return (
                    Some(encode(
                        Pdu::GenericNack(HeaderOnlyBody),
                        seq,
                        CommandStatus::ESME_RINVBNDSTS,
                    )),
                    false,
                );
            }
            println!("[{peer}] ← enquire_link");
            println!("[{peer}] → enquire_link_resp");
            (
                Some(encode(
                    Pdu::EnquireLinkResp(HeaderOnlyBody),
                    seq,
                    CommandStatus::ESME_ROK,
                )),
                false,
            )
        }

        Pdu::Unbind(_) => {
            if bind.is_none() {
                println!("[{peer}] ← unbind  not bound  → generic_nack ESME_RINVBNDSTS");
                return (
                    Some(encode(
                        Pdu::GenericNack(HeaderOnlyBody),
                        seq,
                        CommandStatus::ESME_RINVBNDSTS,
                    )),
                    false,
                );
            }
            println!("[{peer}] ← unbind");
            println!("[{peer}] → unbind_resp");
            *bind = None;
            (
                Some(encode(
                    Pdu::UnbindResp(HeaderOnlyBody),
                    seq,
                    CommandStatus::ESME_ROK,
                )),
                true,
            )
        }

        Pdu::DeliverSmResp(_) => {
            println!("[{peer}] ← deliver_sm_resp");
            (None, false)
        }

        _ => {
            let status = if bind.is_none() {
                CommandStatus::ESME_RINVBNDSTS
            } else {
                CommandStatus::ESME_RINVCMDID
            };
            println!("[{peer}] ← <unknown PDU>  → generic_nack {status:?}");
            (
                Some(encode(Pdu::GenericNack(HeaderOnlyBody), seq, status)),
                false,
            )
        }
    }
}

fn bind_resp() -> BindResp {
    BindResp {
        system_id: "MockSMSC".to_owned(),
        tlvs: vec![],
    }
}

fn encode(pdu: Pdu, seq: u32, status: CommandStatus) -> Vec<u8> {
    let mut out = Vec::new();
    pdu.encode(seq, status, &mut out).expect("encode");
    out
}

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
