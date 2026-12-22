//! `smppkit mock` — logging mock SMSC with interactive stdin commands.
//!
//! Stdin commands:
//! - `receipt <message_id>` — send a `deliver_sm` receipt to the active RX/TRX session.
//! - `help`                 — list commands.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

use smppkit::codec::{BindResp, CommandStatus, HeaderOnlyBody, Pdu, SubmitSm, SubmitSmResp};

// ── shared state ──────────────────────────────────────────────────────────────

struct Submitted {
    message_id: String,
    source_addr: String,
    destination_addr: String,
}

#[derive(Clone, Copy)]
enum BindKind {
    Tx,
    Rx,
    Trx,
}

impl BindKind {
    fn can_deliver(self) -> bool {
        matches!(self, Self::Rx | Self::Trx)
    }
}

struct Session {
    bind: BindKind,
    tx: mpsc::Sender<Vec<u8>>,
}

struct MockState {
    submitted: Vec<Submitted>,
    next_msg_id: u32,
    next_seq: u32,
    sessions: HashMap<u64, Session>,
    next_conn_id: u64,
}

impl MockState {
    fn new() -> Self {
        Self {
            submitted: Vec::new(),
            next_msg_id: 1,
            next_seq: 1,
            sessions: HashMap::new(),
            next_conn_id: 0,
        }
    }
}

// ── entry point ───────────────────────────────────────────────────────────────

pub async fn run(host: &str, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let listener = TcpListener::bind(format!("{host}:{port}")).await?;
    let local = listener.local_addr()?;
    println!("mock SMSC listening on {local}");
    println!("stdin commands: receipt <message_id> | help");

    let state = Arc::new(Mutex::new(MockState::new()));
    let stdin = BufReader::new(tokio::io::stdin());
    let mut lines = stdin.lines();

    loop {
        tokio::select! {
            result = lines.next_line() => {
                match result {
                    Ok(Some(line)) => handle_stdin(&line, &state).await,
                    _ => break Ok(()), // stdin closed
                }
            }
            Ok((stream, peer)) = listener.accept() => {
                let s = Arc::clone(&state);
                let conn_id = {
                    let mut st = s.lock().unwrap();
                    let id = st.next_conn_id;
                    st.next_conn_id += 1;
                    id
                };
                tokio::spawn(handle_conn(stream, peer, s, conn_id));
            }
        }
    }
}

// ── stdin command handler ─────────────────────────────────────────────────────

async fn handle_stdin(line: &str, state: &Arc<Mutex<MockState>>) {
    let mut parts = line.split_whitespace();
    match parts.next() {
        Some("receipt") => {
            let Some(id) = parts.next() else {
                eprintln!("usage: receipt <message_id>");
                return;
            };
            match build_receipt(id, state) {
                Ok((bytes, tx)) => {
                    if tx.send(bytes).await.is_err() {
                        eprintln!("[mock] receipt: session closed, could not send");
                    } else {
                        println!("[mock] → deliver_sm  receipt for message_id={id:?}");
                    }
                }
                Err(e) => eprintln!("[mock] receipt: {e}"),
            }
        }
        Some("help") | Some("?") => {
            println!("commands:");
            println!(
                "  receipt <message_id>  send a delivery receipt to the active RX/TRX session"
            );
            println!("  help                  show this message");
        }
        Some(cmd) => eprintln!("[mock] unknown command {cmd:?}  (try: help)"),
        None => {}
    }
}

fn build_receipt(
    message_id: &str,
    state: &Arc<Mutex<MockState>>,
) -> Result<(Vec<u8>, mpsc::Sender<Vec<u8>>), &'static str> {
    let mut st = state.lock().unwrap();

    let tx = st
        .sessions
        .values()
        .find(|s| s.bind.can_deliver())
        .ok_or("no active RX or TRX session")?
        .tx
        .clone();

    let (src, dst) = st
        .submitted
        .iter()
        .find(|m| m.message_id == message_id)
        .map(|m| (m.destination_addr.clone(), m.source_addr.clone()))
        .ok_or("unknown message_id (was it submitted on this mock?)")?;

    let seq = st.next_seq;
    st.next_seq += 1;

    let receipt = format!("id:{message_id} sub:001 dlvrd:001 stat:DELIVRD err:000");
    let mut short_message = receipt.into_bytes();
    short_message.truncate(254);

    let deliver = SubmitSm {
        service_type: String::new(),
        source_addr_ton: 1,
        source_addr_npi: 1,
        source_addr: src,
        dest_addr_ton: 1,
        dest_addr_npi: 1,
        destination_addr: dst,
        esm_class: 0x04, // delivery receipt (§5.2.12)
        protocol_id: 0,
        priority_flag: 0,
        schedule_delivery_time: String::new(),
        validity_period: String::new(),
        registered_delivery: 0,
        replace_if_present_flag: 0,
        data_coding: 0,
        sm_default_msg_id: 0,
        short_message,
        tlvs: vec![],
    };
    let mut bytes = Vec::new();
    deliver
        .encode_deliver_sm(seq, &mut bytes)
        .expect("encode deliver_sm");
    Ok((bytes, tx))
}

// ── connection handler ────────────────────────────────────────────────────────

async fn handle_conn(
    stream: tokio::net::TcpStream,
    peer: SocketAddr,
    state: Arc<Mutex<MockState>>,
    conn_id: u64,
) {
    println!("[{peer}] connected");
    let (rd, mut wr) = stream.into_split();
    let mut rd = BufReader::new(rd);
    let (tx, mut rx) = mpsc::channel::<Vec<u8>>(16);

    // Writer task — drains the channel and writes to the ESME.
    tokio::spawn(async move {
        while let Some(bytes) = rx.recv().await {
            if wr.write_all(&bytes).await.is_err() {
                break;
            }
        }
    });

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

        let (resp, close) = dispatch(&pdu, seq, &mut bind, &state, &tx, conn_id, peer);
        if let Some(bytes) = resp {
            if tx.send(bytes).await.is_err() {
                break;
            }
        }
        if close {
            break;
        }
    }

    state.lock().unwrap().sessions.remove(&conn_id);
    println!("[{peer}] disconnected");
}

// ── PDU dispatch ──────────────────────────────────────────────────────────────

fn dispatch(
    pdu: &Pdu,
    seq: u32,
    bind: &mut Option<BindKind>,
    state: &Arc<Mutex<MockState>>,
    tx: &mpsc::Sender<Vec<u8>>,
    conn_id: u64,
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
            state.lock().unwrap().sessions.insert(
                conn_id,
                Session {
                    bind: kind,
                    tx: tx.clone(),
                },
            );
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
            let (msg_id, text) = {
                let mut st = state.lock().unwrap();
                let id = st.next_msg_id.to_string();
                st.next_msg_id += 1;
                st.submitted.push(Submitted {
                    message_id: id.clone(),
                    source_addr: sm.source_addr.clone(),
                    destination_addr: sm.destination_addr.clone(),
                });
                let text = String::from_utf8_lossy(&sm.short_message).into_owned();
                (id, text)
            };
            println!(
                "[{peer}] ← submit_sm  from={:?} to={:?} msg={text:?}",
                sm.source_addr, sm.destination_addr
            );
            println!("[{peer}] → submit_sm_resp  message_id={msg_id:?}");
            println!("  hint: type  receipt {msg_id}  to send a delivery receipt");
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
            state.lock().unwrap().sessions.remove(&conn_id);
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

// ── helpers ───────────────────────────────────────────────────────────────────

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
