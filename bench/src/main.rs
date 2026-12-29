//! `submit_sm` round trips over local TCP, client and server in one process.
//!
//! Same method as smpp34's `examples/perf_loopback.rs`. `CLIENT` and `SERVER` are
//! `smppkit` or `smpp34`, so that the two ends can also be mixed.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use smpp34::client::{BIND_TYPE, SMSC, SmppClient, SmppClientListener};
use smpp34::{SmppConnectionInformation as Info, SmppServer, SmppServerListener};
use smppkit::client::{Client, Session};
use smppkit::codec::{CommandStatus, SubmitSm};
use smppkit::server::{self, BindRequest, Handler, Limits, Server};
use tokio::sync::{Mutex, oneshot};

static RECEIVED: AtomicU64 = AtomicU64::new(0);

struct Kit;
impl Handler for Kit {
    async fn bind(&self, _: &BindRequest) -> Result<Limits, CommandStatus> {
        Ok(Limits::new())
    }
    async fn submit(&self, _: &server::Session, _: SubmitSm) -> Result<String, CommandStatus> {
        RECEIVED.fetch_add(1, Relaxed);
        Ok("1".to_owned())
    }
}

struct Smpp34;
#[async_trait]
impl SmppServerListener for Smpp34 {
    async fn on_bind_transceiver(
        &self,
        req: smpp34::bind_transceiver,
        _: &Info,
        _: &String,
    ) -> smpp34::bind_transceiver_resp {
        req.accept("LOOPBACK".to_string(), Some(0x34))
    }
    async fn on_submit_sm(
        &self,
        req: smpp34::submit_sm,
        _: &Info,
        _: &String,
    ) -> smpp34::submit_sm_resp {
        RECEIVED.fetch_add(1, Relaxed);
        req.accept("1".to_string())
    }
}

struct Binder(Mutex<Option<oneshot::Sender<SMSC>>>);
#[async_trait]
impl SmppClientListener for Binder {
    async fn on_smsc_bound(&self, smsc: SMSC, _: &String) {
        if let Some(tx) = self.0.lock().await.take() {
            let _ = tx.send(smsc);
        }
    }
}

#[derive(Clone)]
enum Conn {
    Kit(Arc<Session>),
    Smpp34(Arc<SMSC>),
}

impl Conn {
    async fn submit(&self) -> bool {
        const TEXT: &[u8] = b"perf test message";
        match self {
            Self::Kit(s) => {
                let sm = SubmitSm::new("12345", "31600000000", TEXT);
                s.submit(sm).await.is_ok()
            }
            Self::Smpp34(s) => s
                .submit_sm()
                .source_addr("12345")
                .destination_addr("31600000000")
                .short_message(TEXT)
                .send()
                .await
                .is_ok_and(|r| r.header.command_status == 0),
        }
    }
}

fn env<T: std::str::FromStr>(key: &str, default: T) -> T {
    std::env::var(key)
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(default)
}

/// CPU time of this process, user and system, in clock ticks of 10 ms.
fn cpu() -> (u64, u64) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let mut fields = stat
        .rsplit(')')
        .next()
        .unwrap_or("")
        .split_whitespace()
        .skip(11);
    let mut next = || fields.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    (next(), next())
}

#[tokio::main]
async fn main() {
    let count: u64 = env("COUNT", 500_000);
    let sessions: usize = env("SESSIONS", 4);
    let window: usize = env("WINDOW", 64);
    // smpp34 has no limit on the server side: do not let this one interfere.
    let server_window: usize = env("SERVER_WINDOW", 1000);
    let client = env("CLIENT", "smppkit".to_owned());
    let server = env("SERVER", client.clone());

    let mut kit_server = None;
    let mut smpp34_server = None;
    let addr: SocketAddr = if server == "smppkit" {
        let handle = Server::new(Kit)
            .window(server_window)
            .start("127.0.0.1:0")
            .await
            .unwrap();
        let addr = handle.addr();
        kit_server = Some(handle);
        addr
    } else {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let ip = IpAddr::from([127, 0, 0, 1]);
        let mut s = SmppServer::new(ip, addr.port(), Arc::new(Smpp34));
        s.start().await;
        smpp34_server = Some(s);
        tokio::time::sleep(Duration::from_millis(200)).await;
        addr
    };

    let mut conns = Vec::new();
    let mut smpp34_clients = Vec::new();
    for _ in 0..sessions {
        if client == "smppkit" {
            let c = Client::connect(addr).await.unwrap().window(window);
            conns.push(Conn::Kit(Arc::new(
                c.bind_transceiver("perf", "perf").await.unwrap(),
            )));
        } else {
            let (tx, rx) = oneshot::channel();
            let mut c = SmppClient::new(
                "127.0.0.1".into(),
                addr.port(),
                false,
                BIND_TYPE::TRX,
                "perf".into(),
                "perf".into(),
                String::new(),
                1,
                1,
                String::new(),
                Arc::new(Binder(Mutex::new(Some(tx)))),
                window,
            );
            c.start().await;
            conns.push(Conn::Smpp34(Arc::new(rx.await.expect("bind"))));
            smpp34_clients.push(c);
        }
    }

    let remaining = Arc::new(AtomicU64::new(count));
    let errors = Arc::new(AtomicU64::new(0));
    let cpu_start = cpu();
    let start = Instant::now();
    let mut tasks = Vec::new();
    for conn in &conns {
        for _ in 0..window {
            let (conn, remaining, errors) = (conn.clone(), remaining.clone(), errors.clone());
            tasks.push(tokio::spawn(async move {
                while remaining
                    .try_update(Relaxed, Relaxed, |x| x.checked_sub(1))
                    .is_ok()
                {
                    if !conn.submit().await {
                        errors.fetch_add(1, Relaxed);
                    }
                }
            }));
        }
    }
    for t in tasks {
        t.await.unwrap();
    }
    let elapsed = start.elapsed().as_secs_f64();
    let cpu_end = cpu();
    let us = |ticks: u64| ticks as f64 * 10_000.0 / count as f64;
    // client server sessions window msg/s user_us/msg sys_us/msg errors received
    println!(
        "{client}\t{server}\t{sessions}\t{window}\t{:.0}\t{:.2}\t{:.2}\t{}\t{}",
        count as f64 / elapsed,
        us(cpu_end.0 - cpu_start.0),
        us(cpu_end.1 - cpu_start.1),
        errors.load(Relaxed),
        RECEIVED.load(Relaxed),
    );
    drop((kit_server, smpp34_server, smpp34_clients));
    std::process::exit(0);
}
