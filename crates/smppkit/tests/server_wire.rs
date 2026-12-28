//! Server against a hand-driven ESME.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use smppkit::codec::{
    AlertNotification, BindBody, BindResp, CommandId, CommandStatus, DataSm, DataSmResp, Header,
    HeaderOnlyBody, Pdu, QuerySm, SmppVersion, SubmitSm, SubmitSmResp,
};
use smppkit::server::{BindRequest, BindType, Handler, Server, ServerHandle, Session};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

const OK: CommandStatus = CommandStatus::ESME_ROK;

// ── handler ───────────────────────────────────────────────────────────────────

/// Accepts `esme` / `secret`. The text of a message says what to do with it.
#[derive(Clone)]
struct TestSmsc {
    /// A `wait` message ends when it gets a permit.
    gate: Arc<Semaphore>,
    stored: Arc<Mutex<Vec<(SmppVersion, SubmitSm)>>>,
}

impl TestSmsc {
    fn new() -> Self {
        Self {
            gate: Arc::new(Semaphore::new(0)),
            stored: Arc::default(),
        }
    }

    fn stored(&self) -> Vec<(SmppVersion, SubmitSm)> {
        self.stored.lock().unwrap().clone()
    }
}

impl Handler for TestSmsc {
    async fn bind(&self, request: &BindRequest) -> Result<(), CommandStatus> {
        match (request.system_id.as_str(), request.password.as_str()) {
            ("esme", "secret") => Ok(()),
            ("slow", _) => {
                sleep(Duration::from_secs(60)).await;
                Ok(())
            }
            ("bug", _) => Err(OK),
            ("esme", _) => Err(CommandStatus::ESME_RINVPASWD),
            _ => Err(CommandStatus::ESME_RINVSYSID),
        }
    }

    async fn submit(&self, session: &Session, message: SubmitSm) -> Result<String, CommandStatus> {
        let text = String::from_utf8(message.content().to_vec()).unwrap();
        let result = match text.as_str() {
            "wait" => {
                self.gate.acquire().await.unwrap().forget();
                Ok("waited".to_owned())
            }
            "refuse" => Err(CommandStatus::ESME_RINVDSTADR),
            "bug" => Err(OK),
            "panic" => panic!("a bug in the application, on purpose"),
            _ => Ok(text),
        };
        self.stored
            .lock()
            .unwrap()
            .push((session.version(), message));
        result
    }
}

// ── ESME ──────────────────────────────────────────────────────────────────────

struct Esme(TcpStream);

impl Esme {
    async fn connect(server: &ServerHandle) -> Self {
        Self(TcpStream::connect(server.addr()).await.unwrap())
    }

    async fn bound(server: &ServerHandle, bind: fn(BindBody) -> Pdu, version: u8) -> Self {
        let mut esme = Self::connect(server).await;
        esme.send(&bind(body("esme", "secret", version)), 1).await;
        let (_, 1, OK) = esme.recv().await else {
            panic!("bind refused");
        };
        esme
    }

    async fn send(&mut self, pdu: &Pdu, seq: u32) {
        let mut buf = Vec::new();
        pdu.encode(seq, OK, &mut buf).unwrap();
        self.0.write_all(&buf).await.unwrap();
    }

    /// The next PDU, in bytes. Fails the test after 5 seconds.
    async fn recv_bytes(&mut self) -> io::Result<Vec<u8>> {
        let read = async {
            let mut buf = vec![0; 16];
            self.0.read_exact(&mut buf).await?;
            let len = u32::from_be_bytes(buf[..4].try_into().unwrap());
            buf.resize(usize::try_from(len).unwrap(), 0);
            self.0.read_exact(&mut buf[16..]).await?;
            Ok(buf)
        };
        timeout(Duration::from_secs(5), read)
            .await
            .expect("the server sent nothing")
    }

    async fn recv(&mut self) -> (Pdu, u32, CommandStatus) {
        Pdu::decode(&self.recv_bytes().await.unwrap()).unwrap()
    }

    /// Sends a request and checks its response.
    async fn check(&mut self, request: Pdu, response: Pdu, status: CommandStatus) {
        self.send(&request, 7).await;
        assert_eq!(self.recv().await, (response, 7, status), "{request:?}");
    }

    async fn check_alive(&mut self) {
        let (request, response) = (enquire_link(), Pdu::EnquireLinkResp(HeaderOnlyBody));
        self.check(request, response, OK).await;
    }

    async fn check_closed(&mut self) {
        assert!(self.recv_bytes().await.is_err());
    }
}

fn body(system_id: &str, password: &str, interface_version: u8) -> BindBody {
    BindBody {
        system_id: system_id.into(),
        password: password.into(),
        system_type: String::new(),
        interface_version,
        addr_ton: 0,
        addr_npi: 0,
        address_range: String::new(),
    }
}

fn no_bind_resp() -> BindResp {
    BindResp {
        system_id: String::new(),
        tlvs: vec![],
    }
}

fn enquire_link() -> Pdu {
    Pdu::EnquireLink(HeaderOnlyBody)
}

fn nack() -> Pdu {
    Pdu::GenericNack(HeaderOnlyBody)
}

fn submit(text: &str) -> Pdu {
    Pdu::SubmitSm(SubmitSm::new("12345", "33600000000", text))
}

fn submit_resp(message_id: &str) -> Pdu {
    Pdu::SubmitSmResp(SubmitSmResp {
        message_id: message_id.into(),
    })
}

fn data(text: &str) -> Pdu {
    Pdu::DataSm(DataSm::new("12345", "33600000000", text))
}

fn data_resp(message_id: &str) -> Pdu {
    Pdu::DataSmResp(DataSmResp {
        message_id: message_id.into(),
        tlvs: vec![],
    })
}

async fn start(settings: impl FnOnce(Server<TestSmsc>) -> Server<TestSmsc>) -> ServerHandle {
    start_with(TestSmsc::new(), settings).await
}

async fn start_with(
    smsc: TestSmsc,
    settings: impl FnOnce(Server<TestSmsc>) -> Server<TestSmsc>,
) -> ServerHandle {
    settings(Server::new(smsc))
        .start("127.0.0.1:0")
        .await
        .unwrap()
}

// ── bind ──────────────────────────────────────────────────────────────────────

#[tokio::test]
#[rustfmt::skip]
async fn bind_response_bytes() {
    let server = start(|s| s.system_id("smppkit")).await;

    let mut esme = Esme::connect(&server).await;
    esme.send(&Pdu::BindTransceiver(body("esme", "secret", 0x34)), 9).await;
    assert_eq!(esme.recv_bytes().await.unwrap(), [
        0x00, 0x00, 0x00, 0x1D, // command_length  = 29
        0x80, 0x00, 0x00, 0x09, // command_id      = bind_transceiver_resp
        0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
        0x00, 0x00, 0x00, 0x09, // sequence_number = 9
        b's', b'm', b'p', b'p', b'k', b'i', b't', 0x00, // system_id
        0x02, 0x10, 0x00, 0x01, 0x34, // sc_interface_version = 0x34
    ]);

    // No TLV for a 3.3 ESME.
    let mut esme = Esme::connect(&server).await;
    esme.send(&Pdu::BindReceiver(body("esme", "secret", 0x33)), 9).await;
    assert_eq!(esme.recv_bytes().await.unwrap(), [
        0x00, 0x00, 0x00, 0x18, // command_length  = 24
        0x80, 0x00, 0x00, 0x01, // command_id      = bind_receiver_resp
        0x00, 0x00, 0x00, 0x00, // command_status  = ESME_ROK
        0x00, 0x00, 0x00, 0x09, // sequence_number = 9
        b's', b'm', b'p', b'p', b'k', b'i', b't', 0x00, // system_id
    ]);
}

/// The status of the application is sent as is, then the connection closes.
#[tokio::test]
async fn refused_bind() {
    let server = start(|s| s).await;
    for (system_id, status) in [
        ("esme", CommandStatus::ESME_RINVPASWD),
        ("other", CommandStatus::ESME_RINVSYSID),
        ("bug", CommandStatus::ESME_RSYSERR),
    ] {
        let mut esme = Esme::connect(&server).await;
        esme.check(
            Pdu::BindTransmitter(body(system_id, "wrong", 0x34)),
            Pdu::BindTransmitterResp(no_bind_resp()),
            status,
        )
        .await;
        esme.check_closed().await;
    }
}

#[tokio::test]
async fn requests_before_the_bind_are_refused() {
    let server = start(|s| s).await;
    let mut esme = Esme::connect(&server).await;
    let status = CommandStatus::ESME_RINVBNDSTS;
    esme.check(submit("Hello"), submit_resp(""), status).await;
    let response = Pdu::EnquireLinkResp(HeaderOnlyBody);
    esme.check(enquire_link(), response, status).await;

    esme.send(&Pdu::BindTransmitter(body("esme", "secret", 0x34)), 1)
        .await;
    assert_eq!(esme.recv().await.2, OK);
    esme.check(submit("Hello"), submit_resp("Hello"), OK).await;
}

/// A slow bind is cut, and does not block the other connections.
#[tokio::test]
async fn bind_timeout() {
    let server = start(|s| s.bind_timeout(Duration::from_millis(300))).await;
    let mut silent = Esme::connect(&server).await;
    let mut slow = Esme::connect(&server).await;
    slow.send(&Pdu::BindTransceiver(body("slow", "", 0x34)), 1)
        .await;

    let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    silent.check_closed().await;
    slow.check_closed().await;
    esme.check_alive().await;
}

#[tokio::test]
async fn system_id_limit() {
    let start = |len| {
        Server::new(TestSmsc::new())
            .system_id("s".repeat(len))
            .start("127.0.0.1:0")
    };
    assert!(start(15).await.is_ok());
    let error = start(16).await.err().unwrap();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn debug_hides_the_password() {
    struct Print(std::sync::mpsc::Sender<String>);
    impl Handler for Print {
        async fn bind(&self, request: &BindRequest) -> Result<(), CommandStatus> {
            self.0.send(format!("{request:?}")).unwrap();
            Ok(())
        }
        async fn submit(&self, _: &Session, _: SubmitSm) -> Result<String, CommandStatus> {
            unreachable!()
        }
    }
    let (tx, rx) = std::sync::mpsc::channel();
    tokio::runtime::Runtime::new().unwrap().block_on(async {
        let server = Server::new(Print(tx)).start("127.0.0.1:0").await.unwrap();
        Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    });
    let printed = rx.recv().unwrap();
    assert!(printed.contains("esme") && !printed.contains("secret"));
}

// ── session rules ─────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_receiver_cannot_submit() {
    let server = start(|s| s).await;
    let status = CommandStatus::ESME_RINVBNDSTS;
    let mut rx = Esme::bound(&server, Pdu::BindReceiver, 0x34).await;
    rx.check(submit("Hello"), submit_resp(""), status).await;
    rx.check(data("Hello"), data_resp(""), status).await;
    rx.check_alive().await;

    for bind in [Pdu::BindTransmitter, Pdu::BindTransceiver] {
        let mut esme = Esme::bound(&server, bind, 0x34).await;
        esme.check(submit("Hello"), submit_resp("Hello"), OK).await;
        esme.check(data("Hello"), data_resp("Hello"), OK).await;
    }
    assert!(!BindType::Receiver.can_submit() && BindType::Receiver.can_deliver());
    assert!(BindType::Transmitter.can_submit() && !BindType::Transmitter.can_deliver());
    assert!(BindType::Transceiver.can_submit() && BindType::Transceiver.can_deliver());
}

#[tokio::test]
async fn a_session_binds_once() {
    let server = start(|s| s).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransmitter, 0x34).await;
    esme.check(
        Pdu::BindReceiver(body("esme", "secret", 0x34)),
        Pdu::BindReceiverResp(no_bind_resp()),
        CommandStatus::ESME_RALYBND,
    )
    .await;
    esme.check_alive().await;
}

/// `bind_transceiver` does not exist in 3.3, but some 3.3 ESMEs send it.
#[tokio::test]
async fn smpp_33() {
    let smsc = TestSmsc::new();
    let server = start_with(smsc.clone(), |s| s).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x33).await;
    esme.check(submit("Hello"), submit_resp("Hello"), OK).await;
    esme.check(data("Hello"), nack(), CommandStatus::ESME_RINVCMDID)
        .await;
    let stored = smsc.stored();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].0, SmppVersion::V3_3);
}

#[tokio::test]
async fn other_pdus() {
    let server = start(|s| s).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;

    let query = Pdu::QuerySm(QuerySm {
        message_id: "1".into(),
        source_addr_ton: 0,
        source_addr_npi: 0,
        source_addr: String::new(),
    });
    let unknown = |id| Pdu::Unknown {
        header: Header {
            command_length: 16,
            command_id: CommandId::Other(id),
            command_status: OK,
            sequence_number: 7,
        },
        body: vec![],
    };
    for request in [query, unknown(0x0000_0999)] {
        esme.check(request, nack(), CommandStatus::ESME_RINVCMDID)
            .await;
    }

    // No answer to these: the next response is the one of `enquire_link`.
    let alert = Pdu::AlertNotification(AlertNotification {
        source_addr_ton: 0,
        source_addr_npi: 0,
        source_addr: "1".into(),
        esme_addr_ton: 0,
        esme_addr_npi: 0,
        esme_addr: "2".into(),
        tlvs: vec![],
    });
    for silent in [alert, submit_resp("1"), nack(), unknown(0x8000_0999)] {
        esme.send(&silent, 5).await;
        esme.check_alive().await;
    }
}

// ── messages ──────────────────────────────────────────────────────────────────

/// Whatever the application does, the ESME gets an answer.
#[tokio::test]
async fn answers() {
    let server = start(|s| s).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    let longest = "1".repeat(64); // §5.2.23
    for (text, message_id, status) in [
        ("refuse", "", CommandStatus::ESME_RINVDSTADR),
        ("panic", "", CommandStatus::ESME_RSYSERR),
        ("bug", "", CommandStatus::ESME_RSYSERR),
        (&longest, &longest, OK),
        (&"1".repeat(65), "", CommandStatus::ESME_RSYSERR),
    ] {
        esme.check(submit(text), submit_resp(message_id), status)
            .await;
        esme.check(data(text), data_resp(message_id), status).await;
    }
}

/// Over the window, a message is refused. The rest still works.
#[tokio::test]
async fn window() {
    let smsc = TestSmsc::new();
    let server = start_with(smsc.clone(), |s| s.window(2)).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    let mut other = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;

    esme.send(&submit("wait"), 100).await;
    esme.send(&submit("wait"), 101).await;
    esme.check(
        submit("Hi"),
        submit_resp(""),
        CommandStatus::ESME_RTHROTTLED,
    )
    .await;
    esme.check_alive().await;
    // Each session has its own window.
    other.check(submit("Hi"), submit_resp("Hi"), OK).await;

    smsc.gate.add_permits(1);
    let (response, _, status) = esme.recv().await;
    assert_eq!((response, status), (submit_resp("waited"), OK));
    // One slot is free again: this answer overtakes the message that still waits.
    esme.check(submit("Hi"), submit_resp("Hi"), OK).await;
}

#[tokio::test]
async fn unbind_waits_for_the_answers() {
    let smsc = TestSmsc::new();
    let server = start_with(smsc.clone(), |s| s).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    esme.send(&submit("wait"), 2).await;
    esme.send(&Pdu::Unbind(HeaderOnlyBody), 3).await;
    sleep(Duration::from_millis(100)).await;
    smsc.gate.add_permits(1);
    assert_eq!(esme.recv().await, (submit_resp("waited"), 2, OK));
    let unbind_resp = Pdu::UnbindResp(HeaderOnlyBody);
    assert_eq!(esme.recv().await, (unbind_resp, 3, OK));
    esme.check_closed().await;
}

#[tokio::test]
async fn unbind_does_not_wait_forever() {
    let server = start(|s| s.request_timeout(Duration::from_millis(100))).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    esme.send(&submit("wait"), 2).await;
    esme.check(
        Pdu::Unbind(HeaderOnlyBody),
        Pdu::UnbindResp(HeaderOnlyBody),
        OK,
    )
    .await;
    esme.check_closed().await;
}

/// The application is not stopped halfway, whether the ESME or the server goes.
#[tokio::test]
async fn a_message_is_handled_to_the_end() {
    for drop_server in [false, true] {
        let smsc = TestSmsc::new();
        let server = start_with(smsc.clone(), |s| s).await;
        let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
        esme.send(&submit("wait"), 2).await;
        esme.check_alive().await;
        if drop_server {
            drop(server);
            esme.check_closed().await;
        } else {
            drop(esme);
        }
        sleep(Duration::from_millis(100)).await;
        assert!(smsc.stored().is_empty());
        smsc.gate.add_permits(1);
        timeout(Duration::from_secs(5), async {
            while smsc.stored().is_empty() {
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }
}

// ── untrusted bytes ───────────────────────────────────────────────────────────

/// Encodes a `submit_sm` with these bytes after it.
fn submit_followed_by(extra: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    submit("Hello").encode(7, OK, &mut bytes).unwrap();
    bytes.extend(extra);
    let len = u32::try_from(bytes.len()).unwrap();
    bytes[..4].copy_from_slice(&len.to_be_bytes());
    bytes
}

/// The request gets an error, and the session stays open.
#[tokio::test]
async fn invalid_body() {
    let server = start(|s| s).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;

    // A TLV that announces 2 bytes and has one.
    let bad_tlv = submit_followed_by(&[0x02, 0x04, 0x00, 0x02, 0x01]);
    // A `submit_sm` without a body.
    let mut cut = submit_followed_by(&[])[..16].to_vec();
    cut[..4].copy_from_slice(&16u32.to_be_bytes());

    for (bytes, status) in [
        (bad_tlv, CommandStatus::ESME_RINVOPTPARSTREAM),
        (cut.clone(), CommandStatus::ESME_RINVCMDLEN),
    ] {
        esme.0.write_all(&bytes).await.unwrap();
        assert_eq!(esme.recv().await, (submit_resp(""), 7, status));
        esme.check_alive().await;
    }

    // Before the bind, the connection closes.
    let mut esme = Esme::connect(&server).await;
    esme.0.write_all(&cut).await.unwrap();
    let status = CommandStatus::ESME_RINVCMDLEN;
    assert_eq!(esme.recv().await, (submit_resp(""), 7, status));
    esme.check_closed().await;
}

#[tokio::test]
async fn invalid_command_length_closes() {
    let server = start(|s| s).await;
    let mut bytes = submit_followed_by(&[]);
    bytes[..4].copy_from_slice(&15u32.to_be_bytes());
    let mut bound = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    let mut unbound = Esme::connect(&server).await;
    for esme in [&mut bound, &mut unbound] {
        esme.0.write_all(&bytes).await.unwrap();
        esme.check_closed().await;
    }
}

#[tokio::test]
async fn max_pdu_len() {
    let len = submit_followed_by(&[]).len();
    let server = start(|s| s.max_pdu_len(u32::try_from(len).unwrap())).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    esme.check(submit("Hello"), submit_resp("Hello"), OK).await;
    esme.check(submit("Hello!"), nack(), CommandStatus::ESME_RINVCMDLEN)
        .await;
    esme.check_alive().await;
}

// ── keepalive and end ─────────────────────────────────────────────────────────

#[tokio::test]
async fn keepalive() {
    let server = start(|s| {
        s.enquire_link_interval(Duration::from_millis(100))
            .request_timeout(Duration::from_millis(300))
    })
    .await;
    let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    for expected in 1..=3 {
        let (pdu, seq, _) = esme.recv().await;
        assert_eq!((pdu, seq), (enquire_link(), expected));
        esme.send(&Pdu::EnquireLinkResp(HeaderOnlyBody), seq).await;
    }
    // Without an answer, the server gives up.
    assert_eq!(esme.recv().await.0, enquire_link());
    esme.check_closed().await;
}

#[tokio::test]
async fn dropping_the_handle_stops_the_server() {
    let server = start(|s| s).await;
    let addr = server.addr();
    let mut bound = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    let mut unbound = Esme::connect(&server).await;
    drop(server);
    bound.check_closed().await;
    unbound.check_closed().await;
    assert!(TcpStream::connect(addr).await.is_err());
}
