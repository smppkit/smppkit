//! Server against a hand-driven ESME.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use smppkit::codec::{
    AlertNotification, BindBody, BindResp, BroadcastArea, BroadcastContentType, BroadcastSm,
    BroadcastSmResp, CancelBroadcastSm, CancelSm, CommandId, CommandStatus, DataSm, DataSmResp,
    DeliverSmResp, Destination, EncodeError, Header, HeaderOnlyBody, Pdu, QueryBroadcastSm,
    QueryBroadcastSmResp, QuerySm, QuerySmResp, ReplaceSm, SmppVersion, SubmitMulti,
    SubmitMultiResp, SubmitSm, SubmitSmResp, Tlv,
};
use smppkit::receipt::{DeliveryReceipt, MessageState};
use smppkit::server::{
    BindRequest, BindType, DeliverError, Handler, Limits, Server, ServerHandle, Session, WhenFull,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::{sleep, timeout};

const OK: CommandStatus = CommandStatus::ESME_ROK;

// ── handler ───────────────────────────────────────────────────────────────────

/// Accepts `esme` / `secret`. The text of a message says what to do with it.
#[derive(Clone)]
struct TestSmsc {
    limits: Limits,
    /// A `wait` message ends when it gets a permit.
    gate: Arc<Semaphore>,
    stored: Arc<Mutex<Vec<(SmppVersion, SubmitSm)>>>,
    congestion: Option<u8>,
}

impl TestSmsc {
    fn new() -> Self {
        Self {
            limits: Limits::new(),
            gate: Arc::new(Semaphore::new(0)),
            stored: Arc::default(),
            congestion: None,
        }
    }

    fn stored(&self) -> Vec<(SmppVersion, SubmitSm)> {
        self.stored.lock().unwrap().clone()
    }
}

impl Handler for TestSmsc {
    async fn bind(&self, request: &BindRequest) -> Result<Limits, CommandStatus> {
        match (request.system_id.as_str(), request.password.as_str()) {
            ("esme" | "other", "secret") => Ok(self.limits.clone()),
            ("slow", _) => {
                sleep(Duration::from_secs(60)).await;
                Ok(Limits::new())
            }
            ("bug", _) => Err(OK),
            ("esme", _) => Err(CommandStatus::ESME_RINVPASWD),
            ("refuse 5.0", _) => Err(CommandStatus::ESME_RPROHIBITED),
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
            "refuse 5.0" => Err(CommandStatus::ESME_RPROHIBITED),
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

    /// Refuses the numbers that start with 9.
    async fn submit_multi(
        &self,
        _: &Session,
        multi: SubmitMulti,
    ) -> Result<SubmitMultiResp, CommandStatus> {
        let refused = |d: &Destination| match d {
            Destination::Address { addr, .. } if addr.starts_with('9') => {
                d.refused(CommandStatus::ESME_RPROHIBITED)
            }
            _ => None,
        };
        match multi.short_message.as_slice() {
            b"refuse" => Err(CommandStatus::ESME_RINVNUMDESTS),
            _ => Ok(SubmitMultiResp {
                message_id: "m1".into(),
                unsuccessful: multi.destinations.iter().filter_map(refused).collect(),
                tlvs: vec![Tlv::congestion_state(1)],
            }),
        }
    }

    /// The `message_id` says what to answer.
    async fn query(&self, _: &Session, query: QuerySm) -> Result<QuerySmResp, CommandStatus> {
        let state = match query.message_id.as_str() {
            "refuse 5.0" => return Err(CommandStatus::ESME_RPROHIBITED),
            "scheduled" => MessageState::Scheduled,
            "skipped" => MessageState::Skipped,
            "delivered" => MessageState::Delivered,
            _ => return Err(CommandStatus::ESME_RINVMSGID),
        };
        Ok(QuerySmResp {
            final_date: "261231235959000+".into(),
            error_code: 3,
            ..QuerySmResp::new(query.message_id, &state)
        })
    }

    async fn cancel(&self, session: &Session, cancel: CancelSm) -> Result<(), CommandStatus> {
        assert_eq!(session.system_id(), "esme");
        match cancel.message_id.as_str() {
            "1" => Ok(()),
            "refuse 5.0" => Err(CommandStatus::ESME_RPROHIBITED),
            _ => Err(CommandStatus::ESME_RINVMSGID),
        }
    }

    async fn replace(&self, _: &Session, replace: ReplaceSm) -> Result<(), CommandStatus> {
        match (replace.message_id.as_str(), replace.content()) {
            ("1", b"new") => Ok(()),
            ("refuse 5.0", _) => Err(CommandStatus::ESME_RPROHIBITED),
            _ => Err(CommandStatus::ESME_RINVMSGID),
        }
    }

    async fn broadcast(&self, _: &Session, message: BroadcastSm) -> Result<String, CommandStatus> {
        match message.content() {
            b"refuse" => Err(CommandStatus::ESME_RBCASTFAIL),
            _ => Ok("b1".to_owned()),
        }
    }

    async fn query_broadcast(
        &self,
        _: &Session,
        query: QueryBroadcastSm,
    ) -> Result<QueryBroadcastSmResp, CommandStatus> {
        if query.message_id != "b1" {
            return Err(CommandStatus::ESME_RBCASTQUERYFAIL);
        }
        Ok(QueryBroadcastSmResp {
            message_id: query.message_id,
            tlvs: Tlv::message_state(&MessageState::Enroute)
                .into_iter()
                .collect(),
        })
    }

    async fn cancel_broadcast(
        &self,
        _: &Session,
        cancel: CancelBroadcastSm,
    ) -> Result<(), CommandStatus> {
        match cancel.message_id.as_str() {
            "b1" => Ok(()),
            _ => Err(CommandStatus::ESME_RBCASTCANCELFAIL),
        }
    }

    fn congestion_state(&self, _: &Session) -> Option<u8> {
        self.congestion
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
        tlvs: vec![],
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

/// With `silent_refusals`, the connection closes without a response.
#[tokio::test]
async fn silent_refusals() {
    let smsc = TestSmsc {
        limits: Limits::new().max_sessions(1),
        ..TestSmsc::new()
    };
    let server = start_with(smsc, |s| s.silent_refusals(true)).await;
    let mut esme = Esme::connect(&server).await;
    esme.send(&Pdu::BindReceiver(body("esme", "wrong", 0x34)), 1)
        .await;
    esme.check_closed().await;

    let _bound = Esme::bound(&server, Pdu::BindReceiver, 0x34).await;
    // The password is right: this one is told why.
    let mut esme = Esme::connect(&server).await;
    esme.check(
        Pdu::BindReceiver(body("esme", "secret", 0x34)),
        Pdu::BindReceiverResp(no_bind_resp()),
        CommandStatus::ESME_RALYBND,
    )
    .await;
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
        async fn bind(&self, request: &BindRequest) -> Result<Limits, CommandStatus> {
            assert_eq!(request.local_addr.ip().to_string(), "127.0.0.1");
            self.0.send(format!("{request:?}")).unwrap();
            Ok(Limits::new())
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

    let unknown = |id| Pdu::Unknown {
        header: Header {
            command_length: 16,
            command_id: CommandId::Other(id),
            command_status: OK,
            sequence_number: 7,
        },
        body: vec![],
    };
    let request = unknown(0x0000_0999);
    esme.check(request, nack(), CommandStatus::ESME_RINVCMDID)
        .await;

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

// ── limits ────────────────────────────────────────────────────────────────────

/// The window of the server is 5.
async fn start_limited(limits: Limits) -> ServerHandle {
    let smsc = TestSmsc {
        limits,
        ..TestSmsc::new()
    };
    start_with(smsc, |s| s.window(5)).await
}

#[tokio::test]
async fn max_sessions() {
    let server = start_limited(Limits::new().max_sessions(2)).await;
    let mut first = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    let _second = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;

    let mut third = Esme::connect(&server).await;
    let bind = Pdu::BindTransceiver(body("esme", "secret", 0x34));
    let refused = Pdu::BindTransceiverResp(no_bind_resp());
    third
        .check(bind.clone(), refused, CommandStatus::ESME_RALYBND)
        .await;
    third.check_closed().await;
    // Another type of bind has its own limit.
    Esme::bound(&server, Pdu::BindReceiver, 0x34).await;

    // Another account has its own limit.
    let mut other = Esme::connect(&server).await;
    let other_bind = Pdu::BindTransceiver(body("other", "secret", 0x34));
    other.send(&other_bind, 1).await;
    assert_eq!(other.recv().await.2, OK);

    // The place is free as soon as the ESME gets `unbind_resp`.
    for _ in 0..20 {
        let unbind_resp = Pdu::UnbindResp(HeaderOnlyBody);
        first
            .check(Pdu::Unbind(HeaderOnlyBody), unbind_resp, OK)
            .await;
        first = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    }

    // Also after a disconnection, once the server sees it.
    drop(first);
    timeout(Duration::from_secs(5), async {
        loop {
            let mut esme = Esme::connect(&server).await;
            esme.send(&bind, 1).await;
            if esme.recv().await.2 == OK {
                break;
            }
        }
    })
    .await
    .unwrap();
}

/// The newcomer is accepted. The oldest session gets its answers, then `unbind`.
#[tokio::test]
async fn close_the_oldest_session() {
    let limits = Limits::new()
        .max_sessions(1)
        .when_full(WhenFull::CloseOldest);
    let smsc = TestSmsc {
        limits,
        ..TestSmsc::new()
    };
    let server = Arc::new(start_with(smsc.clone(), |s| s).await);
    let mut tx = Esme::bound(&server, Pdu::BindTransmitter, 0x34).await;
    let mut old = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    old.send(&submit("wait"), 2).await;
    old.check_alive().await;

    let mut new = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    new.check_alive().await;
    // Messages already go to the new one, and the old one still waits.
    let delivery = deliver(&server, sm("Hello"));
    assert_eq!(new.accept().await, "Hello");
    delivery.await.unwrap().unwrap();
    old.check_alive().await;

    smsc.gate.add_permits(1);
    assert_eq!(old.recv().await, (submit_resp("waited"), 2, OK));
    let (request, seq, _) = old.recv().await;
    assert_eq!(request, Pdu::Unbind(HeaderOnlyBody));
    old.send(&Pdu::UnbindResp(HeaderOnlyBody), seq).await;
    old.check_closed().await;
    new.check_alive().await;
    tx.check_alive().await;
}

/// An old session that does not answer `unbind`, for example because its
/// connection is dead, is closed anyway.
#[tokio::test]
async fn close_an_oldest_session_that_does_not_answer() {
    let limits = Limits::new()
        .max_sessions(1)
        .when_full(WhenFull::CloseOldest);
    let smsc = TestSmsc {
        limits,
        ..TestSmsc::new()
    };
    let server = start_with(smsc, |s| s.request_timeout(Duration::from_millis(100))).await;
    let mut old = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    let mut new = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    assert_eq!(old.recv().await.0, Pdu::Unbind(HeaderOnlyBody));
    old.check_closed().await;
    new.check_alive().await;
}

/// The application can count with anything it knows of the bind. Here, one session
/// for each version, on the port of the server.
#[tokio::test]
async fn count_by_several_values() {
    struct ByVersion;
    impl Handler for ByVersion {
        async fn bind(&self, request: &BindRequest) -> Result<Limits, CommandStatus> {
            assert!(request.peer_addr.ip().is_loopback());
            let key = (request.local_addr.port(), request.version, "my own data");
            Ok(Limits::new().max_sessions(1).count_by(key))
        }
        async fn submit(&self, session: &Session, _: SubmitSm) -> Result<String, CommandStatus> {
            Ok(session.id().to_string())
        }
    }
    let server = Server::new(ByVersion).start("127.0.0.1:0").await.unwrap();
    let mut bound = Vec::new();
    for (version, status) in [
        (0x34, OK),
        (0x33, OK),
        (0x34, CommandStatus::ESME_RALYBND),
        (0x33, CommandStatus::ESME_RALYBND),
    ] {
        let mut esme = Esme::connect(&server).await;
        let bind = Pdu::BindTransceiver(body("esme", "secret", version));
        esme.send(&bind, 1).await;
        assert_eq!(esme.recv().await.2, status);
        bound.push(esme);
    }
}

/// The window of the account replaces the one of the server.
#[tokio::test]
async fn account_window() {
    for (limits, window) in [(Limits::new(), 5), (Limits::new().window(2), 2)] {
        let server = start_limited(limits).await;
        let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
        for seq in 0..window {
            esme.send(&submit("wait"), 100 + seq).await;
        }
        let throttled = CommandStatus::ESME_RTHROTTLED;
        esme.check(submit("Hi"), submit_resp(""), throttled).await;
    }
}

/// The rate is shared by the sessions of the account.
#[tokio::test]
async fn messages_per_second() {
    let server = start_limited(Limits::new().messages_per_second(2)).await;
    let mut a = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    let mut b = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    a.check(submit("Hi"), submit_resp("Hi"), OK).await;
    b.check(data("Hi"), data_resp("Hi"), OK).await;
    let throttled = CommandStatus::ESME_RTHROTTLED;
    a.check(submit("Hi"), submit_resp(""), throttled).await;
    b.check(data("Hi"), data_resp(""), throttled).await;
    a.check_alive().await;

    sleep(Duration::from_millis(600)).await;
    a.check(submit("Hi"), submit_resp("Hi"), OK).await;
}

#[tokio::test]
async fn max_connections() {
    let server = start(|s| s.max_connections(2)).await;
    let mut bound = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    let idle = Esme::connect(&server).await;
    let mut refused = Esme::connect(&server).await;
    refused.check_closed().await;
    bound.check_alive().await;

    drop(idle);
    sleep(Duration::from_millis(100)).await;
    Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
}

// ── deliver ───────────────────────────────────────────────────────────────────

fn sm(text: &str) -> SubmitSm {
    SubmitSm::new("33600000000", "12345", text)
}

fn deliver_resp() -> Pdu {
    Pdu::DeliverSmResp(DeliverSmResp {
        message_id: String::new(),
        tlvs: vec![],
    })
}

/// Starts to deliver, without waiting for the result.
fn deliver(
    server: &Arc<ServerHandle>,
    message: SubmitSm,
) -> tokio::task::JoinHandle<Result<(), DeliverError>> {
    let server = Arc::clone(server);
    tokio::spawn(async move { server.deliver("esme", message).await })
}

impl Esme {
    /// Takes the next `deliver_sm` and accepts it. Returns its text.
    async fn accept(&mut self) -> String {
        let (Pdu::DeliverSm(message), seq, OK) = self.recv().await else {
            panic!("not a deliver_sm");
        };
        self.send(&deliver_resp(), seq).await;
        String::from_utf8(message.short_message).unwrap()
    }

    /// Checks that nothing arrives before the response to an `enquire_link`.
    async fn check_nothing_received(&mut self) {
        self.check_alive().await;
    }
}

/// The result of a delivery is what the ESME answers.
#[tokio::test]
async fn deliver_results() {
    let server = Arc::new(start(|s| s.request_timeout(Duration::from_millis(300))).await);
    let mut esme = Esme::bound(&server, Pdu::BindReceiver, 0x34).await;
    esme.check_alive().await;
    let full = CommandStatus::ESME_RMSGQFUL;
    for (response, status, result) in [
        (Some(deliver_resp()), OK, Ok(())),
        (
            Some(deliver_resp()),
            full,
            Err(DeliverError::Rejected(full)),
        ),
        (Some(nack()), full, Err(DeliverError::Rejected(full))),
        (
            Some(data_resp("")),
            OK,
            Err(DeliverError::UnexpectedResponse),
        ),
        (None, OK, Err(DeliverError::Timeout)),
    ] {
        let delivery = deliver(&server, sm("Hello"));
        let (request, seq, _) = esme.recv().await;
        assert_eq!(request, Pdu::DeliverSm(sm("Hello")));
        if let Some(response) = response {
            let mut buf = Vec::new();
            response.encode(seq, status, &mut buf).unwrap();
            esme.0.write_all(&buf).await.unwrap();
        }
        assert_eq!(delivery.await.unwrap(), result);
    }

    let mut too_long = sm("Hello");
    too_long.source_addr = "1".repeat(21);
    assert!(matches!(
        deliver(&server, too_long).await.unwrap(),
        Err(DeliverError::Encode(EncodeError::FieldTooLong { .. }))
    ));

    let delivery = deliver(&server, sm("Hello"));
    esme.recv().await;
    drop(esme);
    assert_eq!(delivery.await.unwrap(), Err(DeliverError::Closed));
}

/// Only an RX or TRX session of the right account gets the message.
#[tokio::test]
async fn deliver_goes_to_the_right_session() {
    let server = Arc::new(start(|s| s).await);
    let no_receiver = Err(DeliverError::NoReceiver);
    assert_eq!(server.deliver("esme", sm("1")).await, no_receiver);

    let mut tx = Esme::bound(&server, Pdu::BindTransmitter, 0x34).await;
    let mut other = Esme::connect(&server).await;
    let bind = Pdu::BindTransceiver(body("other", "secret", 0x34));
    other.send(&bind, 1).await;
    assert_eq!(other.recv().await.2, OK);
    tx.check_alive().await;
    other.check_alive().await;
    assert_eq!(server.deliver("esme", sm("2")).await, no_receiver);

    let mut rx = Esme::bound(&server, Pdu::BindReceiver, 0x34).await;
    rx.check_alive().await;
    let delivery = deliver(&server, sm("3"));
    assert_eq!(rx.accept().await, "3");
    assert_eq!(delivery.await.unwrap(), Ok(()));
    tx.check_nothing_received().await;
    other.check_nothing_received().await;

    // Once unbound, the session is forgotten.
    let unbind_resp = Pdu::UnbindResp(HeaderOnlyBody);
    rx.check(Pdu::Unbind(HeaderOnlyBody), unbind_resp, OK).await;
    rx.check_closed().await;
    assert_eq!(server.deliver("esme", sm("4")).await, no_receiver);
}

/// Several sessions take turns. One with a full window is skipped.
#[tokio::test]
async fn deliver_in_turn() {
    let server = Arc::new(start(|s| s.window(1)).await);
    let mut a = Esme::bound(&server, Pdu::BindReceiver, 0x34).await;
    a.check_alive().await;
    let mut b = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    b.check_alive().await;
    for _ in 0..2 {
        for esme in [&mut a, &mut b] {
            let delivery = deliver(&server, sm("turn"));
            esme.accept().await;
            delivery.await.unwrap().unwrap();
        }
    }

    // `a` does not answer: `b` takes all the others.
    let blocked = deliver(&server, sm("blocked"));
    let (_, seq, _) = a.recv().await;
    for _ in 0..3 {
        let delivery = deliver(&server, sm("free"));
        assert_eq!(b.accept().await, "free");
        delivery.await.unwrap().unwrap();
    }
    a.send(&deliver_resp(), seq).await;
    blocked.await.unwrap().unwrap();
}

/// The window limits what the ESME gets at once. The rest waits, nothing is lost.
#[tokio::test]
async fn deliver_window() {
    let server = Arc::new(start(|s| s.window(2)).await);
    let mut esme = Esme::bound(&server, Pdu::BindReceiver, 0x34).await;
    esme.check_alive().await;
    let deliveries: Vec<_> = (0..5).map(|_| deliver(&server, sm("Hi"))).collect();
    let (_, first, _) = esme.recv().await;
    let (_, second, _) = esme.recv().await;
    esme.check_nothing_received().await;
    esme.send(&deliver_resp(), first).await;
    esme.accept().await;
    esme.send(&deliver_resp(), second).await;
    esme.accept().await;
    esme.accept().await;
    for delivery in deliveries {
        delivery.await.unwrap().unwrap();
    }
}

/// The TLVs of a receipt are left out in 3.3, others are refused, and so is
/// `data_sm`.
#[tokio::test]
async fn deliver_smpp_33() {
    let server = Arc::new(start(|s| s).await);
    let receipt = DeliveryReceipt::new("42", MessageState::Delivered);
    let message = SubmitSm::new("12345", "33600000000", "Hello");
    for (version, tlvs) in [(0x34, 2), (0x33, 0)] {
        let mut esme = Esme::bound(&server, Pdu::BindReceiver, version).await;
        esme.check_alive().await;
        let delivery = deliver(&server, receipt.to_deliver_sm(&message));
        let (Pdu::DeliverSm(received), seq, _) = esme.recv().await else {
            panic!("not a deliver_sm");
        };
        assert_eq!(received.tlvs.len(), tlvs);
        assert_eq!(received.delivery_receipt(), Some(receipt.clone()));
        esme.send(&deliver_resp(), seq).await;
        delivery.await.unwrap().unwrap();

        let mut other = sm("Hello");
        other.tlvs.push(Tlv {
            tag: 0x0204,
            value: vec![0, 1],
        });
        let data = DataSm::new("33600000000", "12345", "Hello");
        if version == 0x33 {
            assert_eq!(
                server.deliver("esme", other).await,
                Err(DeliverError::TlvNotSupported { tag: 0x0204 })
            );
            assert_eq!(
                server.deliver_data("esme", data).await,
                Err(DeliverError::NoReceiver)
            );
        } else {
            let (result, ()) = tokio::join!(server.deliver_data("esme", data.clone()), async {
                let (request, seq, _) = esme.recv().await;
                assert_eq!(request, Pdu::DataSm(data.clone()));
                esme.send(&data_resp(""), seq).await;
            });
            assert_eq!(result, Ok(()));
        }
        drop(esme);
        while server.deliver("esme", sm("gone?")).await != Err(DeliverError::NoReceiver) {}
    }
}

/// What waits for an account goes out after its bind, through `Handler::bound`.
#[tokio::test]
async fn bound_sends_what_waits() {
    struct Store(Mutex<Vec<&'static str>>);
    impl Handler for Store {
        async fn bind(&self, _: &BindRequest) -> Result<Limits, CommandStatus> {
            Ok(Limits::new())
        }
        async fn submit(&self, _: &Session, _: SubmitSm) -> Result<String, CommandStatus> {
            unreachable!()
        }
        async fn bound(&self, session: &Session) {
            if !session.bind_type().can_deliver() {
                assert_eq!(
                    session.deliver(sm("no")).await,
                    Err(DeliverError::NoReceiver)
                );
                return;
            }
            let waiting = std::mem::take(&mut *self.0.lock().unwrap());
            for text in waiting {
                session.deliver(sm(text)).await.unwrap();
            }
        }
    }
    let store = Store(Mutex::new(vec!["1", "2", "3"]));
    let server = Server::new(store).start("127.0.0.1:0").await.unwrap();
    let mut tx = Esme::bound(&server, Pdu::BindTransmitter, 0x34).await;
    tx.check_nothing_received().await;
    // `bound` checks that the bind response comes first.
    let mut rx = Esme::bound(&server, Pdu::BindReceiver, 0x34).await;
    for expected in ["1", "2", "3"] {
        assert_eq!(rx.accept().await, expected);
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

// ── shutdown ──────────────────────────────────────────────────────────────────

const LONG: Duration = Duration::from_secs(20);

fn shutdown(server: &Arc<ServerHandle>, limit: Duration) -> tokio::task::JoinHandle<usize> {
    let server = Arc::clone(server);
    tokio::spawn(async move { server.shutdown(limit).await })
}

/// Messages in progress end in both directions, then comes `unbind`.
#[tokio::test]
async fn clean_shutdown() {
    let smsc = TestSmsc::new();
    let server = Arc::new(start_with(smsc.clone(), |s| s).await);
    let addr = server.addr();
    let mut unbound = Esme::connect(&server).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    esme.send(&submit("wait"), 2).await;
    esme.check_alive().await;
    let delivery = deliver(&server, sm("Hello"));
    let (_, deliver_seq, _) = esme.recv().await;

    let stopping = shutdown(&server, LONG);
    unbound.check_closed().await;
    assert!(TcpStream::connect(addr).await.is_err());
    // Nothing new, but the session still works.
    esme.check(
        submit("Hi"),
        submit_resp(""),
        CommandStatus::ESME_RTHROTTLED,
    )
    .await;
    assert_eq!(
        server.deliver("esme", sm("late")).await,
        Err(DeliverError::NoReceiver)
    );
    esme.check_alive().await;

    smsc.gate.add_permits(1);
    assert_eq!(esme.recv().await, (submit_resp("waited"), 2, OK));
    // The `deliver_sm` still waits for its response.
    esme.check_alive().await;
    assert!(!stopping.is_finished());
    esme.send(&deliver_resp(), deliver_seq).await;
    delivery.await.unwrap().unwrap();

    let (request, seq, _) = esme.recv().await;
    assert_eq!(request, Pdu::Unbind(HeaderOnlyBody));
    esme.send(&Pdu::UnbindResp(HeaderOnlyBody), seq).await;
    esme.check_closed().await;
    assert_eq!(stopping.await.unwrap(), 0);
    // Already stopped: returns at once.
    assert_eq!(server.shutdown(LONG).await, 0);
}

/// An ESME that does not answer is cut at the limit.
#[tokio::test]
async fn shutdown_limit() {
    let server = Arc::new(start(|s| s).await);
    let mut polite = Esme::bound(&server, Pdu::BindReceiver, 0x34).await;
    let mut silent = Esme::bound(&server, Pdu::BindReceiver, 0x34).await;
    let stopping = shutdown(&server, Duration::from_millis(300));
    for esme in [&mut polite, &mut silent] {
        assert_eq!(esme.recv().await.0, Pdu::Unbind(HeaderOnlyBody));
    }
    polite.send(&Pdu::UnbindResp(HeaderOnlyBody), 1).await;
    polite.check_closed().await;
    silent.check_alive().await;
    // The first limit counts.
    assert_eq!(server.shutdown(LONG).await, 1);
    assert_eq!(stopping.await.unwrap(), 1);
    silent.check_closed().await;
}

/// The server stops even if nobody waits for the end.
#[tokio::test]
async fn shutdown_goes_on_without_its_future() {
    let server = start(|s| s).await;
    let mut esme = Esme::bound(&server, Pdu::BindReceiver, 0x34).await;
    let _ = timeout(Duration::from_millis(1), server.shutdown(LONG)).await;
    assert_eq!(esme.recv().await.0, Pdu::Unbind(HeaderOnlyBody));
    drop(esme);
    assert_eq!(server.shutdown(LONG).await, 0);
}

/// The ESME sends its own `unbind` before it reads the one of the server.
#[tokio::test]
async fn both_ends_unbind() {
    let server = Arc::new(start(|s| s).await);
    let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
    esme.check_alive().await;
    let stopping = shutdown(&server, LONG);
    assert_eq!(esme.recv().await.0, Pdu::Unbind(HeaderOnlyBody));
    let unbind_resp = Pdu::UnbindResp(HeaderOnlyBody);
    esme.check(Pdu::Unbind(HeaderOnlyBody), unbind_resp, OK)
        .await;
    esme.check_closed().await;
    assert_eq!(stopping.await.unwrap(), 0);
}

// ── submit_multi ──────────────────────────────────────────────────────────────

fn submit_multi(text: &str, numbers: &[&str]) -> Pdu {
    let message = SubmitSm::new("12345", "", text);
    Pdu::SubmitMulti(SubmitMulti::from_message(message, numbers.iter().copied()))
}

fn no_multi_resp() -> Pdu {
    Pdu::SubmitMultiResp(SubmitMultiResp::default())
}

/// The statuses and the TLVs of SMPP 5.0 only go to a 5.0 ESME.
#[tokio::test]
async fn submit_multi_requests() {
    let server = start(|s| s).await;
    let fail = CommandStatus::ESME_RSUBMITFAIL;
    let prohibited = CommandStatus::ESME_RPROHIBITED;
    for (version, status, tlvs) in [
        (0x33, fail, vec![]),
        (0x34, fail, vec![]),
        (0x50, prohibited, vec![Tlv::congestion_state(1)]),
    ] {
        let mut esme = Esme::bound(&server, Pdu::BindTransmitter, version).await;
        let nine = Destination::Address {
            ton: 0,
            npi: 0,
            addr: "9".into(),
        };
        let resp = Pdu::SubmitMultiResp(SubmitMultiResp {
            message_id: "m1".into(),
            unsuccessful: nine.refused(status).into_iter().collect(),
            tlvs,
        });
        esme.check(submit_multi("hi", &["1", "9"]), resp, OK).await;
        let refused = CommandStatus::ESME_RINVNUMDESTS;
        esme.check(submit_multi("refuse", &["1"]), no_multi_resp(), refused)
            .await;
    }
    let mut esme = Esme::bound(&server, Pdu::BindReceiver, 0x34).await;
    let refused = CommandStatus::ESME_RINVBNDSTS;
    esme.check(submit_multi("hi", &["1"]), no_multi_resp(), refused)
        .await;
}

/// The longest response that fits in the default `max_pdu_len`, as documented.
#[tokio::test]
async fn long_submit_multi_response() {
    let server = start(|s| s).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransmitter, 0x34).await;
    let number = "9".repeat(20);
    esme.send(&submit_multi("hi", &vec![&*number; 148]), 1)
        .await;
    let (Pdu::SubmitMultiResp(resp), _, OK) = esme.recv().await else {
        panic!("refused");
    };
    assert_eq!(resp.unsuccessful.len(), 148);
    let number = "9".repeat(11);
    let request = submit_multi("hi", &vec![&*number; 254]);
    esme.check(request, no_multi_resp(), CommandStatus::ESME_RSYSERR)
        .await;
    esme.check_alive().await;
}

#[tokio::test]
async fn submit_multi_counts_each_destination() {
    let server = start_limited(Limits::new().messages_per_second(2)).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransmitter, 0x34).await;
    let resp = Pdu::SubmitMultiResp(SubmitMultiResp {
        message_id: "m1".into(),
        ..Default::default()
    });
    let request = submit_multi("hi", &["1", "2", "3"]);
    esme.check(request.clone(), resp, OK).await;
    // One message too many: 600 ms are enough for one, but not for two.
    sleep(Duration::from_millis(600)).await;
    let throttled = CommandStatus::ESME_RTHROTTLED;
    esme.check(request, no_multi_resp(), throttled).await;
    esme.check(submit("Hi"), submit_resp(""), throttled).await;
}

// ── query, cancel, replace ────────────────────────────────────────────────────

fn query(message_id: &str) -> Pdu {
    Pdu::QuerySm(QuerySm {
        message_id: message_id.into(),
        ..Default::default()
    })
}

fn query_resp(message_id: &str, state: &MessageState) -> Pdu {
    Pdu::QuerySmResp(QuerySmResp {
        final_date: "261231235959000+".into(),
        error_code: 3,
        ..QuerySmResp::new(message_id, state)
    })
}

fn no_query_resp() -> Pdu {
    Pdu::QuerySmResp(QuerySmResp::default())
}

fn cancel(message_id: &str) -> Pdu {
    Pdu::CancelSm(CancelSm {
        message_id: message_id.into(),
        ..Default::default()
    })
}

fn cancel_resp() -> Pdu {
    Pdu::CancelSmResp(HeaderOnlyBody)
}

fn replace(message_id: &str) -> Pdu {
    Pdu::ReplaceSm(ReplaceSm {
        message_id: message_id.into(),
        short_message: b"new".to_vec(),
        ..Default::default()
    })
}

fn replace_resp() -> Pdu {
    Pdu::ReplaceSmResp(HeaderOnlyBody)
}

#[tokio::test]
async fn message_requests() {
    let server = start(|s| s).await;
    let unknown = CommandStatus::ESME_RINVMSGID;
    let delivered = query_resp("delivered", &MessageState::Delivered);
    // They exist in every version.
    for version in [0x33, 0x34, 0x50] {
        let mut esme = Esme::bound(&server, Pdu::BindTransmitter, version).await;
        for (request, response, status) in [
            (query("delivered"), delivered.clone(), OK),
            (query("9"), no_query_resp(), unknown),
            (cancel("1"), cancel_resp(), OK),
            (cancel("9"), cancel_resp(), unknown),
            (replace("1"), replace_resp(), OK),
            (replace("9"), replace_resp(), unknown),
        ] {
            esme.check(request, response, status).await;
        }
    }

    let mut esme = Esme::bound(&server, Pdu::BindReceiver, 0x34).await;
    let refused = CommandStatus::ESME_RINVBNDSTS;
    for (request, response) in [
        (query("delivered"), no_query_resp()),
        (cancel("1"), cancel_resp()),
        (replace("1"), replace_resp()),
    ] {
        esme.check(request, response, refused).await;
    }
}

/// The states and the errors of SMPP 5.0 only go to a 5.0 ESME.
#[tokio::test]
async fn message_requests_before_50() {
    use MessageState::{Enroute, Rejected, Scheduled, Skipped};
    let server = start(|s| s).await;
    let prohibited = CommandStatus::ESME_RPROHIBITED;
    for (version, scheduled, skipped, statuses) in [
        (0x50, Scheduled, Skipped, [prohibited; 3]),
        (
            0x34,
            Enroute,
            Rejected,
            [
                CommandStatus::ESME_RQUERYFAIL,
                CommandStatus::ESME_RCANCELFAIL,
                CommandStatus::ESME_RREPLACEFAIL,
            ],
        ),
    ] {
        let mut esme = Esme::bound(&server, Pdu::BindTransceiver, version).await;
        for (id, state) in [("scheduled", scheduled), ("skipped", skipped)] {
            esme.check(query(id), query_resp(id, &state), OK).await;
        }
        let id = "refuse 5.0";
        for ((request, response), status) in [
            (query(id), no_query_resp()),
            (cancel(id), cancel_resp()),
            (replace(id), replace_resp()),
        ]
        .into_iter()
        .zip(statuses)
        {
            esme.check(request, response, status).await;
        }
    }
}

// ── SMPP 5.0 ──────────────────────────────────────────────────────────────────

fn broadcast(text: &str) -> Pdu {
    let area = BroadcastArea::name("Paris");
    Pdu::BroadcastSm(BroadcastSm::new(
        "12345",
        area,
        BroadcastContentType::INDEX,
        text,
    ))
}

fn broadcast_resp(message_id: &str, tlvs: Vec<Tlv>) -> Pdu {
    Pdu::BroadcastSmResp(BroadcastSmResp {
        message_id: message_id.into(),
        tlvs,
    })
}

fn query_broadcast(message_id: &str) -> Pdu {
    Pdu::QueryBroadcastSm(QueryBroadcastSm {
        message_id: message_id.into(),
        ..Default::default()
    })
}

fn query_broadcast_resp(message_id: &str, tlvs: Vec<Tlv>) -> Pdu {
    Pdu::QueryBroadcastSmResp(QueryBroadcastSmResp {
        message_id: message_id.into(),
        tlvs,
    })
}

fn cancel_broadcast(message_id: &str) -> Pdu {
    Pdu::CancelBroadcastSm(CancelBroadcastSm {
        message_id: message_id.into(),
        ..Default::default()
    })
}

fn cancel_broadcast_resp() -> Pdu {
    Pdu::CancelBroadcastSmResp(HeaderOnlyBody)
}

/// The server answers with the version of the ESME, never above.
#[tokio::test]
async fn announced_version() {
    let server = start(|s| s).await;
    for (esme_version, announced) in [(0x34, 0x34), (0x4F, 0x34), (0x50, 0x50), (0x51, 0x50)] {
        let mut esme = Esme::connect(&server).await;
        esme.send(&Pdu::BindReceiver(body("esme", "secret", esme_version)), 1)
            .await;
        let (Pdu::BindReceiverResp(resp), ..) = esme.recv().await else {
            panic!("not a bind response");
        };
        assert_eq!(resp.tlvs.len(), 1);
        assert_eq!(resp.tlvs[0].value, [announced], "{esme_version:#x}");
    }
}

#[tokio::test]
async fn broadcast_requests() {
    let server = start(|s| s).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x50).await;
    let state = Tlv::message_state(&MessageState::Enroute).unwrap();
    for (request, response, status) in [
        (broadcast("hi"), broadcast_resp("b1", vec![]), OK),
        (
            broadcast("refuse"),
            broadcast_resp("", vec![]),
            CommandStatus::ESME_RBCASTFAIL,
        ),
        (
            query_broadcast("b1"),
            query_broadcast_resp("b1", vec![state]),
            OK,
        ),
        (
            query_broadcast("b2"),
            query_broadcast_resp("", vec![]),
            CommandStatus::ESME_RBCASTQUERYFAIL,
        ),
        (cancel_broadcast("b1"), cancel_broadcast_resp(), OK),
        (
            cancel_broadcast("b2"),
            cancel_broadcast_resp(),
            CommandStatus::ESME_RBCASTCANCELFAIL,
        ),
    ] {
        esme.check(request, response, status).await;
    }

    // Not on a receiver session.
    let mut esme = Esme::bound(&server, Pdu::BindReceiver, 0x50).await;
    let refused = CommandStatus::ESME_RINVBNDSTS;
    esme.check(broadcast("hi"), broadcast_resp("", vec![]), refused)
        .await;
}

/// Before 5.0, the broadcast requests are unknown commands, even with an invalid
/// body.
#[tokio::test]
async fn no_broadcast_before_50() {
    let server = start(|s| s).await;
    for (version, bind) in [
        (0x33, Pdu::BindTransmitter as fn(BindBody) -> Pdu),
        (0x34, Pdu::BindTransceiver),
        (0x34, Pdu::BindReceiver),
    ] {
        let mut esme = Esme::bound(&server, bind, version).await;
        for request in [
            broadcast("hi"),
            query_broadcast("b1"),
            cancel_broadcast("b1"),
        ] {
            esme.check(request, nack(), CommandStatus::ESME_RINVCMDID)
                .await;
        }
        let mut invalid = Vec::new();
        broadcast("hi").encode(8, OK, &mut invalid).unwrap();
        invalid.truncate(20);
        invalid[3] = 20;
        esme.0.write_all(&invalid).await.unwrap();
        assert_eq!(
            esme.recv().await,
            (nack(), 8, CommandStatus::ESME_RINVCMDID)
        );
    }
}

/// An application that only handles messages.
#[tokio::test]
async fn other_requests_are_refused_by_default() {
    struct Minimal;
    impl Handler for Minimal {
        async fn bind(&self, _: &BindRequest) -> Result<Limits, CommandStatus> {
            Ok(Limits::new())
        }
        async fn submit(&self, _: &Session, _: SubmitSm) -> Result<String, CommandStatus> {
            Ok("1".to_owned())
        }
    }
    let server = Server::new(Minimal).start("127.0.0.1:0").await.unwrap();
    let mut esme = Esme::bound(&server, Pdu::BindTransmitter, 0x50).await;
    let unknown = CommandStatus::ESME_RINVCMDID;
    for (request, response) in [
        (submit_multi("hi", &["1"]), no_multi_resp()),
        (query("1"), no_query_resp()),
        (cancel("1"), cancel_resp()),
        (replace("1"), replace_resp()),
        (broadcast("hi"), broadcast_resp("", vec![])),
        (query_broadcast("b1"), query_broadcast_resp("", vec![])),
        (cancel_broadcast("b1"), cancel_broadcast_resp()),
    ] {
        esme.check(request, response, unknown).await;
    }
    esme.check(submit("Hi"), submit_resp("1"), OK).await;
}

/// `congestion_state` is for 5.0 sessions only, on accepted and refused messages.
#[tokio::test]
async fn congestion_state_in_the_responses() {
    for (given, sent) in [(0, 0), (100, 100), (101, 100)] {
        let smsc = TestSmsc {
            congestion: Some(given),
            ..TestSmsc::new()
        };
        let server = start_with(smsc, |s| s).await;
        let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x50).await;
        let tlvs = || vec![Tlv::congestion_state(sent)];
        let resp = |message_id: &str| {
            Pdu::SubmitSmResp(SubmitSmResp {
                message_id: message_id.into(),
                tlvs: tlvs(),
            })
        };
        esme.check(submit("Hi"), resp("Hi"), OK).await;
        let refused = CommandStatus::ESME_RINVDSTADR;
        esme.check(submit("refuse"), resp(""), refused).await;
        esme.check(broadcast("hi"), broadcast_resp("b1", tlvs()), OK)
            .await;
        // No optional parameter in this one.
        esme.check(cancel_broadcast("b1"), cancel_broadcast_resp(), OK)
            .await;

        let mut esme = Esme::bound(&server, Pdu::BindTransceiver, 0x34).await;
        esme.check(submit("Hi"), submit_resp("Hi"), OK).await;
    }
}

/// A 3.4 ESME would not know a status of SMPP 5.0.
#[tokio::test]
async fn statuses_of_50() {
    let server = start(|s| s).await;
    let prohibited = CommandStatus::ESME_RPROHIBITED;
    for (version, bind_status, submit_status) in [
        (0x50, prohibited, prohibited),
        (
            0x34,
            CommandStatus::ESME_RBINDFAIL,
            CommandStatus::ESME_RSUBMITFAIL,
        ),
    ] {
        let mut esme = Esme::connect(&server).await;
        let bind = Pdu::BindTransmitter(body("refuse 5.0", "", version));
        let response = Pdu::BindTransmitterResp(no_bind_resp());
        esme.check(bind, response, bind_status).await;

        let mut esme = Esme::bound(&server, Pdu::BindTransmitter, version).await;
        esme.check(submit("refuse 5.0"), submit_resp(""), submit_status)
            .await;
    }
}

/// Only a new message counts.
#[tokio::test]
async fn queries_do_not_count_in_the_rate() {
    let smsc = TestSmsc {
        limits: Limits::new().messages_per_second(1),
        ..TestSmsc::new()
    };
    let server = start_with(smsc, |s| s).await;
    let mut esme = Esme::bound(&server, Pdu::BindTransmitter, 0x50).await;
    for _ in 0..3 {
        esme.check(cancel_broadcast("b1"), cancel_broadcast_resp(), OK)
            .await;
        let delivered = query_resp("delivered", &MessageState::Delivered);
        esme.check(query("delivered"), delivered, OK).await;
        esme.check(cancel("1"), cancel_resp(), OK).await;
        esme.check(replace("1"), replace_resp(), OK).await;
    }
    esme.check(broadcast("hi"), broadcast_resp("b1", vec![]), OK)
        .await;
    let throttled = CommandStatus::ESME_RTHROTTLED;
    esme.check(broadcast("hi"), broadcast_resp("", vec![]), throttled)
        .await;
}

/// The TLVs of SMPP 5.0 only go to a 5.0 ESME, in both types of messages.
#[tokio::test]
async fn tlvs_of_50_are_not_delivered_to_34() {
    let server = start(|s| s).await;
    let tag = Tlv::BILLING_IDENTIFICATION;
    let sm = SubmitSm::new("1", "2", "hi").tlv(tag, "x");
    let mut data = DataSm::new("1", "2", "hi");
    data.tlvs.push(Tlv {
        tag,
        value: b"x".to_vec(),
    });

    let _old = Esme::bound(&server, Pdu::BindReceiver, 0x34).await;
    for result in [
        server.deliver("esme", sm.clone()).await,
        server.deliver_data("esme", data).await,
    ] {
        let Err(error @ DeliverError::TlvNotSupported { tag: refused }) = result else {
            panic!("{result:?}");
        };
        assert_eq!(refused, tag);
        assert!(error.to_string().contains("SMPP 5.0"), "{error}");
    }

    let server = start(|s| s).await;
    let mut new = Esme::bound(&server, Pdu::BindReceiver, 0x50).await;
    let (result, ()) = tokio::join!(server.deliver("esme", sm.clone()), async {
        let (pdu, seq, _) = new.recv().await;
        assert_eq!(pdu, Pdu::DeliverSm(sm.clone()));
        new.send(&Pdu::DeliverSmResp(DeliverSmResp::default()), seq)
            .await;
    });
    result.unwrap();
}
