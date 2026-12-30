//! Client against a hand-driven SMSC, for what `MockSmsc` never does.

use std::sync::Arc;
use std::time::Duration;

use smppkit::client::{Client, ClientError, ConnectionState, Session};
use smppkit::codec::{
    AlertNotification, BindBody, BindResp, CancelSm, CommandId, CommandStatus, DataCoding, DataSm,
    DataSmResp, DecodeError, EncodeError, EsmClass, HEADER_LEN, Header, HeaderOnlyBody,
    MAX_PDU_LEN, Outbind, Pdu, QuerySm, QuerySmResp, RegisteredDelivery, ReplaceSm, SmppVersion,
    SubmitMulti, SubmitMultiResp, SubmitSm, SubmitSmResp, Tlv,
};
use smppkit::receipt::MessageState;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter, DuplexStream};
use tokio::task::JoinSet;
use tokio::time::Instant;

const OK: CommandStatus = CommandStatus::ESME_ROK;

/// The SMSC end of an in-memory connection.
struct Smsc(DuplexStream);

impl Smsc {
    async fn send(&mut self, pdu: Pdu, seq: u32, status: CommandStatus) {
        let mut buf = Vec::new();
        pdu.encode(seq, status, &mut buf).unwrap();
        self.0.write_all(&buf).await.unwrap();
    }

    /// Next PDU from the client. Fails the test after 5 seconds.
    async fn recv(&mut self) -> (Pdu, u32, CommandStatus) {
        let read = async {
            let mut buf = vec![0; 16];
            self.0.read_exact(&mut buf).await.unwrap();
            let len = u32::from_be_bytes(buf[..4].try_into().unwrap());
            buf.resize(usize::try_from(len).unwrap(), 0);
            self.0.read_exact(&mut buf[16..]).await.unwrap();
            Pdu::decode(&buf).unwrap()
        };
        tokio::time::timeout(Duration::from_secs(5), read)
            .await
            .expect("the client sent nothing")
    }
}

fn bind_resp() -> Pdu {
    Pdu::BindTransceiverResp(BindResp {
        system_id: "smsc".into(),
        tlvs: vec![],
    })
}

/// A bound transceiver session and the SMSC end of its connection.
async fn bound() -> (Session, Smsc) {
    bound_with(|client| client).await
}

/// Same, with settings.
async fn bound_with(
    configure: impl FnOnce(Client<DuplexStream>) -> Client<DuplexStream>,
) -> (Session, Smsc) {
    let (client, smsc) = tokio::io::duplex(64 * 1024);
    let mut smsc = Smsc(smsc);
    let (session, ()) = tokio::join!(
        async {
            configure(Client::new(client))
                .bind_transceiver("esme", "pw")
                .await
                .unwrap()
        },
        async {
            let (_, seq, _) = smsc.recv().await;
            smsc.send(bind_resp(), seq, OK).await;
        }
    );
    (session, smsc)
}

fn message(text: &str) -> SubmitSm {
    SubmitSm::new("12345", "33600000000", text)
}

/// The SMSC matches a response to its request by `sequence_number`.
#[tokio::test]
async fn responses_echo_the_sequence_number() {
    let (_session, mut smsc) = bound().await;

    smsc.send(Pdu::EnquireLink(HeaderOnlyBody), 777, OK).await;
    let (pdu, seq, status) = smsc.recv().await;
    assert!(matches!(pdu, Pdu::EnquireLinkResp(_)));
    assert_eq!((seq, status), (777, OK));

    smsc.send(Pdu::DeliverSm(message("hi")), 888, OK).await;
    let (pdu, seq, status) = smsc.recv().await;
    assert!(matches!(pdu, Pdu::DeliverSmResp(_)));
    assert_eq!((seq, status), (888, OK));

    let unknown = Pdu::Unknown {
        header: Header {
            command_length: 16,
            command_id: CommandId::Other(0x0000_00FF),
            command_status: OK,
            sequence_number: 999,
        },
        body: vec![],
    };
    smsc.send(unknown, 999, OK).await;
    let (pdu, seq, status) = smsc.recv().await;
    assert!(matches!(pdu, Pdu::GenericNack(_)));
    assert_eq!((seq, status), (999, CommandStatus::ESME_RINVCMDID));

    // Last: it ends the session.
    smsc.send(Pdu::Unbind(HeaderOnlyBody), 0x7FFF_FFFF, OK)
        .await;
    let (pdu, seq, status) = smsc.recv().await;
    assert!(matches!(pdu, Pdu::UnbindResp(_)));
    assert_eq!((seq, status), (0x7FFF_FFFF, OK));
}

/// 100 messages, nobody reads: 64 are acknowledged and readable, the others are
/// refused so that the SMSC sends them again. None is lost in silence.
#[tokio::test]
async fn acknowledged_messages_are_never_lost() {
    let (session, mut smsc) = bound().await;
    let mut accepted = Vec::new();
    for seq in 1..=100 {
        smsc.send(Pdu::DeliverSm(message(&seq.to_string())), seq, OK)
            .await;
        let (_, got, status) = smsc.recv().await;
        assert_eq!(got, seq);
        if status == OK {
            accepted.push(seq.to_string().into_bytes());
        } else {
            assert_eq!(status, CommandStatus::ESME_RMSGQFUL);
        }
    }
    assert_eq!(accepted.len(), 64);

    let delivers = session.delivers();
    for expected in accepted {
        assert_eq!(delivers.recv().await.unwrap().short_message, expected);
    }

    // There is room again.
    smsc.send(Pdu::DeliverSm(message("again")), 101, OK).await;
    assert_eq!(smsc.recv().await.2, OK);
    // Calling `delivers` twice gives the same queue.
    let sm = session.delivers().recv().await.unwrap();
    assert_eq!(sm.short_message, b"again");
}

/// The clock is paused: a wait of 30 s would show in `elapsed`.
#[tokio::test(start_paused = true)]
async fn closed_connection_fails_at_once() {
    let (session, mut smsc) = bound().await;
    let start = tokio::time::Instant::now();

    // One request in flight, then the SMSC goes away with a message queued.
    let (result, ()) = tokio::join!(session.submit(message("a")), async {
        smsc.recv().await;
        smsc.send(Pdu::DeliverSm(message("last")), 1, OK).await;
        smsc.recv().await;
        drop(smsc);
    });
    assert!(matches!(result, Err(ClientError::Closed)));
    // A new request.
    assert!(matches!(
        session.submit(message("b")).await,
        Err(ClientError::Closed)
    ));
    // The message received before the end is still there.
    let delivers = session.delivers();
    assert_eq!(delivers.recv().await.unwrap().short_message, b"last");
    assert!(delivers.recv().await.is_none());
    session.unbind().await.unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO);
}

#[tokio::test(start_paused = true)]
async fn requests_waiting_for_the_window_are_closed_too() {
    let (session, mut smsc) = bound().await;
    let session = std::sync::Arc::new(session);
    let submits: Vec<_> = (0..11)
        .map(|_| {
            let session = session.clone();
            tokio::spawn(async move { session.submit(message("x")).await })
        })
        .collect();
    for _ in 0..10 {
        smsc.recv().await;
    }
    drop(smsc);
    for submit in submits {
        assert!(matches!(submit.await.unwrap(), Err(ClientError::Closed)));
    }
}

#[tokio::test(start_paused = true)]
async fn bind_times_out_and_checks_the_response() {
    // Silent SMSC. Its end stays open.
    let (client, _smsc) = tokio::io::duplex(1024);
    assert!(matches!(
        Client::new(client).bind_transceiver("esme", "pw").await,
        Err(ClientError::Timeout)
    ));

    let nack = Pdu::GenericNack(HeaderOnlyBody);
    for (response, status, expect_nack) in [
        (nack, CommandStatus::ESME_RINVCMDID, true),
        (Pdu::EnquireLinkResp(HeaderOnlyBody), OK, false),
    ] {
        let (client, smsc) = tokio::io::duplex(1024);
        let mut smsc = Smsc(smsc);
        let (result, ()) =
            tokio::join!(Client::new(client).bind_transceiver("esme", "pw"), async {
                smsc.recv().await;
                smsc.send(response, 1, status).await;
            });
        match result.err().unwrap() {
            ClientError::BindFailed(CommandStatus::ESME_RINVCMDID) => assert!(expect_nack),
            ClientError::UnexpectedResponse => assert!(!expect_nack),
            other => panic!("{other:?}"),
        }
    }
}

/// `generic_nack` keeps its status, and the session goes on. A message that
/// cannot be encoded does not reach the SMSC.
#[tokio::test]
async fn refused_submits() {
    let (session, mut smsc) = bound().await;

    let too_long = message(&"x".repeat(255));
    assert!(matches!(
        session.submit(too_long).await,
        Err(ClientError::Encode(_))
    ));

    let (result, ()) = tokio::join!(session.submit(message("a")), async {
        let (pdu, seq, _) = smsc.recv().await;
        assert_eq!(pdu, Pdu::SubmitSm(message("a")));
        let nack = Pdu::GenericNack(HeaderOnlyBody);
        smsc.send(nack, seq, CommandStatus::ESME_RTHROTTLED).await;
    });
    assert!(matches!(
        result,
        Err(ClientError::Rejected(CommandStatus::ESME_RTHROTTLED))
    ));

    let (result, ()) = tokio::join!(session.submit(message("b")), async {
        let (_, seq, _) = smsc.recv().await;
        let resp = SubmitSmResp {
            message_id: "42".into(),
            tlvs: vec![],
        };
        smsc.send(Pdu::SubmitSmResp(resp), seq, OK).await;
    });
    assert_eq!(result.unwrap().message_id, "42");
}

/// A request from the SMSC that uses the number of a pending `submit` does not
/// pass for its response.
#[tokio::test]
async fn smsc_request_is_not_a_response() {
    let (session, mut smsc) = bound().await;
    let (result, ()) = tokio::join!(session.submit(message("a")), async {
        let (_, seq, _) = smsc.recv().await;
        smsc.send(Pdu::SubmitSm(message("?")), seq, OK).await;
        assert!(matches!(smsc.recv().await.0, Pdu::GenericNack(_)));
        let resp = SubmitSmResp {
            message_id: "1".into(),
            tlvs: vec![],
        };
        smsc.send(Pdu::SubmitSmResp(resp), seq, OK).await;
    });
    result.unwrap();
}

#[tokio::test]
async fn dropped_session_closes_the_connection() {
    let (session, mut smsc) = bound().await;
    let delivers = session.delivers();
    drop(session);
    assert!(delivers.recv().await.is_none());
    let mut rest = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), smsc.0.read_to_end(&mut rest))
        .await
        .expect("the connection is still open")
        .unwrap();
    assert!(rest.is_empty());
}

/// An SMSC that is connected but silent ends the session after one
/// `enquire_link` interval and one timeout.
#[tokio::test(start_paused = true)]
async fn silent_smsc_closes_the_session() {
    let (session, _smsc) = bound().await;
    let start = tokio::time::Instant::now();
    assert!(session.delivers().recv().await.is_none());
    assert_eq!(start.elapsed().as_secs(), 60);
}

// ── settings ──────────────────────────────────────────────────────────────────

/// Bind request sent by a client, whatever the answer.
async fn bind_request(
    configure: impl FnOnce(Client<DuplexStream>) -> Client<DuplexStream>,
) -> BindBody {
    let (client, smsc) = tokio::io::duplex(1024);
    let mut smsc = Smsc(smsc);
    let client = configure(Client::new(client));
    let (_, body) = tokio::join!(client.bind_receiver("esme", "pw"), async {
        let (Pdu::BindReceiver(body), _, _) = smsc.recv().await else {
            panic!("not a bind_receiver");
        };
        drop(smsc);
        body
    });
    body
}

#[tokio::test]
async fn bind_fields() {
    let default = BindBody {
        system_id: "esme".into(),
        password: "pw".into(),
        system_type: String::new(),
        interface_version: 0x34,
        addr_ton: 0,
        addr_npi: 0,
        address_range: String::new(),
    };
    assert_eq!(bind_request(|c| c).await, default);
    assert_eq!(
        bind_request(|c| c
            .system_type("VMA")
            .address_range(1, 2, "336")
            .version(SmppVersion::V3_3))
        .await,
        BindBody {
            system_type: "VMA".into(),
            interface_version: 0x33,
            addr_ton: 1,
            addr_npi: 2,
            address_range: "336".into(),
            ..default
        }
    );

    // Too long: refused before anything is sent.
    let (client, _smsc) = tokio::io::duplex(1024);
    let result = Client::new(client)
        .system_type("x".repeat(13))
        .bind_receiver("esme", "pw")
        .await;
    assert!(matches!(result, Err(ClientError::Encode(_))));
}

/// Exactly `window` messages leave before the first response. 0 counts as 1,
/// and a huge value does not panic.
#[tokio::test(start_paused = true)]
async fn window_limit() {
    for (window, sent) in [(0, 1), (1, 1), (3, 3), (usize::MAX, 5)] {
        let (session, mut smsc) = bound_with(|c| c.window(window)).await;
        let session = std::sync::Arc::new(session);
        for _ in 0..5 {
            let session = session.clone();
            tokio::spawn(async move { session.submit(message("x")).await });
        }
        for _ in 0..sent {
            assert!(matches!(smsc.recv().await.0, Pdu::SubmitSm(_)));
        }
        // Nothing more, long before the 30 s of the other timers.
        let mut byte = [0];
        let more = tokio::time::timeout(Duration::from_secs(1), smsc.0.read(&mut byte)).await;
        assert!(more.is_err(), "window {window}: more than {sent} sent");
    }
}

#[tokio::test(start_paused = true)]
async fn timeouts_and_interval() {
    let secs = Duration::from_secs;

    let (client, _smsc) = tokio::io::duplex(1024);
    let start = tokio::time::Instant::now();
    let result = Client::new(client)
        .bind_timeout(secs(3))
        .bind_transceiver("esme", "pw")
        .await;
    assert!(matches!(result, Err(ClientError::Timeout)));
    assert_eq!(start.elapsed().as_secs(), 3);

    let (session, _smsc) = bound_with(|c| c.request_timeout(secs(4))).await;
    let start = tokio::time::Instant::now();
    let result = session.submit(message("x")).await;
    assert!(matches!(result, Err(ClientError::Timeout)));
    assert_eq!(start.elapsed().as_secs(), 4);

    // Silent SMSC: noticed after one interval and one timeout.
    let (session, _smsc) =
        bound_with(|c| c.enquire_link_interval(secs(7)).request_timeout(secs(2))).await;
    let start = tokio::time::Instant::now();
    assert!(session.delivers().recv().await.is_none());
    assert_eq!(start.elapsed().as_secs(), 9);

    // No check at all: still open after a day.
    let (session, _smsc) = bound_with(|c| c.enquire_link_interval(None)).await;
    let day = tokio::time::timeout(secs(86_400), session.delivers().recv()).await;
    assert!(day.is_err());
}

/// A stream can keep bytes until it is flushed, as TLS streams do.
#[tokio::test]
async fn buffered_stream_is_flushed() {
    let (client, smsc) = tokio::io::duplex(64 * 1024);
    let mut smsc = Smsc(smsc);
    let client = Client::new(BufWriter::new(client));
    let (session, ()) = tokio::join!(client.bind_transceiver("esme", "secret"), async {
        let (_, seq, _) = smsc.recv().await;
        smsc.send(bind_resp(), seq, OK).await;
    });
    let session = session.unwrap();

    let (result, ()) = tokio::join!(session.submit(SubmitSm::new("1", "2", "hi")), async {
        let (_, seq, _) = smsc.recv().await;
        let resp = SubmitSmResp {
            message_id: "1".into(),
            tlvs: vec![],
        };
        smsc.send(Pdu::SubmitSmResp(resp), seq, OK).await;
    });
    assert_eq!(result.unwrap().message_id, "1");
}

/// Without `sc_interface_version`, the assumed version applies. A version that
/// the SMSC announces wins, and so does a 3.3 bind.
#[tokio::test]
async fn assumed_smsc_version() {
    use SmppVersion::{V3_3, V3_4};
    for (ours, assumed, announced, expected) in [
        (V3_4, None, None, V3_3),
        (V3_4, Some(V3_3), None, V3_3),
        (V3_4, Some(V3_4), None, V3_4),
        (V3_4, Some(V3_4), Some(0x33), V3_3),
        (V3_4, Some(V3_3), Some(0x34), V3_4),
        (V3_3, Some(V3_4), None, V3_3),
    ] {
        let (client, smsc) = tokio::io::duplex(64 * 1024);
        let mut smsc = Smsc(smsc);
        let mut client = Client::new(client).version(ours);
        if let Some(version) = assumed {
            client = client.assume_smsc_version(version);
        }
        let resp = BindResp {
            system_id: "smsc".into(),
            tlvs: announced
                .map(|v| Tlv {
                    tag: Tlv::SC_INTERFACE_VERSION,
                    value: vec![v],
                })
                .into_iter()
                .collect(),
        };
        let (session, ()) = tokio::join!(
            async { client.bind_transmitter("esme", "pw").await.unwrap() },
            async {
                let (_, seq, _) = smsc.recv().await;
                smsc.send(Pdu::BindTransmitterResp(resp), seq, OK).await;
            }
        );
        let case = format!("{ours:?} {assumed:?} {announced:?}");
        assert_eq!(session.version(), expected, "{case}");

        let message = SubmitSm::new("12345", "33600000000", "").tlv(0x0424, b"hello");
        if expected == V3_3 {
            assert!(
                matches!(
                    session.submit(message).await,
                    Err(ClientError::TlvNotSupported { tag: 0x0424 })
                ),
                "{case}"
            );
            continue;
        }
        // The TLV really goes out on the wire.
        let (result, ()) = tokio::join!(session.submit(message.clone()), async {
            let (pdu, seq, _) = smsc.recv().await;
            assert_eq!(pdu, Pdu::SubmitSm(message), "{case}");
            let resp = SubmitSmResp {
                message_id: "1".into(),
                tlvs: vec![],
            };
            smsc.send(Pdu::SubmitSmResp(resp), seq, OK).await;
        });
        result.unwrap();
    }
}

/// A message whose PDU has exactly `len` bytes, header included.
fn message_of(len: usize) -> SubmitSm {
    let mut buf = Vec::new();
    message("").encode(1, &mut buf).unwrap();
    let value = vec![b'a'; len - buf.len() - 4]; // tag and length of the TLV
    message("").tlv(Tlv::MESSAGE_PAYLOAD, value)
}

/// A session with this limit, that can send TLVs.
async fn bound_with_limit(max: Option<u32>) -> (Session, Smsc) {
    bound_with(|client| {
        let client = client.assume_smsc_version(SmppVersion::V3_4);
        match max {
            Some(max) => client.max_pdu_len(max),
            None => client,
        }
    })
    .await
}

/// `max_pdu_len` setting, and the limit it gives.
const LIMITS: [(Option<u32>, usize); 3] = [
    (None, 4096),
    (Some(10_000), 10_000),
    (Some(u32::MAX), 65_536),
];

#[tokio::test]
async fn submit_respects_the_pdu_limit() {
    for (setting, limit) in LIMITS {
        let (session, mut smsc) = bound_with_limit(setting).await;

        let result = session.submit(message_of(limit + 1)).await;
        let Err(ClientError::Encode(EncodeError::PduTooLong { max, actual })) = result else {
            panic!("limit {limit}: {result:?}");
        };
        assert_eq!((usize::try_from(max).unwrap(), actual), (limit, limit + 1));

        // Nothing was sent, and the session still works.
        let (result, ()) = tokio::join!(session.submit(message_of(limit)), async {
            let (pdu, seq, _) = smsc.recv().await;
            assert_eq!(pdu, Pdu::SubmitSm(message_of(limit)), "limit {limit}");
            let resp = SubmitSmResp {
                message_id: "1".into(),
                tlvs: vec![],
            };
            smsc.send(Pdu::SubmitSmResp(resp), seq, OK).await;
        });
        result.unwrap();
    }
}

/// Raw PDU of `len` bytes with a body of zeros.
fn raw_pdu(command_id: CommandId, sequence_number: u32, len: u32) -> Vec<u8> {
    let mut buf = Vec::new();
    Header {
        command_length: len,
        command_id,
        command_status: OK,
        sequence_number,
    }
    .encode(&mut buf);
    buf.resize(usize::try_from(len).unwrap(), 0);
    buf
}

#[tokio::test]
async fn long_requests_are_refused_without_closing_the_session() {
    for (setting, limit) in LIMITS {
        let (session, mut smsc) = bound_with_limit(setting).await;
        let delivers = session.delivers();

        smsc.send(Pdu::DeliverSm(message_of(limit)), 1, OK).await;
        let (pdu, seq, status) = smsc.recv().await;
        assert!(matches!(pdu, Pdu::DeliverSmResp(_)), "limit {limit}");
        assert_eq!((seq, status), (1, OK));
        assert_eq!(delivers.recv().await, Some(message_of(limit)));

        if limit == 65_536 {
            continue; // nothing longer is valid, see the next test
        }
        for (seq, len) in [(2, limit + 1), (3, 65_536)] {
            smsc.send(Pdu::DeliverSm(message_of(len)), seq, OK).await;
            let (pdu, got, status) = smsc.recv().await;
            assert!(matches!(pdu, Pdu::GenericNack(_)), "{len} over {limit}");
            assert_eq!((got, status), (seq, CommandStatus::ESME_RINVCMDLEN));
        }

        // A long response gets no answer (§4.3 is for requests).
        let long = u32::try_from(limit + 1).unwrap();
        let resp = raw_pdu(CommandId::SubmitSmResp, 4, long);
        smsc.0.write_all(&resp).await.unwrap();

        // The body was skipped to the last byte: the next PDU is read.
        smsc.send(Pdu::DeliverSm(message("hi")), 5, OK).await;
        let (_, seq, status) = smsc.recv().await;
        assert_eq!((seq, status), (5, OK));
        assert_eq!(delivers.recv().await, Some(message("hi")));
    }
}

/// Such a `command_length` is more likely garbage than a message.
#[tokio::test]
async fn a_pdu_over_the_codec_limit_closes_the_session() {
    let (session, mut smsc) = bound_with_limit(Some(u32::MAX)).await;
    let header = &raw_pdu(CommandId::DeliverSm, 1, MAX_PDU_LEN + 1)[..HEADER_LEN];
    smsc.0.write_all(header).await.unwrap();
    assert_eq!(session.delivers().recv().await, None);
}

#[tokio::test]
async fn a_long_bind_response_fails_the_bind() {
    let (client, smsc) = tokio::io::duplex(64 * 1024);
    let mut smsc = Smsc(smsc);
    let (result, ()) = tokio::join!(Client::new(client).bind_transceiver("esme", "pw"), async {
        smsc.recv().await;
        let resp = raw_pdu(CommandId::BindTransceiverResp, 1, 4097);
        smsc.0.write_all(&resp).await.unwrap();
    });
    assert!(matches!(
        result.err(),
        Some(ClientError::Decode(DecodeError::InvalidLength(4097)))
    ));
}

/// A sender in Latin-1 must not close the session: the message is acknowledged
/// and readable, and the session goes on.
#[tokio::test]
async fn latin1_sender_is_delivered() {
    let (session, mut smsc) = bound().await;

    let mut frame = Vec::new();
    SubmitSm::new("Caf#", "33600000000", "hi")
        .encode_deliver_sm(5, &mut frame)
        .unwrap();
    let accent = frame.iter().position(|&b| b == b'#').unwrap();
    frame[accent] = 0xE9; // é in Latin-1
    smsc.0.write_all(&frame).await.unwrap();

    let (pdu, seq, status) = smsc.recv().await;
    assert!(matches!(pdu, Pdu::DeliverSmResp(_)));
    assert_eq!((seq, status), (5, OK));
    let sm = session.delivers().recv().await.unwrap();
    assert_eq!(sm.source_addr, "Café");

    smsc.send(Pdu::EnquireLink(HeaderOnlyBody), 6, OK).await;
    assert!(matches!(smsc.recv().await.0, Pdu::EnquireLinkResp(_)));
}

/// `outbind` and `alert_notification` have no response (§4.1.7, §4.12).
#[tokio::test]
async fn requests_without_a_response_are_ignored() {
    let (_session, mut smsc) = bound().await;
    smsc.send(Pdu::Outbind(Outbind::default()), 5, OK).await;
    let alert = Pdu::AlertNotification(AlertNotification::default());
    smsc.send(alert, 6, OK).await;
    smsc.send(Pdu::EnquireLink(HeaderOnlyBody), 7, OK).await;

    let (pdu, seq, _) = smsc.recv().await;
    assert!(matches!(pdu, Pdu::EnquireLinkResp(_)));
    assert_eq!(seq, 7);
}

/// A `data_sm` is acknowledged with its own response, and read like a
/// `deliver_sm`, in the order of arrival.
#[tokio::test]
async fn data_sm_is_delivered() {
    let (session, mut smsc) = bound().await;
    let data = DataSm {
        source_addr_ton: 1,
        source_addr_npi: 1,
        data_coding: DataCoding(8),
        ..DataSm::new("33600000000", "12345", [0x00, 0xE9])
    };
    smsc.send(Pdu::DataSm(data), 777, OK).await;
    let empty = Pdu::DataSmResp(DataSmResp::default());
    assert_eq!(smsc.recv().await, (empty, 777, OK));
    smsc.send(Pdu::DeliverSm(message("second")), 778, OK).await;
    smsc.recv().await;

    let delivers = session.delivers();
    let sm = delivers.recv().await.unwrap();
    assert_eq!(
        (sm.source_addr.as_str(), sm.destination_addr.as_str()),
        ("33600000000", "12345")
    );
    assert_eq!((sm.source_addr_ton, sm.source_addr_npi), (1, 1));
    assert_eq!(sm.data_coding, DataCoding(8));
    assert_eq!(sm.content(), [0x00, 0xE9]);
    assert_eq!(sm.delivery_receipt(), None);
    assert_eq!(delivers.recv().await.unwrap().content(), b"second");
}

#[tokio::test]
async fn receipt_in_a_data_sm() {
    let (session, mut smsc) = bound().await;
    let tlv = |tag, value: &[u8]| Tlv {
        tag,
        value: value.to_vec(),
    };
    let data = DataSm {
        source_addr: "33600000000".into(),
        destination_addr: "12345".into(),
        esm_class: EsmClass(0x04),
        tlvs: vec![
            tlv(Tlv::RECEIPTED_MESSAGE_ID, b"42\0"),
            tlv(Tlv::MESSAGE_STATE, &[2]),
        ],
        ..Default::default()
    };
    smsc.send(Pdu::DataSm(data), 5, OK).await;
    let sm = session.delivers().recv().await.unwrap();
    let receipt = sm.delivery_receipt().unwrap();
    assert_eq!(receipt.message_id, "42");
    assert_eq!(receipt.state, Some(MessageState::Delivered));
}

/// `data_sm` and `deliver_sm` share one queue of 64 messages. When it is full,
/// each is refused with its own response.
#[tokio::test]
async fn data_sm_is_refused_when_the_queue_is_full() {
    let (session, mut smsc) = bound().await;
    let data = || Pdu::DataSm(DataSm::new("1", "2", "hi"));
    for seq in 1..=64 {
        let pdu = match seq % 2 {
            0 => data(),
            _ => Pdu::DeliverSm(message("hi")),
        };
        smsc.send(pdu, seq, OK).await;
        assert_eq!(smsc.recv().await.2, OK);
    }
    let full = CommandStatus::ESME_RMSGQFUL;
    let empty = Pdu::DataSmResp(DataSmResp::default());
    smsc.send(data(), 65, OK).await;
    assert_eq!(smsc.recv().await, (empty.clone(), 65, full));

    session.delivers().recv().await.unwrap();
    smsc.send(data(), 66, OK).await;
    assert_eq!(smsc.recv().await, (empty, 66, OK));
}

/// The client sends a `data_sm`, and its receipt comes back in another one.
#[tokio::test]
async fn submit_data_with_a_receipt() {
    let (session, mut smsc) = bound_with_limit(None).await;
    let data = DataSm {
        registered_delivery: RegisteredDelivery(1),
        ..DataSm::new("12345", "33600000000", "hi")
    };
    let (result, ()) = tokio::join!(session.submit_data(data.clone()), async {
        let (pdu, seq, _) = smsc.recv().await;
        assert_eq!(pdu, Pdu::DataSm(data));
        smsc.send(data_resp("42"), seq, OK).await;
    });
    assert_eq!(result.unwrap().message_id, "42");

    let receipt = DataSm {
        esm_class: EsmClass(0x04),
        tlvs: vec![
            Tlv {
                tag: Tlv::RECEIPTED_MESSAGE_ID,
                value: b"42\0".to_vec(),
            },
            Tlv {
                tag: Tlv::MESSAGE_STATE,
                value: vec![5],
            },
        ],
        ..Default::default()
    };
    smsc.send(Pdu::DataSm(receipt), 9, OK).await;
    assert_eq!(smsc.recv().await, (data_resp(""), 9, OK));
    let sm = session.delivers().recv().await.unwrap();
    let receipt = sm.delivery_receipt().unwrap();
    assert_eq!(receipt.message_id, "42");
    assert_eq!(receipt.state, Some(MessageState::Undeliverable));
}

/// An SMSC that does not know a request, or that gives the wrong response.
#[tokio::test]
async fn refused_message_requests() {
    let (session, mut smsc) = bound().await;
    let nack = Pdu::GenericNack(HeaderOnlyBody);
    let unknown = CommandStatus::ESME_RINVCMDID;
    let answers = async {
        for (response, status) in [
            (Pdu::QuerySmResp(QuerySmResp::default()), unknown),
            (Pdu::CancelSmResp(HeaderOnlyBody), unknown),
            (Pdu::ReplaceSmResp(HeaderOnlyBody), unknown),
            (nack.clone(), unknown),
            (nack.clone(), unknown),
            (nack, unknown),
            (Pdu::CancelSmResp(HeaderOnlyBody), OK),
            (Pdu::ReplaceSmResp(HeaderOnlyBody), OK),
            (Pdu::CancelSmResp(HeaderOnlyBody), OK),
        ] {
            let (_, seq, _) = smsc.recv().await;
            smsc.send(response, seq, status).await;
        }
    };
    let requests = async {
        for refused in [true, true, false] {
            for result in [
                session.query(QuerySm::default()).await.map(drop),
                session.cancel(CancelSm::default()).await,
                session.replace(ReplaceSm::default()).await,
            ] {
                match result {
                    Err(ClientError::Rejected(status)) if refused => assert_eq!(status, unknown),
                    Err(ClientError::UnexpectedResponse) => assert!(!refused),
                    result => panic!("{result:?}"),
                }
            }
        }
    };
    tokio::join!(answers, requests);
}

fn data_resp(message_id: &str) -> Pdu {
    Pdu::DataSmResp(DataSmResp {
        message_id: message_id.into(),
        tlvs: vec![],
    })
}

#[tokio::test]
async fn refused_submit_data() {
    let data = || DataSm::new("12345", "33600000000", "hi");

    // This SMSC did not announce 3.4: nothing is sent.
    let (session, mut smsc) = bound().await;
    assert!(matches!(
        session.submit_data(data()).await,
        Err(ClientError::TlvNotSupported { tag: 0x0424 })
    ));
    smsc.send(Pdu::EnquireLink(HeaderOnlyBody), 1, OK).await;
    assert!(matches!(smsc.recv().await.0, Pdu::EnquireLinkResp(_)));

    let (session, mut smsc) = bound_with_limit(None).await;
    let failure = CommandStatus::ESME_RDELIVERYFAILURE;
    for (response, status) in [
        (data_resp(""), failure),
        (
            Pdu::GenericNack(HeaderOnlyBody),
            CommandStatus::ESME_RINVCMDID,
        ),
    ] {
        let (result, ()) = tokio::join!(session.submit_data(data()), async {
            let (_, seq, _) = smsc.recv().await;
            smsc.send(response, seq, status).await;
        });
        assert!(matches!(result, Err(ClientError::Rejected(s)) if s == status));
    }

    // The response of another request type is not taken for an answer.
    let (result, ()) = tokio::join!(session.submit_data(data()), async {
        let (_, seq, _) = smsc.recv().await;
        let resp = SubmitSmResp {
            message_id: "1".into(),
            tlvs: vec![],
        };
        smsc.send(Pdu::SubmitSmResp(resp), seq, OK).await;
    });
    assert!(matches!(result, Err(ClientError::UnexpectedResponse)));
}

/// `submit` and `submit_data` share the window.
#[tokio::test]
async fn submit_data_waits_for_the_window() {
    let (session, mut smsc) =
        bound_with(|client| client.assume_smsc_version(SmppVersion::V3_4).window(1)).await;
    let data = DataSm::new("12345", "33600000000", "hi");
    let (first, second, ()) = tokio::join!(
        session.submit(message("a")),
        session.submit_data(data),
        async {
            let (pdu, seq, _) = smsc.recv().await;
            assert!(matches!(pdu, Pdu::SubmitSm(_)));
            // Nothing else comes before the response.
            let early = tokio::time::timeout(Duration::from_millis(50), smsc.0.read_u8()).await;
            assert!(early.is_err());
            let resp = SubmitSmResp {
                message_id: "1".into(),
                tlvs: vec![],
            };
            smsc.send(Pdu::SubmitSmResp(resp), seq, OK).await;
            let (pdu, seq, _) = smsc.recv().await;
            assert!(matches!(pdu, Pdu::DataSm(_)));
            smsc.send(data_resp("2"), seq, OK).await;
        }
    );
    assert_eq!(first.unwrap().message_id, "1");
    assert_eq!(second.unwrap().message_id, "2");
}

/// Accepts every message and returns when each one arrived, since `start`.
async fn arrivals(smsc: &mut Smsc, start: Instant, count: usize) -> Vec<Duration> {
    let mut times = Vec::new();
    for _ in 0..count {
        let (_, seq, _) = smsc.recv().await;
        times.push(start.elapsed());
        smsc.send(submit_resp(), seq, OK).await;
    }
    times
}

fn submit_resp() -> Pdu {
    Pdu::SubmitSmResp(SubmitSmResp {
        message_id: "1".into(),
        tlvs: vec![],
    })
}

fn spawn_submits(session: &Arc<Session>, count: usize) -> JoinSet<Result<(), ClientError>> {
    let mut submits = JoinSet::new();
    for _ in 0..count {
        let session = Arc::clone(session);
        submits.spawn(async move { session.submit(message("x")).await.map(|_| ()) });
    }
    submits
}

/// `submit_sm` and `data_sm` share the limit, spread evenly.
#[tokio::test(start_paused = true)]
async fn messages_per_second() {
    let (session, mut smsc) = bound_with(|c| {
        c.messages_per_second(50)
            .assume_smsc_version(SmppVersion::V3_4)
    })
    .await;
    let session = Arc::new(session);
    // Idle time gives no right to a burst.
    tokio::time::sleep(Duration::from_secs(5)).await;

    let start = Instant::now();
    let submits = spawn_submits(&session, 50);
    let data = tokio::spawn({
        let session = Arc::clone(&session);
        async move { session.submit_data(DataSm::new("1", "2", b"x")).await }
    });
    let mut data_sm = 0;
    for n in 0..51 {
        let (pdu, seq, _) = smsc.recv().await;
        // Timers are precise to the millisecond.
        let expected = Duration::from_millis(20) * n;
        let late = start.elapsed().checked_sub(expected);
        assert!(
            late.is_some_and(|late| late <= Duration::from_millis(2)),
            "message {n} at {:?}",
            start.elapsed()
        );
        if matches!(pdu, Pdu::DataSm(_)) {
            data_sm += 1;
            smsc.send(Pdu::DataSmResp(DataSmResp::default()), seq, OK)
                .await;
        } else {
            smsc.send(submit_resp(), seq, OK).await;
        }
    }
    assert_eq!(data_sm, 1);
    data.await.unwrap().unwrap();
    assert!(submits.join_all().await.iter().all(Result::is_ok));
}

/// A rate above the precision of the timers is reached, and not exceeded.
#[tokio::test(start_paused = true)]
async fn submit_multi_counts_each_destination() {
    let (session, mut smsc) = bound_with(|c| {
        c.messages_per_second(10)
            .assume_smsc_version(SmppVersion::V3_4)
    })
    .await;
    let start = Instant::now();
    let requests = async {
        let multi = SubmitMulti::from_message(message("x"), ["1", "2", "3"]);
        session.submit_multi(multi).await.unwrap();
        session.submit(message("x")).await.unwrap();
        start.elapsed()
    };
    let answers = async {
        let (_, seq, _) = smsc.recv().await;
        let resp = SubmitMultiResp::default();
        smsc.send(Pdu::SubmitMultiResp(resp), seq, OK).await;
        let (_, seq, _) = smsc.recv().await;
        smsc.send(submit_resp(), seq, OK).await;
    };
    let (elapsed, ()) = tokio::join!(requests, answers);
    let expected = Duration::from_millis(300);
    assert!(elapsed >= expected && elapsed < expected * 2, "{elapsed:?}");
}

#[tokio::test(start_paused = true)]
async fn high_rate() {
    let (session, mut smsc) = bound_with(|c| c.messages_per_second(5000)).await;
    let session = Arc::new(session);
    let start = Instant::now();
    let submits = spawn_submits(&session, 5000);
    let times = arrivals(&mut smsc, start, 5000).await;
    let last = *times.last().unwrap();
    assert!(
        (Duration::from_millis(990)..Duration::from_millis(1010)).contains(&last),
        "{last:?}"
    );
    assert_eq!(submits.join_all().await.len(), 5000);
}

#[tokio::test(start_paused = true)]
async fn a_rate_of_zero_is_one_per_second() {
    let (session, mut smsc) = bound_with(|c| c.messages_per_second(0)).await;
    let session = Arc::new(session);
    let start = Instant::now();
    let _submits = spawn_submits(&session, 3);
    let times = arrivals(&mut smsc, start, 3).await;
    assert_eq!(times, [0, 1, 2].map(Duration::from_secs));
}

/// A caller that gives up does not delay the next ones.
#[tokio::test(start_paused = true)]
async fn an_abandoned_submit_leaves_its_turn() {
    let (session, mut smsc) = bound_with(|c| c.messages_per_second(1)).await;
    let session = Arc::new(session);
    let start = Instant::now();
    let mut submits = spawn_submits(&session, 5);
    arrivals(&mut smsc, start, 1).await;
    submits.shutdown().await;
    let _submit = spawn_submits(&session, 1);
    assert_eq!(
        arrivals(&mut smsc, start, 1).await,
        [Duration::from_secs(1)]
    );
}

/// The messages that wait for their turn do not outlive the session.
#[tokio::test(start_paused = true)]
async fn messages_waiting_for_the_rate_are_closed_too() {
    let (session, mut smsc) = bound_with(|c| c.messages_per_second(1)).await;
    let session = Arc::new(session);
    let start = Instant::now();
    let submits = spawn_submits(&session, 5);
    smsc.recv().await;
    drop(smsc);
    for result in submits.join_all().await {
        assert!(matches!(result, Err(ClientError::Closed)));
    }
    assert_eq!(start.elapsed(), Duration::ZERO);
}

/// `ESME_RTHROTTLED` stops the messages, not the answers to the SMSC. The refused
/// message is not sent again.
#[tokio::test(start_paused = true)]
async fn throttled_messages_pause_the_session() {
    for (pause, expected) in [(None, 1000), (Some(3000), 3000), (Some(0), 0)] {
        let (session, mut smsc) = bound_with(|c| match pause {
            Some(ms) => c.throttle_pause(Duration::from_millis(ms)),
            None => c,
        })
        .await;
        let refuse = async |smsc: &mut Smsc, status| {
            let (result, ()) = tokio::join!(session.submit(message("refused")), async {
                let (_, seq, _) = smsc.recv().await;
                smsc.send(submit_resp(), seq, status).await;
            });
            assert!(matches!(result, Err(ClientError::Rejected(s)) if s == status));
        };
        let start = Instant::now();
        // Any other error does not stop anything.
        refuse(&mut smsc, CommandStatus::ESME_RINVDSTADR).await;
        refuse(&mut smsc, CommandStatus::ESME_RTHROTTLED).await;
        assert_eq!(start.elapsed(), Duration::ZERO);

        let (result, ()) = tokio::join!(session.submit(message("next")), async {
            if expected > 0 {
                smsc.send(Pdu::EnquireLink(HeaderOnlyBody), 9, OK).await;
                assert!(matches!(smsc.recv().await.0, Pdu::EnquireLinkResp(_)));
                assert_eq!(start.elapsed(), Duration::ZERO);
            }
            let (pdu, seq, _) = smsc.recv().await;
            assert!(matches!(pdu, Pdu::SubmitSm(sm) if sm.short_message == b"next"));
            smsc.send(submit_resp(), seq, OK).await;
        });
        result.unwrap();
        assert_eq!(start.elapsed(), Duration::from_millis(expected));
    }
}

fn congested(percentage: u8) -> Pdu {
    Pdu::SubmitSmResp(SubmitSmResp {
        message_id: "1".into(),
        tlvs: vec![Tlv::congestion_state(percentage)],
    })
}

/// SMPP 5.0 §2.9: above 90, the session slows down before the SMSC refuses.
#[tokio::test(start_paused = true)]
async fn congestion_slows_the_session_down() {
    use SmppVersion::{V3_4, V5_0};
    for (version, pause, state, expected) in [
        (V5_0, 1000, 0, 0),
        (V5_0, 1000, 90, 0),
        (V5_0, 1000, 91, 100),
        (V5_0, 1000, 100, 1000),
        (V5_0, 1000, 101, 0),
        (V5_0, 3000, 95, 1500),
        (V5_0, 0, 100, 0),
        // It means nothing in 3.4.
        (V3_4, 1000, 100, 0),
    ] {
        let (session, mut smsc) = bound_with(|c| {
            c.version(version)
                .assume_smsc_version(version)
                .throttle_pause(Duration::from_millis(pause))
        })
        .await;
        assert_eq!(session.congestion_state(), None);
        let start = Instant::now();
        for text in ["first", "second"] {
            let (result, ()) = tokio::join!(session.submit(message(text)), async {
                let (_, seq, _) = smsc.recv().await;
                smsc.send(congested(state), seq, OK).await;
            });
            assert_eq!(result.unwrap().congestion_state(), Some(state));
        }
        let expected = Duration::from_millis(expected);
        assert_eq!(start.elapsed(), expected, "{version} {pause} {state}");
        let seen = (version == V5_0).then_some(state);
        assert_eq!(session.congestion_state(), seen);
    }
}

/// With a silent SMSC, an attempt ends after `bind_timeout`, even if it is the
/// connection that hangs.
#[tokio::test(start_paused = true)]
async fn reconnection_attempts_time_out() {
    let (client, smsc) = tokio::io::duplex(1024);
    let mut smsc = Smsc(smsc);
    let mut first = Some(client);
    let (session, ()) = tokio::join!(
        async {
            Client::reconnecting(move || {
                let first = first.take();
                async move {
                    match first {
                        Some(stream) => Ok(Client::new(stream)),
                        None => std::future::pending().await,
                    }
                }
            })
            .await
            .unwrap()
            .bind_timeout(Duration::from_secs(7))
            .reconnect_delay(Duration::from_secs(2), Duration::from_secs(2))
            .bind_transceiver("esme", "pw")
            .await
            .unwrap()
        },
        async {
            let (_, seq, _) = smsc.recv().await;
            smsc.send(bind_resp(), seq, OK).await;
        }
    );
    let mut states = session.states();
    assert!(matches!(
        states.recv().await,
        Some(ConnectionState::Connected)
    ));
    drop(smsc);
    let start = Instant::now();
    for expected in 0..3 {
        match states.recv().await {
            Some(ConnectionState::Reconnecting {
                failed_attempts,
                last_error,
                ..
            }) => {
                assert_eq!(failed_attempts, expected);
                match last_error.as_deref() {
                    None => assert_eq!(expected, 0),
                    Some(e) => assert!(matches!(e, ClientError::Timeout)),
                }
            }
            state => panic!("{state:?}"),
        }
    }
    // Two attempts of 7 s, each after a delay of 1 to 2 s.
    let elapsed = start.elapsed();
    assert!(
        (Duration::from_secs(16)..=Duration::from_millis(18_010)).contains(&elapsed),
        "{elapsed:?}"
    );
}
