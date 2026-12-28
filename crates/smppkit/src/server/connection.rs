//! One connection of an ESME: bind, then requests until it closes.

use std::future::Future;
use std::sync::Arc;

use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time;

use super::sessions::{Sessions, Slot};
use super::{
    Accepted, BindRequest, BindType, Config, Handler, Session, SessionInfo, Stop, Transport,
};
use crate::codec::{
    BindResp, CommandId, CommandStatus, DataSmResp, DecodeError, Header, HeaderOnlyBody, Pdu,
    SmppVersion, SubmitSmResp, Tlv,
};
use crate::session::{Incoming, Link, LinkSettings, encode_pdu, read_pdu};

/// How many PDUs can wait for an ESME that does not read them. Beyond, the server
/// stops reading its requests.
const MAX_UNREAD: usize = 1024;

/// Serves one connection until it closes, TLS handshake included.
pub(super) async fn serve<H: Handler>(
    transport: Transport,
    stream: TcpStream,
    accepted: Accepted,
    handler: Arc<H>,
    config: Arc<Config>,
    sessions: Arc<Sessions>,
    stop: Stop,
) {
    match transport {
        Transport::Tcp => serve_stream(stream, accepted, handler, config, sessions, stop).await,
        #[cfg(feature = "tls")]
        Transport::Tls(acceptor) => {
            let (mut accepted, mut stop) = (accepted, stop);
            let handshake = time::timeout(accepted.time_to_bind(&config), acceptor.accept(stream));
            let stream = tokio::select! {
                result = handshake => match result {
                    Ok(Ok(stream)) => stream,
                    // Failed, or too slow.
                    _ => return,
                },
                () = stop.requested() => return,
            };
            accepted.client_certificate = stream
                .get_ref()
                .1
                .peer_certificates()
                .and_then(|chain| chain.first().cloned());
            serve_stream(stream, accepted, handler, config, sessions, stop).await;
        }
    }
}

/// Serves one connection, once PDUs can go through it.
async fn serve_stream<S, H>(
    stream: S,
    accepted: Accepted,
    handler: Arc<H>,
    config: Arc<Config>,
    sessions: Arc<Sessions>,
    mut stop: Stop,
) where
    S: AsyncRead + AsyncWrite + Send + 'static,
    H: Handler,
{
    let (reader, mut writer) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader);

    let bind = bind(
        &mut reader,
        &mut writer,
        &accepted,
        &*handler,
        &config,
        &sessions,
    );
    let bound = tokio::select! {
        bound = time::timeout(accepted.time_to_bind(&config), bind) => bound.ok().flatten(),
        () = stop.requested() => None,
    };
    let Some(Bound { info, slot, window }) = bound else {
        // Refused, too slow, gone, or the server stops.
        let _ = time::timeout(config.request_timeout, writer.shutdown()).await;
        return;
    };

    let (link, queue) = Link::new(LinkSettings {
        version: info.version,
        max_pdu_len: config.max_pdu_len,
        request_timeout: config.request_timeout,
        window,
        next_seq: 1,
    });
    let connection = Connection {
        session: Session::new(info, link),
        handler,
        slot,
        window,
        in_progress: Arc::new(Semaphore::new(window)),
        config,
    };
    let (config, link) = (&connection.config, connection.session.link());
    let mut writer = tokio::spawn(queue.write_to(writer, config.request_timeout));
    // The bind response is sent: messages can follow.
    sessions.add(&connection.session);
    let (handler, session) = (Arc::clone(&connection.handler), connection.session.clone());
    tokio::spawn(async move { handler.bound(&session).await });

    // The first of them to end ends the session.
    let writer_ended = tokio::select! {
        () = connection.read_loop(reader) => false,
        () = link.keep_alive(config.enquire_link_interval) => false,
        () = connection.leave(stop) => false,
        _ = &mut writer => true,
    };
    drop(connection);
    if !writer_ended {
        let _ = writer.await;
    }
}

/// What an accepted bind gives.
struct Bound {
    info: SessionInfo,
    slot: Slot,
    window: usize,
}

/// Waits for a bind and answers it. Returns `None` if the connection must close.
async fn bind<R, W, H>(
    reader: &mut R,
    writer: &mut W,
    accepted: &Accepted,
    handler: &H,
    config: &Config,
    sessions: &Arc<Sessions>,
) -> Option<Bound>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    H: Handler,
{
    loop {
        let mut bound = None;
        let (response, seq, status) = match read_pdu(reader, config.max_pdu_len).await.ok()? {
            Incoming::Pdu(pdu, seq, _) => {
                let (bind_type, body) = match pdu {
                    Pdu::BindTransmitter(body) => (BindType::Transmitter, body),
                    Pdu::BindReceiver(body) => (BindType::Receiver, body),
                    Pdu::BindTransceiver(body) => (BindType::Transceiver, body),
                    pdu => {
                        // Nothing else is allowed before the bind (§2.1).
                        if let Some((response, status)) =
                            refuse(pdu.command_id(), CommandStatus::ESME_RINVBNDSTS)
                        {
                            send(writer, &response, seq, status, config).await?;
                        }
                        continue;
                    }
                };
                let request = BindRequest::new(accepted, bind_type, body);
                let result = match handler.bind(&request).await {
                    Ok(limits) => sessions
                        .reserve(&request, accepted.id, &limits)
                        .map(|slot| (slot, limits.window.unwrap_or(config.window)))
                        .ok_or(CommandStatus::ESME_RALYBND),
                    Err(_) if config.silent_refusals => return None,
                    Err(status) => Err(error(status)),
                };
                let status = result.as_ref().err().copied();
                let mut system_id = String::new();
                let mut tlvs = vec![];
                if let Ok((slot, window)) = result {
                    system_id.clone_from(&config.system_id);
                    if request.version.supports_tlvs() {
                        tlvs.push(Tlv {
                            tag: Tlv::SC_INTERFACE_VERSION,
                            value: vec![SmppVersion::V3_4.interface_version()],
                        });
                    }
                    bound = Some(Bound {
                        info: SessionInfo {
                            id: accepted.id,
                            peer_addr: accepted.peer,
                            bind_type,
                            system_id: request.system_id,
                            version: request.version,
                        },
                        slot,
                        window,
                    });
                }
                (
                    bind_type.response(BindResp { system_id, tlvs }),
                    seq,
                    status.unwrap_or(CommandStatus::ESME_ROK),
                )
            }
            // Whatever it is, the connection closes: this is not a valid bind.
            Incoming::TooLong(header) => {
                let (response, status) = too_long(header)?;
                (response, header.sequence_number, status)
            }
            Incoming::InvalidBody(header, e) => {
                let (response, status) = refuse(header.command_id, body_error(&e))?;
                (response, header.sequence_number, status)
            }
            Incoming::Invalid(_) => return None,
        };
        send(writer, &response, seq, status, config).await?;
        return bound;
    }
}

/// Writes one PDU during the bind. Returns `None` if the connection is broken.
async fn send<W: AsyncWrite + Unpin>(
    writer: &mut W,
    pdu: &Pdu,
    seq: u32,
    status: CommandStatus,
    config: &Config,
) -> Option<()> {
    let frame = encode_pdu(pdu, seq, status, config.max_pdu_len).ok()?;
    writer.write_all(&frame).await.ok()?;
    // A TLS or buffered stream may still hold the bytes.
    writer.flush().await.ok()
}

/// A bound connection.
struct Connection<H> {
    session: Session,
    handler: Arc<H>,
    /// Its place in the account.
    slot: Slot,
    window: usize,
    /// One permit per message that the handler can work on.
    in_progress: Arc<Semaphore>,
    config: Arc<Config>,
}

/// Also when the server is dropped. The writer task ends when the link closes.
impl<H> Drop for Connection<H> {
    fn drop(&mut self) {
        self.slot.release();
        self.session.link().close();
    }
}

impl<H: Handler> Connection<H> {
    /// Reads PDUs and answers them, until the ESME unbinds or disconnects.
    async fn read_loop<R: AsyncRead + Unpin>(&self, mut reader: R) {
        loop {
            self.session.link().wait_for_room(MAX_UNREAD).await;
            let Ok(incoming) = read_pdu(&mut reader, self.config.max_pdu_len).await else {
                return;
            };
            let (pdu, seq, status) = match incoming {
                Incoming::Pdu(pdu, seq, status) => (pdu, seq, status),
                Incoming::TooLong(header) => {
                    if let Some((nack, status)) = too_long(header) {
                        self.session
                            .link()
                            .respond(&nack, header.sequence_number, status);
                    }
                    continue;
                }
                Incoming::InvalidBody(header, e) => {
                    self.refuse(header.command_id, header.sequence_number, body_error(&e));
                    continue;
                }
                Incoming::Invalid(_) => return,
            };
            match pdu {
                Pdu::SubmitSm(message) => {
                    let (handler, session) = (Arc::clone(&self.handler), self.session.clone());
                    self.run(CommandId::SubmitSm, seq, async move {
                        handler.submit(&session, message).await
                    });
                }
                // `data_sm` does not exist in 3.3.
                Pdu::DataSm(_) if !self.session.version().supports_tlvs() => {
                    let (nack, status) = nack(CommandStatus::ESME_RINVCMDID);
                    self.session.link().respond(&nack, seq, status);
                }
                Pdu::DataSm(message) => {
                    let (handler, session) = (Arc::clone(&self.handler), self.session.clone());
                    self.run(CommandId::DataSm, seq, async move {
                        handler.submit_data(&session, message).await
                    });
                }
                Pdu::EnquireLink(_) => self.session.link().respond(
                    &Pdu::EnquireLinkResp(HeaderOnlyBody),
                    seq,
                    CommandStatus::ESME_ROK,
                ),
                Pdu::Unbind(_) => {
                    // Nobody reads the responses to new messages from now on.
                    self.slot.release();
                    self.wait_for_handler().await;
                    self.session.link().respond(
                        &Pdu::UnbindResp(HeaderOnlyBody),
                        seq,
                        CommandStatus::ESME_ROK,
                    );
                    return;
                }
                Pdu::BindTransmitter(_) | Pdu::BindReceiver(_) | Pdu::BindTransceiver(_) => {
                    self.refuse(pdu.command_id(), seq, CommandStatus::ESME_RALYBND);
                }
                pdu if pdu.command_id().is_response() => {
                    self.session.link().complete(seq, (pdu, status))
                }
                // Requests that this server does not handle (§4.3).
                pdu => self.refuse(pdu.command_id(), seq, CommandStatus::ESME_RINVCMDID),
            }
        }
    }

    /// Runs the handler on a message, in its own task, and sends the answer.
    fn run<F>(&self, command: CommandId, seq: u32, handler: F)
    where
        F: Future<Output = Result<String, CommandStatus>> + Send + 'static,
    {
        if !self.session.bind_type().can_submit() {
            return self.refuse(command, seq, CommandStatus::ESME_RINVBNDSTS);
        }
        let Ok(permit) = Arc::clone(&self.in_progress).try_acquire_owned() else {
            return self.refuse(command, seq, CommandStatus::ESME_RTHROTTLED);
        };
        if !self.slot.throttle.allow(time::Instant::now()) {
            return self.refuse(command, seq, CommandStatus::ESME_RTHROTTLED);
        }
        let answer = Answer {
            session: self.session.clone(),
            command,
            seq,
            // If the handler panics.
            result: Err(CommandStatus::ESME_RSYSERR),
            _permit: permit,
        };
        tokio::spawn(async move { answer.send(handler.await) });
    }

    fn refuse(&self, command: CommandId, seq: u32, status: CommandStatus) {
        if let Some((response, status)) = refuse(command, status) {
            self.session.link().respond(&response, seq, status);
        }
    }

    /// Ends the session properly when the server stops, or when a newer session
    /// takes its place. Runs next to `read_loop`, which reads the responses.
    async fn leave(&self, mut stop: Stop) {
        tokio::select! {
            () = self.slot.taken() => {}
            () = stop.requested() => {}
        }
        // From now on, no new message in either direction.
        self.slot.release();
        let messages = async {
            self.wait_for_handler().await;
            // Refuses the next ones. Unlike a permit kept here, it does not block
            // the answer to an ESME that sends its own `unbind` now.
            self.in_progress.close();
        };
        let idle = self.session.link().wait_until_idle();
        let ((), _idle) = tokio::join!(messages, time::timeout(self.config.request_timeout, idle));
        // Whatever the result, the session ends.
        let unbind = Pdu::Unbind(HeaderOnlyBody);
        let _ = self.session.link().request(&unbind).await;
    }

    /// Waits until every message has its answer, but not forever. New messages are
    /// refused meanwhile.
    async fn wait_for_handler(&self) {
        // The window is at most `MAX_WINDOW`.
        let all = u32::try_from(self.window).unwrap_or(u32::MAX);
        let permits = self.in_progress.acquire_many(all);
        let _ = time::timeout(self.config.request_timeout, permits).await;
    }
}

/// The answer to a message, sent when dropped: there is always one, even if the
/// handler panics.
struct Answer {
    session: Session,
    command: CommandId,
    seq: u32,
    result: Result<String, CommandStatus>,
    /// Released after the answer is sent.
    _permit: OwnedSemaphorePermit,
}

impl Answer {
    fn send(mut self, result: Result<String, CommandStatus>) {
        self.result = result;
    }
}

impl Drop for Answer {
    fn drop(&mut self) {
        let status = match std::mem::replace(&mut self.result, Err(CommandStatus::ESME_RSYSERR)) {
            Ok(message_id) => {
                let response = message_response(self.command, message_id);
                let sent =
                    self.session
                        .link()
                        .try_respond(&response, self.seq, CommandStatus::ESME_ROK);
                if sent.is_ok() {
                    return;
                }
                // The handler gave an invalid `message_id`.
                CommandStatus::ESME_RSYSERR
            }
            Err(status) => error(status),
        };
        let response = message_response(self.command, String::new());
        self.session.link().respond(&response, self.seq, status);
    }
}

// ── responses ─────────────────────────────────────────────────────────────────

fn message_response(command: CommandId, message_id: String) -> Pdu {
    match command {
        CommandId::DataSm => Pdu::DataSmResp(DataSmResp {
            message_id,
            tlvs: vec![],
        }),
        _ => Pdu::SubmitSmResp(SubmitSmResp { message_id }),
    }
}

/// Refuses a request with its own response, or with a `generic_nack` for a command
/// that this server does not handle (§4.3). `None` if it expects no response.
fn refuse(command: CommandId, status: CommandStatus) -> Option<(Pdu, CommandStatus)> {
    let bind_resp = || BindResp {
        system_id: String::new(),
        tlvs: vec![],
    };
    let response = match command {
        CommandId::BindTransmitter => Pdu::BindTransmitterResp(bind_resp()),
        CommandId::BindReceiver => Pdu::BindReceiverResp(bind_resp()),
        CommandId::BindTransceiver => Pdu::BindTransceiverResp(bind_resp()),
        CommandId::SubmitSm | CommandId::DataSm => message_response(command, String::new()),
        CommandId::EnquireLink => Pdu::EnquireLinkResp(HeaderOnlyBody),
        CommandId::Unbind => Pdu::UnbindResp(HeaderOnlyBody),
        // These have no response (§4.1.7, §4.12).
        CommandId::Outbind | CommandId::AlertNotification => return None,
        command if command.is_response() => return None,
        _ => return Some(nack(CommandStatus::ESME_RINVCMDID)),
    };
    Some((response, status))
}

fn too_long(header: Header) -> Option<(Pdu, CommandStatus)> {
    (!header.command_id.is_response()).then(|| nack(CommandStatus::ESME_RINVCMDLEN))
}

fn nack(status: CommandStatus) -> (Pdu, CommandStatus) {
    (Pdu::GenericNack(HeaderOnlyBody), status)
}

/// Status that says why a body is invalid.
fn body_error(e: &DecodeError) -> CommandStatus {
    match e {
        DecodeError::Tlv { .. } => CommandStatus::ESME_RINVOPTPARSTREAM,
        _ => CommandStatus::ESME_RINVCMDLEN,
    }
}

/// `ESME_ROK` is not an error: the ESME would think that the request succeeded.
fn error(status: CommandStatus) -> CommandStatus {
    if status.is_ok() {
        CommandStatus::ESME_RSYSERR
    } else {
        status
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::time::Duration;

    use tokio::sync::watch;

    use super::*;
    use crate::codec::{BindBody, SubmitSm};
    use crate::server::{Limits, Server};

    struct AcceptAll;

    impl Handler for AcceptAll {
        async fn bind(&self, _: &BindRequest) -> Result<Limits, CommandStatus> {
            Ok(Limits::new())
        }
        async fn submit(&self, _: &Session, _: SubmitSm) -> Result<String, CommandStatus> {
            Ok("1".to_owned())
        }
    }

    /// An ESME that does not read its responses cannot fill the memory: the server
    /// stops reading its requests, and starts again when the ESME does.
    #[tokio::test]
    async fn unread_responses_are_limited() {
        const COUNT: u32 = 10_000;
        let ok = CommandStatus::ESME_ROK;
        let (server_end, mut esme) = tokio::io::duplex(1024);
        let Server { handler, config } = Server::new(AcceptAll);
        let peer = SocketAddr::from(([127, 0, 0, 1], 1));
        let (_running, stop) = watch::channel(None);
        tokio::spawn(serve_stream(
            server_end,
            Accepted::new(1, peer, peer),
            Arc::new(handler),
            Arc::new(config),
            Arc::default(),
            Stop(stop),
        ));

        let bind = Pdu::BindTransceiver(BindBody {
            system_id: "esme".into(),
            password: String::new(),
            system_type: String::new(),
            interface_version: 0x34,
            addr_ton: 0,
            addr_npi: 0,
            address_range: String::new(),
        });
        let bind = encode_pdu(&bind, 1, ok, 4096).unwrap();
        esme.write_all(&bind).await.unwrap();
        let resp = read_pdu(&mut esme, 4096).await.unwrap();
        assert!(matches!(
            resp,
            Incoming::Pdu(Pdu::BindTransceiverResp(_), 1, _)
        ));

        let (mut reader, mut writer) = tokio::io::split(esme);
        let mut requests = tokio::spawn(async move {
            for seq in 1..=COUNT {
                let request = Pdu::EnquireLink(HeaderOnlyBody);
                let frame = encode_pdu(&request, seq, ok, 4096).unwrap();
                writer.write_all(&frame).await.unwrap();
            }
            writer
        });
        let blocked = time::timeout(Duration::from_millis(500), &mut requests).await;
        assert!(blocked.is_err(), "the server read everything");

        for seq in 1..=COUNT {
            assert_eq!(
                read_pdu(&mut reader, 4096).await.unwrap(),
                Incoming::Pdu(Pdu::EnquireLinkResp(HeaderOnlyBody), seq, ok)
            );
        }
        requests.await.unwrap();
    }
}
