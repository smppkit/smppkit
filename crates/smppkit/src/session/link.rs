//! One end of a bound session: requests in flight, window, answers, keepalive.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, SemaphorePermit, mpsc, oneshot, watch};
use tokio::time;

use super::encode_pdu;
use crate::codec::{CommandStatus, EncodeError, HeaderOnlyBody, Pdu, SmppVersion, Tlv};

/// Highest `sequence_number` (§3.2).
const MAX_SEQUENCE: u32 = 0x7FFF_FFFF;

/// Once a write has this many bytes, the next PDUs wait for the next one: a slow
/// peer must be able to take it all before the timeout.
const MAX_BATCH: usize = 16 * 1024;

/// A response and its `command_status`.
pub(crate) type Response = (Pdu, CommandStatus);

/// Why a request got no response.
#[derive(Debug)]
pub(crate) enum RequestError {
    /// The PDU cannot be encoded. Nothing was sent.
    Encode(EncodeError),
    /// No response in time.
    Timeout,
    /// The session closed before the response. The peer may have the request.
    Closed,
    /// The session was already closed. Nothing was sent.
    NotSent,
    /// The session does not support this TLV. Nothing was sent.
    TlvNotSupported {
        /// Tag of the first TLV that it does not support.
        tag: u16,
    },
}

/// Settings of a [`Link`], known once the bind is done.
pub(crate) struct LinkSettings {
    /// Lower of the versions of both ends (§3.4).
    pub(crate) version: SmppVersion,
    /// Largest PDU to send, header included.
    pub(crate) max_pdu_len: u32,
    /// How long to wait for a response.
    pub(crate) request_timeout: Duration,
    /// How many requests can wait for a response at the same time. 0 counts as 1.
    pub(crate) window: usize,
    /// Sequence number of the first request.
    pub(crate) next_seq: u32,
}

/// The sending side of a bound session, shared by its tasks.
pub(crate) struct Link {
    state: Mutex<State>,
    version: SmppVersion,
    max_pdu_len: u32,
    request_timeout: Duration,
    /// Limits the number of concurrent in-flight requests. Closed with the
    /// session.
    window: Semaphore,
    /// Wakes [`Link::closed`].
    #[cfg(feature = "client")]
    closed: watch::Sender<bool>,
    /// Permits of `window`.
    #[cfg(feature = "server")]
    window_size: u32,
}

/// Everything that changes when the session closes, under one lock: a request
/// is either registered before the close, and woken by it, or refused.
struct State {
    /// Queue of the writer task; `None` once the session is closed.
    write_tx: Option<FrameSender>,
    /// Correlates in-flight requests (by sequence number) to their waiters.
    pending: HashMap<u32, oneshot::Sender<Response>>,
    /// Sequence number of the next request.
    next_seq: u32,
}

impl Link {
    /// Also returns the queue of what to write: give it a task.
    pub(crate) fn new(settings: LinkSettings) -> (Self, WriteQueue) {
        let (tx, rx) = mpsc::unbounded_channel();
        let len = Arc::new(watch::channel(0).0);
        let write_tx = FrameSender {
            tx,
            len: Arc::clone(&len),
        };
        let window = settings.window.clamp(1, Semaphore::MAX_PERMITS);
        let link = Self {
            state: Mutex::new(State {
                write_tx: Some(write_tx),
                pending: HashMap::new(),
                next_seq: settings.next_seq,
            }),
            version: settings.version,
            max_pdu_len: settings.max_pdu_len,
            request_timeout: settings.request_timeout,
            window: Semaphore::new(window),
            #[cfg(feature = "client")]
            closed: watch::channel(false).0,
            #[cfg(feature = "server")]
            window_size: u32::try_from(window).unwrap_or(u32::MAX),
        };
        (link, WriteQueue { rx, len })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(feature = "client")]
    pub(crate) fn version(&self) -> SmppVersion {
        self.version
    }

    /// Refuses the TLVs of a message if the session does not support them.
    pub(crate) fn check_tlvs(&self, tlvs: &[Tlv]) -> Result<(), RequestError> {
        match tlvs.iter().find(|tlv| !self.version.supports_tlv(tlv.tag)) {
            Some(tlv) => Err(RequestError::TlvNotSupported { tag: tlv.tag }),
            None => Ok(()),
        }
    }

    /// Sends a request and waits for its response, whatever its type.
    pub(crate) async fn request(&self, pdu: &Pdu) -> Result<Response, RequestError> {
        let (tx, rx) = oneshot::channel();
        let seq = {
            let mut state = self.state();
            let seq = state.next_seq;
            let frame = encode_pdu(pdu, seq, CommandStatus::ESME_ROK, self.max_pdu_len)
                .map_err(RequestError::Encode)?;
            let write_tx = state.write_tx.as_ref().ok_or(RequestError::NotSent)?;
            if !write_tx.send(frame) {
                return Err(RequestError::NotSent);
            }
            state.pending.insert(seq, tx);
            state.next_seq = next_sequence(seq);
            seq
        };
        // Forgets the request on timeout, or if the caller stops waiting.
        let _guard = PendingGuard { link: self, seq };
        match time::timeout(self.request_timeout, rx).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(_)) => Err(RequestError::Closed),
            Err(_) => Err(RequestError::Timeout),
        }
    }

    /// Sends a request once the window has room, and waits for its response.
    #[cfg(feature = "server")]
    pub(crate) async fn request_in_window(&self, pdu: &Pdu) -> Result<Response, RequestError> {
        let _permit = self.enter_window().await?;
        self.request(pdu).await
    }

    /// Waits for a place in the window. Hold it until the response.
    pub(crate) async fn enter_window(&self) -> Result<SemaphorePermit<'_>, RequestError> {
        self.window
            .acquire()
            .await
            .map_err(|_| RequestError::NotSent)
    }

    /// Waits until the session closes.
    #[cfg(feature = "client")]
    pub(crate) async fn closed(&self) {
        let _ = self.closed.subscribe().wait_for(|closed| *closed).await;
    }

    /// Whether [`Link::request_in_window`] would send at once.
    #[cfg(feature = "server")]
    pub(crate) fn has_room(&self) -> bool {
        self.window.available_permits() > 0
    }

    /// Waits until no request of the window waits for its response. The next ones
    /// wait until the permit is dropped. `None` if the session is closed.
    #[cfg(feature = "server")]
    pub(crate) async fn wait_until_idle(&self) -> Option<SemaphorePermit<'_>> {
        self.window.acquire_many(self.window_size).await.ok()
    }

    /// Gives a response to the request `seq`, if it still waits.
    pub(crate) fn complete(&self, seq: u32, response: Response) {
        if let Some(tx) = self.state().pending.remove(&seq) {
            let _ = tx.send(response);
        }
    }

    /// Answers the request `seq` of the peer. Without effect if the response
    /// cannot be encoded, see [`Link::try_respond`].
    pub(crate) fn respond(&self, pdu: &Pdu, seq: u32, status: CommandStatus) {
        let _ = self.try_respond(pdu, seq, status);
    }

    /// Same, but says why the response cannot be encoded. A closed session is
    /// not an error: nobody waits for the response.
    pub(crate) fn try_respond(
        &self,
        pdu: &Pdu,
        seq: u32,
        status: CommandStatus,
    ) -> Result<(), EncodeError> {
        let frame = encode_pdu(pdu, seq, status, self.max_pdu_len)?;
        if let Some(tx) = &self.state().write_tx {
            tx.send(frame);
        }
        Ok(())
    }

    /// Waits until fewer than `max` PDUs wait to be written, or until the session
    /// closes. For a peer that sends requests but does not read the responses.
    #[cfg(feature = "server")]
    pub(crate) async fn wait_for_room(&self, max: usize) {
        let len = self.state().write_tx.as_ref().map(|tx| tx.len.subscribe());
        if let Some(mut len) = len {
            let _ = len.wait_for(|len| *len < max).await;
        }
    }

    /// Sends `enquire_link` at each interval to keep the connection alive
    /// (§4.11). Ends when the peer does not answer: any response at all counts.
    /// Never ends without an interval.
    pub(crate) async fn keep_alive(&self, interval: Option<Duration>) {
        let Some(interval) = interval else {
            return std::future::pending().await;
        };
        loop {
            time::sleep(interval).await;
            if self
                .request(&Pdu::EnquireLink(HeaderOnlyBody))
                .await
                .is_err()
            {
                return;
            }
        }
    }

    /// Closes the session: waiting requests fail with [`RequestError::Closed`],
    /// new ones with [`RequestError::NotSent`]. The writer task flushes what is
    /// queued, then closes the connection.
    pub(crate) fn close(&self) {
        let mut state = self.state();
        state.write_tx = None;
        state.pending.clear();
        self.window.close();
        #[cfg(feature = "client")]
        self.closed.send_replace(true);
    }
}

struct PendingGuard<'a> {
    link: &'a Link,
    seq: u32,
}

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.link.state().pending.remove(&self.seq);
    }
}

/// Sequence numbers go from 1 to [`MAX_SEQUENCE`], then start again.
fn next_sequence(seq: u32) -> u32 {
    if seq >= MAX_SEQUENCE { 1 } else { seq + 1 }
}

/// Sending side of a [`WriteQueue`].
struct FrameSender {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    len: Arc<watch::Sender<usize>>,
}

impl FrameSender {
    /// Returns `false` if the writer task has ended.
    fn send(&self, frame: Vec<u8>) -> bool {
        self.len.send_modify(|len| *len += 1);
        self.tx.send(frame).is_ok()
    }
}

/// The encoded PDUs that wait to be written.
pub(crate) struct WriteQueue {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    /// How many PDUs wait, the one being written included.
    len: Arc<watch::Sender<usize>>,
}

impl WriteQueue {
    /// Writes to the stream until the session closes, then closes the stream. The
    /// PDUs that wait are written together, up to [`MAX_BATCH`].
    /// Ends early if the connection is broken or stuck.
    pub(crate) async fn write_to<W: AsyncWrite + Unpin>(
        mut self,
        mut writer: W,
        timeout: Duration,
    ) {
        while let Some(mut batch) = self.rx.recv().await {
            let mut count = 1;
            while batch.len() < MAX_BATCH {
                let Ok(frame) = self.rx.try_recv() else {
                    break;
                };
                batch.extend_from_slice(&frame);
                count += 1;
            }
            let write = async {
                writer.write_all(&batch).await?;
                writer.flush().await
            };
            match time::timeout(timeout, write).await {
                Ok(Ok(())) => self.len.send_modify(|len| *len -= count),
                _ => return,
            }
        }
        let _ = time::timeout(timeout, writer.shutdown()).await;
    }
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use super::*;

    #[test]
    fn sequence_numbers_wrap() {
        assert_eq!(next_sequence(1), 2);
        assert_eq!(next_sequence(0x7FFF_FFFE), 0x7FFF_FFFF);
        assert_eq!(next_sequence(0x7FFF_FFFF), 1);
    }

    /// Keeps each write apart.
    #[derive(Default)]
    struct Writes(Vec<Vec<u8>>);

    impl AsyncWrite for &mut Writes {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.0.push(buf.to_vec());
            Poll::Ready(Ok(buf.len()))
        }
        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// The writes for these PDUs, all queued before the first write.
    async fn writes_for(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let (tx, rx) = mpsc::unbounded_channel();
        let len = Arc::new(watch::channel(0).0);
        let sender = FrameSender {
            tx,
            len: Arc::clone(&len),
        };
        for frame in frames {
            assert!(sender.send(frame.clone()));
        }
        drop(sender);
        let queue = WriteQueue {
            rx,
            len: Arc::clone(&len),
        };
        let mut writes = Writes::default();
        queue.write_to(&mut writes, Duration::from_secs(1)).await;
        assert_eq!(*len.borrow(), 0, "every PDU is counted as written");
        writes.0
    }

    #[tokio::test]
    async fn waiting_pdus_are_written_together() {
        let writes = writes_for(&[vec![1; 16], vec![2; 20], vec![3; 16]]).await;
        assert_eq!(writes, [[vec![1; 16], vec![2; 20], vec![3; 16]].concat()]);
    }

    #[tokio::test]
    async fn one_write_is_limited() {
        let last = vec![2; 16];
        // Just under the limit: one more PDU. At the limit: it waits.
        let under = vec![1; MAX_BATCH - 1];
        let writes = writes_for(&[under.clone(), last.clone()]).await;
        assert_eq!(writes, [[under, last.clone()].concat()]);
        let full = vec![1; MAX_BATCH];
        let writes = writes_for(&[full.clone(), last.clone()]).await;
        assert_eq!(writes, [full, last]);
    }
}
