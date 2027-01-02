//! Receives messages as an SMSC, and gives them to an HTTP API in JSON:
//!
//! ```json
//! {"id":"66f0c2a1-1","account":"esme","from":"12345","to":"33600000000","text":"Hello"}
//! ```
//!
//! Try it with any HTTP server that accepts a `POST` on port 8080:
//!
//! ```sh
//! cargo run -p smppkit --example http_api --features server -- 127.0.0.1:8080
//! cargo run -p smppkit-cli -- send --host 127.0.0.1 --system-id esme --password secret \
//!     --to 33600000000 --text "Hello"
//! ```
//!
//! It sends no receipt, so stop `send` with Ctrl-C.
//!
//! If the API is down, the messages wait in a queue, in memory: they are lost if the
//! program stops. A real gateway stores them before it answers.
//!
//! An application that receives messages from its operator can do the same with those of
//! `Session::delivers`, see the `receive` example.

use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use smppkit::codec::{CommandStatus, SubmitSm};
use smppkit::reassembly::{Reassembled, Reassembler};
use smppkit::server::{BindRequest, Handler, Limits, Server, ServerHandle, Session};
use smppkit::text::Encoding;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

/// How many messages can wait for the API.
const QUEUE: usize = 1000;
const RETRY_DELAY: Duration = Duration::from_secs(1);

/// A whole message, for the API.
struct Message {
    /// The API can get the same message twice, if its answer is lost: it must ignore an
    /// `id` that it already has.
    id: String,
    account: String,
    from: String,
    to: String,
    text: String,
}

struct Gateway {
    /// Makes the `message_id` unique after a restart.
    started: u64,
    last_id: AtomicU64,
    /// Long messages arrive in several parts.
    parts: Mutex<Reassembler>,
    queue: mpsc::Sender<Message>,
}

impl Handler for Gateway {
    async fn bind(&self, request: &BindRequest) -> Result<Limits, CommandStatus> {
        match (request.system_id.as_str(), request.password.as_str()) {
            ("esme", "secret") => Ok(Limits::new()),
            _ => Err(CommandStatus::ESME_RBINDFAIL),
        }
    }

    async fn submit(&self, session: &Session, message: SubmitSm) -> Result<String, CommandStatus> {
        let Some(encoding) = Encoding::from_data_coding(message.data_coding) else {
            return Err(CommandStatus::ESME_RINVDCS); // binary, not a text
        };
        // Before the parts are joined: a refused part can then be sent again.
        let Ok(place) = self.queue.try_reserve() else {
            return Err(CommandStatus::ESME_RMSGQFUL);
        };
        let number = self.last_id.fetch_add(1, Ordering::Relaxed) + 1;
        let id = format!("{:x}-{number}", self.started);

        let mut whole = None;
        for message in self.parts.lock().unwrap().push(message) {
            match message {
                Reassembled::Complete(sm) => whole = Some(sm),
                Reassembled::Incomplete(message) => eprintln!(
                    "message given up: {} of {} parts",
                    message.parts.len(),
                    message.total
                ),
            }
        }
        if let Some(sm) = whole {
            place.send(Message {
                id: id.clone(),
                account: session.system_id().to_owned(),
                text: encoding.decode(without_header(&sm)),
                from: sm.source_addr,
                to: sm.destination_addr,
            });
        }
        Ok(id)
    }
}

/// The content without its user data header, if something else than the parts was in it.
fn without_header(sm: &SubmitSm) -> &[u8] {
    let content = sm.content();
    match content.first() {
        Some(&len) if sm.esm_class.has_udh() => {
            content.get(usize::from(len) + 1..).unwrap_or_default()
        }
        _ => content,
    }
}

impl Message {
    /// In your application, use `serde_json`.
    fn to_json(&self) -> String {
        let fields = [
            ("id", &self.id),
            ("account", &self.account),
            ("from", &self.from),
            ("to", &self.to),
            ("text", &self.text),
        ];
        let fields = fields.map(|(name, value)| format!("\"{name}\":{}", json_string(value)));
        format!("{{{}}}", fields.join(","))
    }
}

fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for c in value.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Gives the messages to the API, in order, until the gateway stops.
async fn forward(api: String, mut queue: mpsc::Receiver<Message>) {
    while let Some(message) = queue.recv().await {
        let json = message.to_json();
        loop {
            let post = tokio::time::timeout(Duration::from_secs(10), post(&api, &json));
            match post
                .await
                .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
            {
                Ok(200..=299) => println!("message {} given to the API", message.id),
                // The API is down or busy: the next messages wait too.
                Ok(status @ (429 | 500..)) => {
                    eprintln!("message {}: HTTP {status}, trying again", message.id);
                    tokio::time::sleep(RETRY_DELAY).await;
                    continue;
                }
                Err(e) => {
                    eprintln!("message {}: {e}, trying again", message.id);
                    tokio::time::sleep(RETRY_DELAY).await;
                    continue;
                }
                // Trying again would not help.
                Ok(status) => eprintln!("message {} refused: HTTP {status}", message.id),
            }
            break;
        }
    }
}

/// Posts to `/sms` and returns the HTTP status. Kept small to have no dependency: in your
/// application, use an HTTP client such as `reqwest`, which also does HTTPS.
async fn post(api: &str, json: &str) -> io::Result<u16> {
    let mut stream = BufReader::new(TcpStream::connect(api).await?);
    let request = format!(
        "POST /sms HTTP/1.1\r\nHost: {api}\r\nContent-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{json}",
        json.len()
    );
    stream.write_all(request.as_bytes()).await?;
    let mut status_line = String::new();
    stream.read_line(&mut status_line).await?;
    // HTTP/1.1 200 OK
    let status = status_line.split(' ').nth(1).and_then(|s| s.parse().ok());
    status.ok_or_else(|| io::ErrorKind::InvalidData.into())
}

async fn start(listen: SocketAddr, api: String) -> io::Result<ServerHandle> {
    let (queue, messages) = mpsc::channel(QUEUE);
    tokio::spawn(forward(api, messages));
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    let gateway = Gateway {
        started: now.map_or(0, |d| d.as_secs()),
        last_id: AtomicU64::new(0),
        parts: Mutex::new(Reassembler::new()),
        queue,
    };
    Server::new(gateway).start(listen).await
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Some(api) = std::env::args().nth(1) else {
        return Err("usage: http_api <host:port of the API>".into());
    };
    let server = start(([127, 0, 0, 1], 2775).into(), api).await?;
    println!("listening on {}, Ctrl-C to stop", server.addr());
    tokio::signal::ctrl_c().await?;
    server.shutdown(Duration::from_secs(10)).await;
    Ok(())
}

#[cfg(all(test, feature = "client"))]
mod tests {
    use super::*;
    use smppkit::client::Client;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    /// Answers one request with this status, and returns its body.
    async fn answer(api: &TcpListener, status: &str) -> String {
        let (stream, _) = api.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let mut length = 0;
        loop {
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            if let Some(value) = line.strip_prefix("Content-Length: ") {
                length = value.trim().parse().unwrap();
            }
            if line == "\r\n" {
                break;
            }
        }
        let mut body = vec![0; length];
        stream.read_exact(&mut body).await.unwrap();
        let response = format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
        stream.write_all(response.as_bytes()).await.unwrap();
        String::from_utf8(body).unwrap()
    }

    #[tokio::test]
    async fn messages_reach_the_api() {
        let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_addr = api.local_addr().unwrap().to_string();
        let server = start(([127, 0, 0, 1], 0).into(), api_addr).await.unwrap();
        let client = Client::connect(server.addr()).await.unwrap();
        let session = client.bind_transmitter("esme", "secret").await.unwrap();

        // In two parts, with characters to escape.
        let text = format!("{}\n\"café\" 🎉", "long ".repeat(20));
        let message = SubmitSm::new("12345", "33600000000", "");
        let parts = message.split_text(&text, 1).unwrap();
        assert_eq!(parts.len(), 2);
        let mut id = String::new();
        for part in parts {
            id = session.submit(part).await.unwrap().message_id;
        }
        let expected = format!(
            "{{\"id\":\"{id}\",\"account\":\"esme\",\"from\":\"12345\",\"to\":\"33600000000\",\
             \"text\":\"{}\\u000a\\\"café\\\" 🎉\"}}",
            "long ".repeat(20)
        );

        // The API is down, then accepts the same message.
        assert_eq!(answer(&api, "503 Service Unavailable").await, expected);
        assert_eq!(answer(&api, "200 OK").await, expected);

        // A message that the API refuses does not block the next one.
        for text in ["first", "second"] {
            let message = SubmitSm::new("12345", "33600000000", text);
            session.submit(message).await.unwrap();
        }
        assert!(answer(&api, "400 Bad Request").await.contains("first"));
        assert!(answer(&api, "201 Created").await.contains("second"));
    }
}
