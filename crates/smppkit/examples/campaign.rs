//! Sends the messages of a CSV file, at a limited rate, and reports each of them.
//!
//! Try it against the mock SMSC, in two terminals:
//!
//! ```sh
//! cargo run -p smppkit-cli -- mock
//! cargo run -p smppkit --example campaign -- crates/smppkit/examples/campaign.csv
//! ```

use std::sync::Arc;

use smppkit::client::{Client, ClientError, Session};
use smppkit::codec::{CommandStatus, SubmitSm};
use tokio::task::JoinSet;

/// The limit that your operator gives you.
const MESSAGES_PER_SECOND: u32 = 10;
/// How many messages can wait for their response at the same time.
const WINDOW: usize = 10;

/// A line of the file.
#[derive(Debug, Clone, PartialEq)]
struct Row {
    line: usize,
    phone: String,
    text: String,
}

/// What happened to a message.
#[derive(Debug, PartialEq)]
enum Outcome {
    /// One `message_id` per SMS: a long text takes several.
    Accepted(Vec<String>),
    /// The SMSC may have it. Sending it again could deliver it twice.
    Unknown(String),
    /// Not accepted, or only the first parts of a long text.
    Failed(String),
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let Some(path) = std::env::args().nth(1) else {
        return Err("usage: campaign <file.csv>".into());
    };
    // The whole file is checked before the first message leaves.
    let rows = parse_csv(&std::fs::read_to_string(path)?)?;

    let session = Client::reconnecting(|| Client::connect("127.0.0.1:2775"))
        .await?
        .messages_per_second(MESSAGES_PER_SECOND)
        .window(WINDOW)
        .bind_transmitter("esme", "secret")
        .await?;
    let session = Arc::new(session);

    let (mut accepted, mut others) = (0, 0);
    // Keep this report: it says what to send again if the campaign stops.
    run(&session, rows, |row, outcome| {
        println!("line {}, {}: {outcome:?}", row.line, row.phone);
        match outcome {
            Outcome::Accepted(_) => accepted += 1,
            _ => others += 1,
        }
    })
    .await;
    println!("{accepted} accepted, {others} to check");

    if let Some(session) = Arc::into_inner(session) {
        session.unbind().await?;
    }
    Ok(())
}

/// Reads lines of `phone,text`, after a header. The text can contain commas.
///
/// For quoted fields, use the `csv` crate.
fn parse_csv(csv: &str) -> Result<Vec<Row>, String> {
    let mut rows = Vec::new();
    for (line, content) in (1..).zip(csv.lines()).skip(1) {
        if content.trim().is_empty() {
            continue;
        }
        let (phone, text) = content
            .split_once(',')
            .ok_or_else(|| format!("line {line}: no comma"))?;
        if phone.is_empty() || !phone.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("line {line}: invalid phone number {phone:?}"));
        }
        if text.is_empty() || text.starts_with('"') {
            return Err(format!("line {line}: empty or quoted text"));
        }
        rows.push(Row {
            line,
            phone: phone.to_owned(),
            text: text.to_owned(),
        });
    }
    Ok(rows)
}

/// Sends all the messages, and calls `report` for each one, in the order of the answers.
async fn run(session: &Arc<Session>, rows: Vec<Row>, mut report: impl FnMut(Row, Outcome)) {
    let mut tasks = JoinSet::new();
    for row in rows {
        // No more tasks than the window: a file of a million lines stays cheap.
        if tasks.len() >= WINDOW {
            if let Some(done) = tasks.join_next().await {
                let (row, outcome) = done.expect("a task panicked");
                report(row, outcome);
            }
        }
        let session = Arc::clone(session);
        tasks.spawn(async move {
            let outcome = send(&session, &row).await;
            drop(session);
            (row, outcome)
        });
    }
    while let Some(done) = tasks.join_next().await {
        let (row, outcome) = done.expect("a task panicked");
        report(row, outcome);
    }
}

/// Sends one line, in several parts if the text is long.
async fn send(session: &Session, row: &Row) -> Outcome {
    // Two long texts to the same phone need different references.
    let reference = row.line.to_le_bytes()[0];
    let message = SubmitSm::new("12345", &row.phone, "");
    let parts = match message.split_text(&row.text, reference) {
        Ok(parts) => parts,
        Err(e) => return Outcome::Failed(e.to_string()),
    };
    let mut ids = Vec::new();
    for part in parts {
        match submit(session, part).await {
            Ok(id) => ids.push(id),
            Err(e @ (ClientError::Closed | ClientError::Timeout)) => {
                return Outcome::Unknown(e.to_string());
            }
            Err(e) => return Outcome::Failed(e.to_string()),
        }
    }
    Outcome::Accepted(ids)
}

/// Sends a message, again if the SMSC has certainly not accepted it.
async fn submit(session: &Session, message: SubmitSm) -> Result<String, ClientError> {
    loop {
        match session.submit(message.clone()).await {
            Ok(resp) => return Ok(resp.message_id),
            Err(ClientError::NotConnected) => session.wait_connected().await?,
            // The session waits one second before the next message.
            Err(ClientError::Rejected(CommandStatus::ESME_RTHROTTLED)) => {}
            Err(e) => return Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_is_checked() {
        let rows = parse_csv(include_str!("campaign.csv")).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1].line, 3);
        assert_eq!(rows[1].phone, "33600000002");
        assert_eq!(
            rows[1].text,
            "Your parcel arrives tomorrow, between 9 and 12"
        );

        for bad in ["33600000001", "+336,Hi", ",Hi", "336,", "336,\"Hi\""] {
            let error = parse_csv(&format!("phone,text\n336,Hi\n{bad}\n")).unwrap_err();
            assert!(error.starts_with("line 3:"), "{error}");
        }
    }

    #[cfg(feature = "testkit")]
    #[tokio::test]
    async fn each_message_is_sent_once() {
        let smsc = smppkit::testkit::MockSmsc::start().await;
        smsc.on_submit()
            .nth(2)
            .reply(CommandStatus::ESME_RTHROTTLED);
        smsc.refuse_destination("33600000005", CommandStatus::ESME_RINVDSTADR);
        let session = Client::connect(smsc.addr())
            .await
            .unwrap()
            .messages_per_second(100)
            .bind_transmitter("esme", "secret")
            .await
            .unwrap();

        // More messages than the window, and one in two parts.
        let rows: Vec<Row> = (1..=25)
            .map(|line| Row {
                line,
                phone: format!("336{line:08}"),
                text: "x".repeat(if line == 7 { 200 } else { 20 }),
            })
            .collect();
        let mut failed = Vec::new();
        let mut accepted = 0;
        run(&Arc::new(session), rows, |row, outcome| match outcome {
            Outcome::Accepted(ids) => {
                assert_eq!(ids.len(), if row.line == 7 { 2 } else { 1 });
                accepted += 1;
            }
            _ => failed.push(row.phone),
        })
        .await;

        assert_eq!(accepted, 24);
        assert_eq!(failed, ["33600000005"]);
        let mut phones: Vec<_> = smsc
            .submitted()
            .into_iter()
            .map(|m| m.destination_addr)
            .collect();
        assert_eq!(phones.len(), 25);
        phones.sort();
        phones.dedup();
        assert_eq!(phones.len(), 24);
    }
}
