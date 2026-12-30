//! Script file of `smppkit mock --script`: answers of the mock SMSC, in JSON.
//!
//! ```json
//! {
//!   "rules": [
//!     { "on": "submit_sm", "nth": 2, "answer": "ESME_RTHROTTLED" },
//!     { "on": "submit_sm", "nth": 3, "delay_ms": 5000 }
//!   ]
//! }
//! ```
//!
//! Each rule is a [`MockRule`] of the `testkit` feature:
//! - `on`: `bind`, `submit_sm`, `submit_multi`, `data_sm`, `query_sm`, `cancel_sm`,
//!   `replace_sm`, `broadcast_sm`, `enquire_link` or `unbind`.
//! - `nth` or `first`: only the nth request, or the first ones. Default: all.
//! - `delay_ms`: wait before the answer. Default: 0.
//! - `answer`: a `command_status` (`"ESME_RTHROTTLED"`, `"0x58"` or `88`),
//!   `"none"` or `"disconnect"`. Default: `"ESME_ROK"`, the normal answer.
//!
//! [`MockRule`]: smppkit::testkit::MockRule

use std::fmt;
use std::num::NonZeroU32;
use std::path::Path;
use std::time::Duration;

use serde::de::{self, Deserialize, Deserializer, Visitor};
use smppkit::codec::CommandStatus;
use smppkit::testkit::MockSmsc;

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Script {
    rules: Vec<Rule>,
}

#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    on: Request,
    nth: Option<NonZeroU32>,
    first: Option<NonZeroU32>,
    #[serde(default)]
    delay_ms: u64,
    #[serde(default)]
    answer: Answer,
}

#[derive(Debug, Clone, Copy, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum Request {
    Bind,
    SubmitSm,
    SubmitMulti,
    DataSm,
    QuerySm,
    CancelSm,
    ReplaceSm,
    BroadcastSm,
    EnquireLink,
    Unbind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    Status(CommandStatus),
    None,
    Disconnect,
}

impl Default for Answer {
    fn default() -> Self {
        Self::Status(CommandStatus::ESME_ROK)
    }
}

impl<'de> Deserialize<'de> for Answer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct AnswerVisitor;

        impl Visitor<'_> for AnswerVisitor {
            type Value = Answer;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "\"none\", \"disconnect\", or a command_status such as \
                     \"ESME_RTHROTTLED\", \"0x58\" or 88",
                )
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Answer, E> {
                match value {
                    "none" => Ok(Answer::None),
                    "disconnect" => Ok(Answer::Disconnect),
                    _ => parse_status(value)
                        .map(Answer::Status)
                        .ok_or_else(|| E::invalid_value(de::Unexpected::Str(value), &self)),
                }
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Answer, E> {
                u32::try_from(value)
                    .map(|status| Answer::Status(CommandStatus(status)))
                    .map_err(|_| E::invalid_value(de::Unexpected::Unsigned(value), &self))
            }
        }

        deserializer.deserialize_any(AnswerVisitor)
    }
}

/// Reads the name of a status, or its value in hexadecimal.
fn parse_status(text: &str) -> Option<CommandStatus> {
    if let Some(status) = CommandStatus::from_name(text) {
        return Some(status);
    }
    let digits = text.strip_prefix("0x")?;
    u32::from_str_radix(digits, 16).ok().map(CommandStatus)
}

impl Script {
    /// Reads and checks a script file. Errors give the file, and the line or the
    /// rule.
    pub fn load(path: &Path) -> Result<Self, String> {
        std::fs::read_to_string(path)
            .map_err(|e| e.to_string())
            .and_then(|json| Self::parse(&json))
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    fn parse(json: &str) -> Result<Self, String> {
        let script: Self = serde_json::from_str(json).map_err(|e| e.to_string())?;
        for (i, rule) in script.rules.iter().enumerate() {
            if rule.nth.is_some() && rule.first.is_some() {
                return Err(format!("rule {}: use either `nth` or `first`", i + 1));
            }
        }
        Ok(script)
    }

    /// Number of rules.
    pub fn len(&self) -> usize {
        self.rules.len()
    }

    /// Adds the rules to `smsc`, in the order of the file.
    pub fn apply(&self, smsc: &MockSmsc) {
        for rule in &self.rules {
            let mut mock_rule = match rule.on {
                Request::Bind => smsc.on_bind(),
                Request::SubmitSm => smsc.on_submit(),
                Request::SubmitMulti => smsc.on_submit_multi(),
                Request::DataSm => smsc.on_submit_data(),
                Request::QuerySm => smsc.on_query(),
                Request::CancelSm => smsc.on_cancel(),
                Request::ReplaceSm => smsc.on_replace(),
                Request::BroadcastSm => smsc.on_broadcast(),
                Request::EnquireLink => smsc.on_enquire_link(),
                Request::Unbind => smsc.on_unbind(),
            }
            .delay(Duration::from_millis(rule.delay_ms));
            if let Some(n) = rule.nth {
                mock_rule = mock_rule.nth(n.get());
            }
            if let Some(n) = rule.first {
                mock_rule = mock_rule.first(n.get());
            }
            match rule.answer {
                Answer::Status(status) => mock_rule.reply(status),
                Answer::None => mock_rule.no_reply(),
                Answer::Disconnect => mock_rule.disconnect(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smppkit::client::{Client, ClientError, Session};
    use smppkit::codec::{CancelSm, DataSm, QuerySm, ReplaceSm, SubmitMulti, SubmitSm};
    use std::time::Instant;

    fn answer(json: &str) -> Result<Answer, String> {
        let script = format!(r#"{{ "rules": [{{ "on": "bind", "answer": {json} }}] }}"#);
        Script::parse(&script).map(|s| s.rules[0].answer)
    }

    #[test]
    fn answers() {
        let throttled = Answer::Status(CommandStatus::ESME_RTHROTTLED);
        for (json, expected) in [
            (r#""ESME_RTHROTTLED""#, throttled),
            (
                r#""ESME_RSUBMITFAIL""#,
                Answer::Status(CommandStatus::ESME_RSUBMITFAIL),
            ),
            (r#""0x58""#, throttled),
            (r#""0x00000058""#, throttled),
            ("88", throttled),
            ("4294967295", Answer::Status(CommandStatus(u32::MAX))),
            (r#""none""#, Answer::None),
            (r#""disconnect""#, Answer::Disconnect),
        ] {
            assert_eq!(answer(json), Ok(expected), "{json}");
        }
        for json in [
            r#""ESME_RTHROTLED""#,
            r#""58""#,
            r#""0x""#,
            r#""0x1FFFFFFFF""#,
            "4294967296",
            "-1",
            "true",
        ] {
            let error = answer(json).unwrap_err();
            assert!(error.contains("expected \"none\""), "{json}: {error}");
        }
    }

    #[test]
    fn mistakes_are_reported() {
        for (rule, expected) in [
            (r#"{ "on": "submit" }"#, "unknown variant `submit`"),
            (r#"{ "nth": 1 }"#, "missing field `on`"),
            (r#"{ "on": "bind", "nht": 1 }"#, "unknown field `nht`"),
            (r#"{ "on": "bind", "nth": 0 }"#, "nonzero"),
            (r#"{ "on": "bind", "delay_ms": -1 }"#, "`-1`"),
            (
                r#"{ "on": "bind", "nth": 1, "first": 1 }"#,
                "rule 2: use either `nth` or `first`",
            ),
        ] {
            let json = format!("{{ \"rules\": [{{ \"on\": \"bind\" }},\n{rule}] }}");
            let error = Script::parse(&json).unwrap_err();
            assert!(error.contains(expected), "{rule}: {error}");
            assert!(error.contains("line 2") || error.contains("rule 2"));
        }
        let error = Script::load(Path::new("missing.json")).unwrap_err();
        assert!(error.starts_with("missing.json: "), "{error}");
    }

    async fn bind(smsc: &MockSmsc) -> Result<Session, ClientError> {
        Client::connect(smsc.addr())
            .await?
            .request_timeout(Duration::from_millis(500))
            .bind_transceiver("esme", "secret")
            .await
    }

    /// The example file, played against the client.
    #[tokio::test]
    async fn example_file() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/failures.json");
        let script = Script::load(Path::new(path)).unwrap();
        let smsc = MockSmsc::start().await;
        script.apply(&smsc);
        let submit = |session: Session| async move {
            let result = session.submit(SubmitSm::new("1", "2", b"hi")).await;
            (session, result)
        };

        assert!(matches!(
            bind(&smsc).await,
            Err(ClientError::BindFailed(CommandStatus::ESME_RBINDFAIL))
        ));
        let session = bind(&smsc).await.unwrap();
        let (session, first) = submit(session).await;
        first.unwrap();
        let (session, second) = submit(session).await;
        assert!(matches!(
            second,
            Err(ClientError::Rejected(CommandStatus::ESME_RTHROTTLED))
        ));
        let start = Instant::now();
        let (session, third) = submit(session).await;
        third.unwrap();
        assert!(start.elapsed() >= Duration::from_millis(200));
        let (session, fourth) = submit(session).await;
        assert!(matches!(fourth, Err(ClientError::Timeout)));
        let (_, fifth) = submit(session).await;
        assert!(matches!(fifth, Err(ClientError::Closed)));

        // The application connects again, and everything works.
        let session = bind(&smsc).await.unwrap();
        submit(session).await.1.unwrap();
    }

    #[tokio::test]
    async fn first_and_the_other_requests() {
        let script = r#"{ "rules": [
            { "on": "submit_sm", "first": 2, "answer": "0x400" },
            { "on": "unbind", "answer": 8 },
            { "on": "enquire_link", "answer": "none" }
        ] }"#;
        let smsc = MockSmsc::start().await;
        Script::parse(script).unwrap().apply(&smsc);

        let session = bind(&smsc).await.unwrap();
        for accepted in [false, false, true] {
            let result = session.submit(SubmitSm::new("1", "2", b"hi")).await;
            match result {
                Ok(_) => assert!(accepted),
                Err(ClientError::Rejected(CommandStatus(0x400))) => assert!(!accepted),
                Err(e) => panic!("{e}"),
            }
        }
        assert!(matches!(
            session.unbind().await,
            Err(ClientError::Rejected(CommandStatus::ESME_RSYSERR))
        ));

        let session = Client::connect(smsc.addr())
            .await
            .unwrap()
            .enquire_link_interval(Duration::from_millis(20))
            .request_timeout(Duration::from_millis(100))
            .bind_transceiver("esme", "secret")
            .await
            .unwrap();
        let delivers = session.delivers();
        let closed = tokio::time::timeout(Duration::from_secs(5), delivers.recv());
        assert_eq!(closed.await.unwrap(), None);
    }

    #[tokio::test]
    async fn data_sm_rules() {
        let script = r#"{ "rules": [{ "on": "data_sm", "answer": "ESME_RTHROTTLED" }] }"#;
        let smsc = MockSmsc::start().await;
        Script::parse(script).unwrap().apply(&smsc);
        let session = bind(&smsc).await.unwrap();
        session.submit(SubmitSm::new("1", "2", "hi")).await.unwrap();
        assert!(matches!(
            session.submit_data(DataSm::new("1", "2", "hi")).await,
            Err(ClientError::Rejected(CommandStatus::ESME_RTHROTTLED))
        ));
    }

    #[tokio::test]
    async fn message_request_rules() {
        let script = r#"{ "rules": [
            { "on": "query_sm", "answer": 1 },
            { "on": "cancel_sm", "answer": 2 },
            { "on": "replace_sm", "answer": 3 },
            { "on": "submit_multi", "answer": 4 }
        ] }"#;
        let smsc = MockSmsc::start().await;
        Script::parse(script).unwrap().apply(&smsc);
        let session = bind(&smsc).await.unwrap();
        let multi = SubmitMulti::from_message(SubmitSm::new("1", "", "hi"), ["2"]);
        for (result, expected) in [
            (session.query(QuerySm::default()).await.map(drop), 1),
            (session.cancel(CancelSm::default()).await, 2),
            (session.replace(ReplaceSm::default()).await, 3),
            (session.submit_multi(multi).await.map(drop), 4),
        ] {
            let Err(ClientError::Rejected(CommandStatus(status))) = result else {
                panic!("{result:?}");
            };
            assert_eq!(status, expected);
        }
    }
}
