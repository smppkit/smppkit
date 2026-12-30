//! Scripted answers of the mock SMSC.

use std::time::Duration;

use super::MockSmsc;
use crate::codec::{CommandStatus, Pdu};

/// The requests that a script can act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RequestKind {
    Bind,
    SubmitSm,
    DataSm,
    SubmitMulti,
    QuerySm,
    CancelSm,
    ReplaceSm,
    BroadcastSm,
    EnquireLink,
    Unbind,
}

impl RequestKind {
    fn of(pdu: &Pdu) -> Option<Self> {
        match pdu {
            Pdu::BindTransmitter(_) | Pdu::BindReceiver(_) | Pdu::BindTransceiver(_) => {
                Some(Self::Bind)
            }
            Pdu::SubmitSm(_) => Some(Self::SubmitSm),
            Pdu::DataSm(_) => Some(Self::DataSm),
            Pdu::SubmitMulti(_) => Some(Self::SubmitMulti),
            Pdu::QuerySm(_) => Some(Self::QuerySm),
            Pdu::CancelSm(_) => Some(Self::CancelSm),
            Pdu::ReplaceSm(_) => Some(Self::ReplaceSm),
            Pdu::BroadcastSm(_) => Some(Self::BroadcastSm),
            Pdu::EnquireLink(_) => Some(Self::EnquireLink),
            Pdu::Unbind(_) => Some(Self::Unbind),
            _ => None,
        }
    }
}

/// Which requests a rule applies to, counted from the creation of the rule.
#[derive(Debug, Clone, Copy)]
enum Which {
    All,
    Nth(u32),
    First(u32),
}

/// What the mock does with a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Action {
    Reply(CommandStatus),
    NoReply,
    Disconnect,
}

/// An [`Action`], and how long to wait before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Step {
    pub(super) delay: Duration,
    pub(super) action: Action,
}

#[derive(Debug)]
struct Rule {
    kind: RequestKind,
    which: Which,
    seen: u32,
    step: Step,
}

/// All the rules of a mock, oldest first.
#[derive(Debug, Default)]
pub(super) struct Script {
    rules: Vec<Rule>,
}

impl Script {
    /// Counts the request in every rule, and returns the step to apply: the one
    /// of the latest rule that matches, or a normal answer.
    pub(super) fn step_for(&mut self, request: &Pdu) -> Step {
        let mut step = Step {
            delay: Duration::ZERO,
            action: Action::Reply(CommandStatus::ESME_ROK),
        };
        let kind = RequestKind::of(request);
        for rule in self.rules.iter_mut().filter(|r| Some(r.kind) == kind) {
            rule.seen = rule.seen.saturating_add(1);
            let matches = match rule.which {
                Which::All => true,
                Which::Nth(n) => rule.seen == n,
                Which::First(n) => rule.seen <= n,
            };
            if matches {
                step = rule.step;
            }
        }
        step
    }
}

/// A rule of the script, being written. Obtained from [`MockSmsc::on_submit`]
/// and the other `on_*` methods.
///
/// Choose the requests with [`nth`](Self::nth) or [`first`](Self::first)
/// (default: all of them), then finish with [`reply`](Self::reply),
/// [`no_reply`](Self::no_reply) or [`disconnect`](Self::disconnect). Without one
/// of these three, the rule does nothing.
///
/// Requests are counted from the creation of the rule, on all connections
/// together. The ones that break the session rules, such as a `submit_sm` before
/// the bind, are refused as usual and do not count. When several rules match a
/// request, the latest one wins.
#[must_use = "a rule does nothing until `reply`, `no_reply` or `disconnect` is called"]
pub struct MockRule<'a> {
    smsc: &'a MockSmsc,
    kind: RequestKind,
    which: Which,
    delay: Duration,
}

impl MockRule<'_> {
    /// Applies the rule to the `n`th request only. The next one is number 1.
    ///
    /// # Panics
    ///
    /// If `n` is 0.
    pub fn nth(mut self, n: u32) -> Self {
        assert!(n > 0, "requests are counted from 1");
        self.which = Which::Nth(n);
        self
    }

    /// Applies the rule to the next `n` requests only.
    pub fn first(mut self, n: u32) -> Self {
        self.which = Which::First(n);
        self
    }

    /// Waits before the answer or the disconnection. The mock keeps handling
    /// other requests meanwhile, so a later `submit_sm` can be answered first.
    /// Only a bind or an `unbind` holds back the requests that follow it on its
    /// connection.
    pub fn delay(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    /// Answers with this status.
    ///
    /// With [`CommandStatus::ESME_ROK`] the request is accepted, which is useful
    /// after a [`delay`](Self::delay), or to go back to normal. With any other
    /// status it is refused: the message is not in [`MockSmsc::submitted`], the
    /// ESME is not bound, or stays bound after an `unbind`.
    pub fn reply(self, status: CommandStatus) {
        self.finish(Action::Reply(status));
    }

    /// Accepts the request but never answers it, as when the response is lost: a
    /// message is in [`MockSmsc::submitted`].
    pub fn no_reply(self) {
        self.finish(Action::NoReply);
    }

    /// Accepts the request, then closes the connection instead of answering: a
    /// message is in [`MockSmsc::submitted`].
    pub fn disconnect(self) {
        self.finish(Action::Disconnect);
    }

    fn finish(self, action: Action) {
        let rule = Rule {
            kind: self.kind,
            which: self.which,
            seen: 0,
            step: Step {
                delay: self.delay,
                action,
            },
        };
        self.smsc.state.lock().unwrap().script.rules.push(rule);
    }
}

/// Scripted answers, to test how an application reacts to failures.
impl MockSmsc {
    /// Scripts the answer to `submit_sm`.
    ///
    #[cfg_attr(feature = "client", doc = "```")]
    #[cfg_attr(not(feature = "client"), doc = "```ignore")]
    /// use smppkit::client::{Client, ClientError};
    /// use smppkit::codec::{CommandStatus, SubmitSm};
    /// use smppkit::testkit::MockSmsc;
    ///
    /// # #[tokio::main] async fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let smsc = MockSmsc::start().await;
    /// smsc.on_submit().nth(2).reply(CommandStatus::ESME_RTHROTTLED);
    ///
    /// let session = Client::connect(smsc.addr())
    ///     .await?
    ///     .bind_transceiver("esme", "secret")
    ///     .await?;
    /// let message = SubmitSm::new("12345", "33600000000", b"hi");
    /// session.submit(message.clone()).await?;
    /// assert!(matches!(
    ///     session.submit(message.clone()).await,
    ///     Err(ClientError::Rejected(CommandStatus::ESME_RTHROTTLED))
    /// ));
    /// session.submit(message).await?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn on_submit(&self) -> MockRule<'_> {
        self.rule(RequestKind::SubmitSm)
    }

    /// Scripts the answer to `data_sm`. A `data_sm` does not count for
    /// [`on_submit`](Self::on_submit), nor a `submit_sm` here.
    pub fn on_submit_data(&self) -> MockRule<'_> {
        self.rule(RequestKind::DataSm)
    }

    /// Scripts the answer to `submit_multi`, for all its destinations. To refuse only some
    /// of them, see [`MockSmsc::refuse_destination`].
    pub fn on_submit_multi(&self) -> MockRule<'_> {
        self.rule(RequestKind::SubmitMulti)
    }

    /// Scripts the answer to `query_sm`. An SMSC that does not handle it can answer
    /// [`CommandStatus::ESME_RINVCMDID`].
    pub fn on_query(&self) -> MockRule<'_> {
        self.rule(RequestKind::QuerySm)
    }

    /// Scripts the answer to `cancel_sm`. With an error status, nothing is cancelled.
    pub fn on_cancel(&self) -> MockRule<'_> {
        self.rule(RequestKind::CancelSm)
    }

    /// Scripts the answer to `replace_sm`. With an error status, nothing is replaced.
    pub fn on_replace(&self) -> MockRule<'_> {
        self.rule(RequestKind::ReplaceSm)
    }

    /// Scripts the answer to `broadcast_sm` (SMPP 5.0). An accepted one is in
    /// [`MockSmsc::broadcasts`].
    pub fn on_broadcast(&self) -> MockRule<'_> {
        self.rule(RequestKind::BroadcastSm)
    }

    /// Scripts the answer to `bind_transmitter`, `bind_receiver` and
    /// `bind_transceiver`, for example to refuse a password with
    /// [`CommandStatus::ESME_RINVPASWD`].
    pub fn on_bind(&self) -> MockRule<'_> {
        self.rule(RequestKind::Bind)
    }

    /// Scripts the answer to `enquire_link`, for example to simulate a dead
    /// connection with [`MockRule::no_reply`].
    pub fn on_enquire_link(&self) -> MockRule<'_> {
        self.rule(RequestKind::EnquireLink)
    }

    /// Scripts the answer to `unbind`.
    pub fn on_unbind(&self) -> MockRule<'_> {
        self.rule(RequestKind::Unbind)
    }

    fn rule(&self, kind: RequestKind) -> MockRule<'_> {
        MockRule {
            smsc: self,
            kind,
            which: Which::All,
            delay: Duration::ZERO,
        }
    }
}
