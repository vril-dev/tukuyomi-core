//! What is sent to the webhook: the notice, and its two forms.
//!
//! A notice says which of three things changed (`Kind`), to which state, from which, and, for the refusals, the count
//! of the window and the two thresholds. It holds nothing that a client chose: no path, no address, no request number,
//! no rule number, no text of the proxy and no text of an error. The same notice is the signed JSON and the Slack
//! text, and each of them is made from the words of this file only.
//!
//! `signed_json` is a JSON object of at most 4 KiB, made once for the event and sent byte for byte at every
//! attempt, with the two fields of the head `X-Tukuyomi-Timestamp` (the second of the attempt, in decimal) and
//! `X-Tukuyomi-Signature` (`v1=` and 64 lowercase hexadecimal digits). The signature is the HMAC-SHA256, with the 32
//! bytes of the key file as the key, of `v1.`, the timestamp, `.` and the body. The time of the signature is taken
//! again at every attempt and the signature made again, so that the receiver, who refuses a timestamp that is more than
//! 300 seconds from its own clock, takes a late attempt; the identifier of the event stays the same, so that it can
//! tell that an attempt is one it has seen. `slack` is `{"text": "<one sentence>"}` and nothing else: no field of the
//! head, no identifier, no signature, for the URL is the whole of what shows who sent it.

use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::hmac;
use bytes::Bytes;
use serde::Serialize;

use crate::admin::users::password::{hex, random};
use crate::config::Format;
use crate::run::delivery::files::{Unusable, key_of};
use crate::run::delivery::https::BODY_MOST;

/// The three things that are watched, and the test.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Refusals,
    Status,
    Inspector,
    Test,
}

/// The state that something is in. Each kind has its own (`Kind::allows`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum State {
    Quiet,
    Active,
    Escalated,
    Normal,
    Starting,
    Stopping,
    Unreadable,
    Up,
    Down,
    Test,
}

impl Kind {
    fn word(self) -> &'static str {
        match self {
            Kind::Refusals => "refusals",
            Kind::Status => "status",
            Kind::Inspector => "inspector",
            Kind::Test => "test",
        }
    }

    /// Whether `state` is one that this kind has.
    fn allows(self, state: State) -> bool {
        match self {
            Kind::Refusals => matches!(state, State::Quiet | State::Active | State::Escalated),
            Kind::Status => matches!(
                state,
                State::Normal | State::Starting | State::Stopping | State::Unreadable
            ),
            Kind::Inspector => matches!(state, State::Up | State::Down),
            Kind::Test => state == State::Test,
        }
    }
}

impl State {
    pub(super) fn word(self) -> &'static str {
        match self {
            State::Quiet => "quiet",
            State::Active => "active",
            State::Escalated => "escalated",
            State::Normal => "normal",
            State::Starting => "starting",
            State::Stopping => "stopping",
            State::Unreadable => "unreadable",
            State::Up => "up",
            State::Down => "down",
            State::Test => "test",
        }
    }
}

/// The numbers of a notice about the refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Counts {
    pub(super) window_ms: u64,
    pub(super) count: u64,
    pub(super) active: u64,
    pub(super) escalated: u64,
}

/// One notice: a change of state, or the same state said again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Notice {
    kind: Kind,
    previous: Option<State>,
    state: State,
    repeat: bool,
    counts: Option<Counts>,
}

impl Notice {
    /// The notice of `kind` that is now in `state`, after `previous` (none: it was not known). A repeat has the same
    /// state before and after. `None` for a notice that is never sent: a state that the kind does not have, a notice
    /// about the refusals without numbers or any other with them, a repeat of a state that is all well, a change of
    /// nothing, and the changes that say nothing (a first look that finds all well, the inspection up when it was
    /// not down).
    pub(super) fn new(
        kind: Kind,
        previous: Option<State>,
        state: State,
        repeat: bool,
        counts: Option<Counts>,
    ) -> Option<Notice> {
        let states = kind.allows(state) && previous.is_none_or(|before| kind.allows(before));
        let numbers = counts.is_some() == (kind == Kind::Refusals);
        let same = previous == Some(state);
        let said = match kind {
            Kind::Refusals => {
                previous.is_some() && (!repeat || matches!(state, State::Active | State::Escalated))
            }
            Kind::Status => {
                !(repeat && state == State::Normal)
                    && (repeat || state != State::Normal || previous.is_some())
            }
            Kind::Inspector => {
                if repeat {
                    state == State::Down
                } else {
                    state == State::Down || previous == Some(State::Down)
                }
            }
            Kind::Test => previous.is_none() && !repeat,
        };
        (states && numbers && said && repeat == same).then_some(Notice {
            kind,
            previous,
            state,
            repeat,
            counts,
        })
    }

    pub(super) fn kind(&self) -> Kind {
        self.kind
    }

    pub(super) fn state(&self) -> State {
        self.state
    }

    /// Whether the notice is the same state said again, and not a change.
    pub(super) fn repeat(&self) -> bool {
        self.repeat
    }

    /// The notice that `notify test` sends.
    pub(super) fn test() -> Notice {
        Notice {
            kind: Kind::Test,
            previous: None,
            state: State::Test,
            repeat: false,
            counts: None,
        }
    }

    /// The one English sentence of a notice, for the form `slack`.
    fn sentence(&self) -> String {
        let seconds = self.counts.map_or(0, |counts| counts.window_ms / 1000);
        let count = self.counts.map_or(0, |counts| counts.count);
        let refusals =
            |lead: &str, tail: &str| format!("{lead}{count} refusals in {seconds} seconds{tail}");
        match (self.kind, self.previous, self.state, self.repeat) {
            (Kind::Refusals, _, State::Active, false) if self.previous == Some(State::Quiet) => {
                refusals("Tukuyomi recorded ", " and the alert is active.")
            }
            (Kind::Refusals, Some(State::Quiet), State::Escalated, false) => {
                refusals("Tukuyomi recorded ", " and the alert is escalated.")
            }
            (Kind::Refusals, Some(State::Active), State::Escalated, false) => {
                refusals("The Tukuyomi alert escalated with ", ".")
            }
            (Kind::Refusals, Some(State::Escalated), State::Active, false) => {
                refusals("The Tukuyomi alert eased to active with ", ".")
            }
            (Kind::Refusals, _, State::Quiet, false) => {
                refusals("The Tukuyomi refusal alert cleared with ", ".")
            }
            (Kind::Refusals, _, State::Active, true) => {
                refusals("The Tukuyomi alert remains active with ", ".")
            }
            (Kind::Refusals, _, State::Escalated, true) => {
                refusals("The Tukuyomi alert remains escalated with ", ".")
            }
            (Kind::Status, _, State::Normal, _) => {
                "Tukuyomi proxy status is readable again.".to_owned()
            }
            (Kind::Status, _, State::Starting, false) => {
                "The Tukuyomi proxy is starting.".to_owned()
            }
            (Kind::Status, _, State::Stopping, false) => {
                "The Tukuyomi proxy is stopping.".to_owned()
            }
            (Kind::Status, _, State::Unreadable, false) => {
                "Tukuyomi proxy status cannot be read.".to_owned()
            }
            (Kind::Status, _, State::Starting, true) => {
                "The Tukuyomi proxy is still starting.".to_owned()
            }
            (Kind::Status, _, State::Stopping, true) => {
                "The Tukuyomi proxy is still stopping.".to_owned()
            }
            (Kind::Status, _, State::Unreadable, true) => {
                "Tukuyomi proxy status still cannot be read.".to_owned()
            }
            (Kind::Inspector, _, State::Down, false) => {
                "Tukuyomi inspection is unavailable.".to_owned()
            }
            (Kind::Inspector, _, State::Down, true) => {
                "Tukuyomi inspection is still unavailable.".to_owned()
            }
            (Kind::Inspector, _, State::Up, _) => {
                "Tukuyomi inspection is available again.".to_owned()
            }
            _ => "This is a Tukuyomi test notification.".to_owned(),
        }
    }
}

/// The body of the form `signed_json`, which has these fields in this order.
#[derive(Serialize)]
struct Signed<'a> {
    version: u8,
    event_id: &'a str,
    occurred_at: u64,
    kind: &'static str,
    event: &'static str,
    previous: Option<&'static str>,
    state: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    window_ms: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    escalated: Option<u64>,
}

#[derive(Serialize)]
struct Text<'a> {
    text: &'a str,
}

/// The identifier of an event: 128 random bits as 32 lowercase hexadecimal digits. `None`: no random number.
pub(super) fn event_id() -> Option<String> {
    let mut bytes = [0u8; 16];
    random(&mut bytes).then(|| hex(&bytes))
}

/// The second of the clock, or `None` for a clock that is before 1970.
pub(super) fn now() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|since| since.as_secs())
}

/// How the notices are sent: the form of the body, and for the signed one the key.
pub(super) enum Form {
    /// The key is the larger part of the form: it is kept apart.
    SignedJson(Box<hmac::Key>),
    Slack,
}

impl Form {
    /// The form for the configuration `format`, with the key read from its file.
    pub(super) fn of(format: &Format, key: Option<&[u8]>) -> Result<Form, Unusable> {
        match (format, key) {
            (Format::SignedJson { .. }, Some(digits)) => {
                let key = key_of(digits)?;
                Ok(Form::SignedJson(Box::new(hmac::Key::new(
                    hmac::HMAC_SHA256,
                    &*key,
                ))))
            }
            (Format::Slack, None) => Ok(Form::Slack),
            _ => Err(Unusable),
        }
    }

    /// The body of `notice`, made once. `id` and `occurred_at` are those of the event; the form `slack` has no use
    /// for them. `None` if the body could not be made or is over the limit.
    pub(super) fn body(&self, notice: &Notice, id: &str, occurred_at: u64) -> Option<Bytes> {
        let bytes = match self {
            Form::SignedJson(_) => {
                let counts = notice.counts;
                serde_json::to_vec(&Signed {
                    version: 1,
                    event_id: id,
                    occurred_at,
                    kind: notice.kind.word(),
                    event: match (notice.kind, notice.repeat) {
                        (Kind::Test, _) => "test",
                        (_, true) => "repeat",
                        (_, false) => "transition",
                    },
                    previous: notice.previous.map(State::word),
                    state: notice.state.word(),
                    window_ms: counts.map(|counts| counts.window_ms),
                    count: counts.map(|counts| counts.count),
                    active: counts.map(|counts| counts.active),
                    escalated: counts.map(|counts| counts.escalated),
                })
                .ok()?
            }
            Form::Slack => serde_json::to_vec(&Text {
                text: &notice.sentence(),
            })
            .ok()?,
        };
        (bytes.len() <= BODY_MOST).then(|| Bytes::from(bytes))
    }

    /// The fields of the head for one attempt at the second `at`, which the caller reads from the clock for each
    /// attempt. The form `slack` has none.
    pub(super) fn fields(&self, body: &[u8], at: u64) -> Vec<(&'static str, String)> {
        let Form::SignedJson(key) = self else {
            return Vec::new();
        };
        let stamp = at.to_string();
        vec![
            ("x-tukuyomi-signature", signature(key, &stamp, body)),
            ("x-tukuyomi-timestamp", stamp),
        ]
    }
}

/// `v1=` and the HMAC-SHA256 of `v1.<stamp>.<body>`, in lowercase hexadecimal.
fn signature(key: &hmac::Key, stamp: &str, body: &[u8]) -> String {
    let mut context = hmac::Context::with_key(key);
    context.update(b"v1.");
    context.update(stamp.as_bytes());
    context.update(b".");
    context.update(body);
    format!("v1={}", hex(context.sign().as_ref()))
}

#[cfg(test)]
mod tests;
