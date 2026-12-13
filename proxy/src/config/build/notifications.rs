//! The `notifications` object of the main file: where the notification process keeps its state (`dir`), the window
//! that it counts refusals in and the two counts that raise the alert, and the one webhook that it sends to. The
//! object is the main file's alone (a version of the managed store never has it), and it needs `status`, which the
//! process reads the counters from.
//!
//! The URL and the key of the webhook are never in the file: `url_file` and `secret_file` name files of mode 0600
//! that the process reads when it starts, and `ca_file` names the authorities that the webhook is checked against.
//! `format` is written, and never read from the other keys: `signed_json` signs the body with the key of
//! `secret_file` and has to name one, `slack` sends a body that holds a text only and has no key.

use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;

use crate::config::{ConfigError, MAX_STORE_DIR, Object, clean_abs, ensure, present};

/// The window and the cooldown when the file leaves them out.
const WINDOW_MS: u64 = 60_000;
const COOLDOWN_MS: u64 = 900_000;
/// The bounds of the window (a multiple of the 10 seconds between two looks at the counters) and of the cooldown.
const WINDOW_LEAST_MS: u64 = 10_000;
const WINDOW_MOST_MS: u64 = 3_600_000;
const COOLDOWN_LEAST_MS: u64 = 10_000;
const COOLDOWN_MOST_MS: u64 = 86_400_000;
/// The most refusals a threshold may be.
const COUNT_MOST: u64 = 1_000_000_000;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::config) struct RawNotifications {
    dir: String,
    #[serde(default, deserialize_with = "present")]
    window_ms: Option<u64>,
    active: u64,
    escalated: u64,
    #[serde(default, deserialize_with = "present")]
    cooldown_ms: Option<u64>,
    webhook: Object<RawWebhook>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWebhook {
    format: String,
    url_file: String,
    ca_file: String,
    #[serde(default, deserialize_with = "present")]
    secret_file: Option<String>,
}

/// The notifications of the main file, as they were checked. The URL and the key are not here: they are read from
/// their files by the process that sends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notifications {
    /// The directory of the state file and of the lock of the process.
    pub dir: PathBuf,
    /// The time that the refusals are counted over.
    pub window: Duration,
    /// The refusals in a window that raise the alert, and that escalate it.
    pub active: u64,
    pub escalated: u64,
    /// The time before an alert that stays the same is sent again.
    pub cooldown: Duration,
    pub webhook: Webhook,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Webhook {
    pub url_file: PathBuf,
    pub ca_file: PathBuf,
    pub format: Format,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Format {
    /// A JSON body that carries a signature in a field of the head; `secret_file` holds the key.
    SignedJson { secret_file: PathBuf },
    /// A JSON body with one text. No signature, no key: the URL is the secret.
    Slack,
}

/// A path of a file or of the directory: absolute and clean, at most 3840 bytes. `bad` is the sentence of the refusal.
fn path(text: String, bad: &'static str) -> Result<PathBuf, ConfigError> {
    let path = PathBuf::from(text);
    ensure(
        clean_abs(&path) && path.as_os_str().as_bytes().len() <= MAX_STORE_DIR,
        bad,
    )?;
    Ok(path)
}

/// `value` as a count from 1 to a thousand million.
fn count(value: u64, bad: &'static str) -> Result<u64, ConfigError> {
    ensure((1..=COUNT_MOST).contains(&value), bad)?;
    Ok(value)
}

/// Checks the object against `status`, whether the file has it. The checks are in the order of the sentences.
pub(in crate::config) fn check(
    raw: Option<Object<RawNotifications>>,
    has_status: bool,
) -> Result<Option<Notifications>, ConfigError> {
    let Some(Object(raw)) = raw else {
        return Ok(None);
    };
    ensure(has_status, "notifications requires status")?;
    let dir = path(
        raw.dir,
        "notifications dir is not an absolute clean path of at most 3840 bytes",
    )?;
    let window_ms = raw.window_ms.unwrap_or(WINDOW_MS);
    ensure(
        (WINDOW_LEAST_MS..=WINDOW_MOST_MS).contains(&window_ms) && window_ms % WINDOW_LEAST_MS == 0,
        "notifications window_ms is not a multiple of 10000 from 10000 to 3600000",
    )?;
    let active = count(raw.active, "notifications active is not 1 to 1000000000")?;
    let escalated = count(
        raw.escalated,
        "notifications escalated is not 1 to 1000000000",
    )?;
    ensure(
        escalated > active,
        "notifications escalated is not greater than active",
    )?;
    let cooldown_ms = raw.cooldown_ms.unwrap_or(COOLDOWN_MS);
    ensure(
        (COOLDOWN_LEAST_MS..=COOLDOWN_MOST_MS).contains(&cooldown_ms),
        "notifications cooldown_ms is not 10000 to 86400000",
    )?;
    let Object(webhook) = raw.webhook;
    let signed = match webhook.format.as_str() {
        "signed_json" => true,
        "slack" => false,
        _ => {
            return Err(ConfigError(
                "notifications webhook format is not signed_json or slack",
            ));
        }
    };
    ensure(
        !signed || webhook.secret_file.is_some(),
        "notifications webhook signed_json requires secret_file",
    )?;
    ensure(
        signed || webhook.secret_file.is_none(),
        "notifications webhook slack does not take secret_file",
    )?;
    let url_file = path(
        webhook.url_file,
        "notifications webhook url_file is not an absolute clean path of at most 3840 bytes",
    )?;
    let ca_file = path(
        webhook.ca_file,
        "notifications webhook ca_file is not an absolute clean path of at most 3840 bytes",
    )?;
    let format = match webhook.secret_file {
        Some(text) => Format::SignedJson {
            secret_file: path(
                text,
                "notifications webhook secret_file is not an absolute clean path of at most 3840 bytes",
            )?,
        },
        None => Format::Slack,
    };
    Ok(Some(Notifications {
        dir,
        window: Duration::from_millis(window_ms),
        active,
        escalated,
        cooldown: Duration::from_millis(cooldown_ms),
        webhook: Webhook {
            url_file,
            ca_file,
            format,
        },
    }))
}
