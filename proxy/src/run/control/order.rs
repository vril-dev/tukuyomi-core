//! The orders that a connection hands to the main loop: the line that a client sends, what it asks for, and the
//! orders, each of which holds the channel that its answer is sent back on.

use serde::Deserialize;
use tokio::sync::oneshot;
use tukuyomi_kernel::Engine;

use super::answer::{Answer, Outcome, Reloaded, reload_line, switch_line};
use crate::config::{MAX_NAME, name_ok};
use crate::inbound::conn::Setup;
use crate::log::Log;
use crate::rules::bundle::Fingerprint;

/// The pages that an answer about the upstream groups may be asked for: 0 up to this number, not including it.
const PAGES: u8 = 64;

/// The name of an upstream group as a line gives it: 1 to `MAX_NAME` letters, digits, `-` and `_`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::run) struct GroupName {
    bytes: [u8; MAX_NAME],
    len: usize,
}

impl GroupName {
    /// The name that `text` is, if it has the form of the name of a group.
    pub(in crate::run) fn parse(text: &str) -> Option<GroupName> {
        if !name_ok(text) {
            return None;
        }
        let mut bytes = [0; MAX_NAME];
        bytes
            .get_mut(..text.len())?
            .copy_from_slice(text.as_bytes());
        Some(GroupName {
            bytes,
            len: text.len(),
        })
    }

    pub(in crate::run) fn as_str(&self) -> &str {
        self.bytes
            .get(..self.len)
            .and_then(|name| std::str::from_utf8(name).ok())
            .unwrap_or_default()
    }
}

/// A request to switch an engine, and where its answer goes.
pub(in crate::run) struct SwitchOrder {
    pub(super) engine: Engine,
    pub(super) expect: Fingerprint,
    pub(super) reply: oneshot::Sender<Answer>,
}

impl SwitchOrder {
    /// The engine to switch.
    pub(in crate::run) fn engine(&self) -> Engine {
        self.engine
    }

    /// The generation the client expects the store to choose for the engine.
    pub(in crate::run) fn expect(&self) -> Fingerprint {
        self.expect
    }

    /// Answers the client, and writes the record line of the order. `serving` is the generation that serves the engine
    /// now, none if the engine does not run.
    pub(in crate::run) fn finish(
        self,
        outcome: Outcome,
        reason: Option<&'static str>,
        serving: Option<Fingerprint>,
        log: &Log,
    ) {
        log.line(&switch_line(self.expect, outcome, reason, serving));
        let _ = self.reply.send(Answer::Switch {
            outcome,
            reason,
            generation: serving,
        });
    }
}

/// A request to read the configuration again with a managed version, and where its answer goes.
pub(in crate::run) struct ReloadOrder {
    pub(super) managed: [u8; 32],
    pub(super) reply: oneshot::Sender<Answer>,
}

impl ReloadOrder {
    /// The name of the version the configuration is to be read with.
    pub(in crate::run) fn managed(&self) -> [u8; 32] {
        self.managed
    }

    /// Answers the client, and writes the record line of the order. `setup` is the setup in force now.
    pub(in crate::run) fn finish(self, reloaded: Reloaded, setup: &Setup, log: &Log) {
        log.line(&reload_line(self.managed, &reloaded));
        let _ = self.reply.send(Answer::reload(reloaded, setup));
    }
}

/// What a connection asks of the main loop.
pub(in crate::run) enum Order {
    Status(oneshot::Sender<Answer>),
    Switch(SwitchOrder),
    Reload(ReloadOrder),
    /// The groups of the configuration in force, at this page.
    Upstreams(u8, oneshot::Sender<Answer>),
    /// The servers of the group of this name, at this page.
    Servers(GroupName, u8, oneshot::Sender<Answer>),
}

/// What a line asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ask {
    Status,
    /// A switch of the engine (the default engine if the line names none) for the generation that the store is
    /// expected to choose for it.
    Switch(Option<Engine>, Fingerprint),
    /// A reading of the configuration with the managed version of this name.
    Reload([u8; 32]),
    /// The groups of the configuration, at this page (0 to 63).
    Upstreams(u8),
    /// The servers of the group, at this page (0 to 63).
    Servers(GroupName, u8),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    op: String,
    expect: Option<String>,
    managed: Option<String>,
    engine: Option<String>,
    /// A whole number: a line with a page that is not one (negative, with a fraction, or text) is not read.
    page: Option<u64>,
    group: Option<String>,
}

/// The page that `number` names: 0 up to 63.
fn page_of(number: u64) -> Result<u8, &'static str> {
    u8::try_from(number)
        .ok()
        .filter(|page| *page < PAGES)
        .ok_or("bad page")
}

/// What the line asks for, or the word that says why it is not a request. A name is 64 lowercase hexadecimal digits,
/// an engine is `coraza` or `modsecurity`, a group is named by the form of the name of a group, and a page is a whole
/// number from 0 to 63.
pub(super) fn parse(line: &[u8]) -> Result<Ask, &'static str> {
    const MALFORMED: &str = "malformed request";
    let raw: Raw = serde_json::from_slice(line).map_err(|_| MALFORMED)?;
    match (
        raw.op.as_str(),
        raw.expect,
        raw.managed,
        raw.engine,
        raw.page,
        raw.group,
    ) {
        ("status", None, None, None, None, None) => Ok(Ask::Status),
        ("switch", Some(expect), None, engine, None, None) => {
            let expect = Fingerprint::from_hex(expect.as_bytes()).ok_or("bad expect")?;
            let engine = engine
                .map(|name| Engine::parse(&name).ok_or("bad engine"))
                .transpose()?;
            Ok(Ask::Switch(engine, expect))
        }
        ("reload", None, Some(managed), None, None, None) => {
            Fingerprint::from_hex(managed.as_bytes())
                .map(|name| Ask::Reload(name.bytes()))
                .ok_or("bad managed")
        }
        ("upstreams", None, None, None, Some(page), None) => Ok(Ask::Upstreams(page_of(page)?)),
        ("servers", None, None, None, Some(page), Some(group)) => {
            let group = GroupName::parse(&group).ok_or("bad group")?;
            Ok(Ask::Servers(group, page_of(page)?))
        }
        ("status" | "switch" | "reload" | "upstreams" | "servers", ..) => Err(MALFORMED),
        _ => Err("unknown op"),
    }
}
