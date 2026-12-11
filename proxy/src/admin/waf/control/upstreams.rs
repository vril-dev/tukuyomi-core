//! The questions of the client of the control socket about the upstream groups of the proxy: `upstreams`, the groups
//! of the configuration in force, and `servers`, the servers of one group (`run::control` has the lines and what the
//! answers say). Each is one question, as a status is, and it is asked again once after 250 ms when the proxy has no
//! place for it; a proxy that has none then is `Asked::Busy`.
//!
//! An answer is taken only if it has every field it has to have and every value is in the range that the proxy gives
//! it: the number of groups 1 to 64 and of servers 1 to 64, the number of pages 1 to 64, the page 0 to 63 (and the
//! page that was asked for), at most 16 groups or 7 servers to a page, the index of a server below the number of
//! servers, its weight 1 to 100, `weight_override` 1 to 100 or `null`, `max_fails` 0 to 100, `drain` a boolean,
//! `fail_timeout_ms` 1 ms to 3600 s, `excluded_ms` 0 to 3600 s, `health` `null` or `{"down","streak","status",
//! "reason","checked_ms"}` with `down` a boolean, `streak` 0 to 100, `status` 100 to 599 or `null`, `reason` one of the
//! seven words or `null` and `checked_ms` a number or `null` (the two are `null` together), a name of the form of the
//! name of a group (and the one that was asked for), a `balance` that is one of the three words, an address that is an
//! IP address and a port, `config` 64 lowercase digits and `managed` such digits or `null`; `weight_override`, `drain`
//! and `health` are there in every server, and so are the five keys of a `health`. A field that the client does not
//! know is left out, so that a proxy that has more of them (for a later
//! version) is still read. A line that is not an answer is a refusal of the proxy when it is `{"result":"error",
//! "reason":..}` with `malformed request` or `unknown op`, which is what a proxy that does not know the question says
//! to a line that the client made right (`Asked::Older`; a proxy of an older version does not read the keys `page` and
//! `group`, and says `malformed request` before it looks at the op), and `unknown group` for a `servers` question
//! (`Asked::Unknown`). Any other line, and no line, is `Asked::Unreachable`.

use std::net::SocketAddr;
use std::thread::sleep;

use serde::Deserialize;
use serde_json::{Value, json};

use super::{ASK_AGAIN, Control, Heard};
use crate::config::{MAX_MS, MAX_SERVERS, name_ok};
use crate::rules::bundle::{Fingerprint, hex};

/// The most groups of a configuration, the most servers of a group, and the most pages that an answer may be asked
/// for.
const MAX_GROUPS: u32 = 64;
const MAX_GROUP_SERVERS: u32 = 64;
const PAGES: u32 = 64;
const _: () = assert!(MAX_GROUP_SERVERS as usize == MAX_SERVERS);
/// The most groups of an answer of the groups and servers of an answer of the servers.
const GROUP_ROWS: usize = 16;
const SERVER_ROWS: usize = 7;
/// The words of the `balance` of a group.
const BALANCES: [&str; 3] = ["round_robin", "least_conn", "hash"];
/// The words of the `reason` of the last check of a server, and the most checks in a row that its `streak` counts.
const REASONS: [&str; 7] = [
    "ok", "status", "connect", "send", "head", "invalid", "timeout",
];
const MOST_IN_A_ROW: u32 = 100;

/// What a question about the groups found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked<T> {
    /// The answer of the proxy. It is boxed: the pages are much larger than the other cases.
    Answer(Box<T>),
    /// The proxy takes the connection and closes it without an answer: it has no place for it just now.
    Busy,
    /// The proxy cannot be reached, or what it says is not an answer.
    Unreachable,
    /// The proxy does not know the question: it is of an older version.
    Older,
    /// The proxy has no group of the name that was asked for.
    Unknown,
}

/// Which configuration an answer was read from, and when.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mark {
    /// The SHA-256 of the main file in force.
    pub config: [u8; 32],
    /// The name of the managed version in force.
    pub managed: Option<[u8; 32]>,
    /// The readings of the configuration file again that have replaced the configuration since the proxy started.
    pub replaced: u64,
    /// The milliseconds since the proxy started.
    pub uptime_ms: u64,
}

/// A group in an answer of the groups.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupLine {
    pub name: String,
    pub balance: &'static str,
    pub servers: u32,
    pub usable: u32,
    pub in_progress: u64,
}

/// The answer to `upstreams`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupsPage {
    pub groups: u32,
    pub pages: u32,
    pub page: u32,
    pub mark: Mark,
    pub upstreams: Vec<GroupLine>,
}

/// A server in an answer of the servers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerLine {
    pub index: u32,
    pub address: SocketAddr,
    pub weight: u32,
    pub weight_override: Option<u32>,
    pub backup: bool,
    pub max_fails: u32,
    pub fail_timeout_ms: u64,
    pub drain: bool,
    pub usable: bool,
    pub excluded_ms: u64,
    pub fails: u32,
    pub in_progress: u64,
    /// What the checks of the group have found of the server; none if the group has no checks.
    pub health: Option<HealthLine>,
}

/// What the checks have found of a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HealthLine {
    pub down: bool,
    pub streak: u32,
    pub status: Option<u16>,
    pub reason: Option<&'static str>,
    pub checked_ms: Option<u64>,
}

/// The answer to `servers`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServersPage {
    pub group: String,
    pub balance: &'static str,
    pub servers: u32,
    pub pages: u32,
    pub page: u32,
    pub mark: Mark,
    pub entries: Vec<ServerLine>,
}

impl GroupsPage {
    /// The page as the proxy sent it, but for the fields that the client does not know.
    pub fn json(&self) -> Value {
        json!({
            "groups": self.groups,
            "pages": self.pages,
            "page": self.page,
            "config": hex(&self.mark.config),
            "managed": self.mark.managed.map(|name| hex(&name)),
            "replaced": self.mark.replaced,
            "uptime_ms": self.mark.uptime_ms,
            "upstreams": self.upstreams.iter().map(|group| json!({
                "name": group.name,
                "balance": group.balance,
                "servers": group.servers,
                "usable": group.usable,
                "in_progress": group.in_progress,
            })).collect::<Vec<_>>(),
        })
    }
}

impl ServersPage {
    /// The page as the proxy sent it, but for the fields that the client does not know.
    pub fn json(&self) -> Value {
        json!({
            "group": self.group,
            "balance": self.balance,
            "servers": self.servers,
            "pages": self.pages,
            "page": self.page,
            "config": hex(&self.mark.config),
            "managed": self.mark.managed.map(|name| hex(&name)),
            "replaced": self.mark.replaced,
            "uptime_ms": self.mark.uptime_ms,
            "entries": self.entries.iter().map(|server| json!({
                "index": server.index,
                "address": server.address.to_string(),
                "weight": server.weight,
                "weight_override": server.weight_override,
                "backup": server.backup,
                "max_fails": server.max_fails,
                "fail_timeout_ms": server.fail_timeout_ms,
                "drain": server.drain,
                "usable": server.usable,
                "excluded_ms": server.excluded_ms,
                "fails": server.fails,
                "in_progress": server.in_progress,
                "health": server.health.as_ref().map(|health| json!({
                    "down": health.down,
                    "streak": health.streak,
                    "status": health.status,
                    "reason": health.reason,
                    "checked_ms": health.checked_ms,
                })),
            })).collect::<Vec<_>>(),
        })
    }
}

#[derive(Deserialize)]
struct GroupsLine {
    groups: u32,
    pages: u32,
    page: u32,
    config: String,
    /// 64 digits, or `null` for a configuration without `managed`. The key is there in every answer.
    #[serde(deserialize_with = "Option::deserialize")]
    managed: Option<String>,
    replaced: u64,
    uptime_ms: u64,
    upstreams: Vec<GroupRow>,
}

#[derive(Deserialize)]
struct GroupRow {
    name: String,
    balance: String,
    servers: u32,
    usable: u32,
    in_progress: u64,
}

#[derive(Deserialize)]
struct ServersLine {
    group: String,
    balance: String,
    servers: u32,
    pages: u32,
    page: u32,
    config: String,
    #[serde(deserialize_with = "Option::deserialize")]
    managed: Option<String>,
    replaced: u64,
    uptime_ms: u64,
    entries: Vec<ServerRow>,
}

#[derive(Deserialize)]
struct ServerRow {
    index: u32,
    address: String,
    weight: u32,
    /// 1 to 100, or `null` for none. The key is there in every answer.
    #[serde(deserialize_with = "Option::deserialize")]
    weight_override: Option<u32>,
    backup: bool,
    max_fails: u32,
    fail_timeout_ms: u64,
    drain: bool,
    usable: bool,
    excluded_ms: u64,
    fails: u32,
    in_progress: u64,
    /// `null` for a group without checks. The key is there in every answer.
    #[serde(deserialize_with = "Option::deserialize")]
    health: Option<HealthRow>,
}

#[derive(Deserialize)]
struct HealthRow {
    down: bool,
    streak: u32,
    #[serde(deserialize_with = "Option::deserialize")]
    status: Option<u16>,
    #[serde(deserialize_with = "Option::deserialize")]
    reason: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    checked_ms: Option<u64>,
}

impl HealthRow {
    /// The health that these fields make, if every value is in its range.
    fn line(self) -> Option<HealthLine> {
        let reason = match self.reason {
            Some(text) => Some(REASONS.iter().copied().find(|word| *word == text)?),
            None => None,
        };
        ensure(
            self.streak <= MOST_IN_A_ROW
                && self
                    .status
                    .is_none_or(|status| (100..=599).contains(&status))
                && reason.is_none() == self.checked_ms.is_none(),
        )?;
        Some(HealthLine {
            down: self.down,
            streak: self.streak,
            status: self.status,
            reason,
            checked_ms: self.checked_ms,
        })
    }
}

/// A line of the proxy that is no answer: `{"result":"error","reason":..}`.
#[derive(Deserialize)]
struct Refusal {
    result: String,
    reason: String,
}

/// The mark that these fields make, if the digits are 64 lowercase digits.
fn mark_of(config: &str, managed: Option<&str>, replaced: u64, uptime_ms: u64) -> Option<Mark> {
    Some(Mark {
        config: Fingerprint::from_hex(config.as_bytes())?.bytes(),
        managed: match managed {
            Some(name) => Some(Fingerprint::from_hex(name.as_bytes())?.bytes()),
            None => None,
        },
        replaced,
        uptime_ms,
    })
}

/// The word of `BALANCES` that `text` is.
fn balance_of(text: &str) -> Option<&'static str> {
    BALANCES.iter().copied().find(|word| *word == text)
}

/// `Some` if `fine`: for a check that ends a function with `?`.
fn ensure(fine: bool) -> Option<()> {
    fine.then_some(())
}

/// The answer to `upstreams` for `page` that `line` holds, by the rules of the module documentation.
fn groups_of(line: &[u8], page: u8) -> Option<GroupsPage> {
    let line: GroupsLine = serde_json::from_slice(line).ok()?;
    ensure(
        (1..=MAX_GROUPS).contains(&line.groups)
            && (1..=PAGES).contains(&line.pages)
            && line.page == u32::from(page)
            && line.upstreams.len() <= GROUP_ROWS,
    )?;
    let upstreams = line
        .upstreams
        .into_iter()
        .map(|row| {
            ensure(
                name_ok(&row.name)
                    && (1..=MAX_GROUP_SERVERS).contains(&row.servers)
                    && row.usable <= row.servers,
            )?;
            Some(GroupLine {
                balance: balance_of(&row.balance)?,
                name: row.name,
                servers: row.servers,
                usable: row.usable,
                in_progress: row.in_progress,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(GroupsPage {
        groups: line.groups,
        pages: line.pages,
        page: line.page,
        mark: mark_of(
            &line.config,
            line.managed.as_deref(),
            line.replaced,
            line.uptime_ms,
        )?,
        upstreams,
    })
}

/// The answer to `servers` for `group` and `page` that `line` holds, by the rules of the module documentation.
fn servers_of(line: &[u8], group: &str, page: u8) -> Option<ServersPage> {
    let line: ServersLine = serde_json::from_slice(line).ok()?;
    ensure(
        line.group == group
            && (1..=MAX_GROUP_SERVERS).contains(&line.servers)
            && (1..=PAGES).contains(&line.pages)
            && line.page == u32::from(page)
            && line.entries.len() <= SERVER_ROWS,
    )?;
    let servers = line.servers;
    let entries = line
        .entries
        .into_iter()
        .map(|row| {
            ensure(
                row.index < servers
                    && (1..=100).contains(&row.weight)
                    && row
                        .weight_override
                        .is_none_or(|weight| (1..=100).contains(&weight))
                    && row.max_fails <= 100
                    && (1..=MAX_MS).contains(&row.fail_timeout_ms)
                    && row.excluded_ms <= MAX_MS,
            )?;
            Some(ServerLine {
                index: row.index,
                address: row.address.parse().ok()?,
                weight: row.weight,
                weight_override: row.weight_override,
                backup: row.backup,
                max_fails: row.max_fails,
                fail_timeout_ms: row.fail_timeout_ms,
                drain: row.drain,
                usable: row.usable,
                excluded_ms: row.excluded_ms,
                fails: row.fails,
                in_progress: row.in_progress,
                health: match row.health {
                    Some(health) => Some(health.line()?),
                    None => None,
                },
            })
        })
        .collect::<Option<Vec<_>>>()?;
    Some(ServersPage {
        group: line.group,
        balance: balance_of(&line.balance)?,
        servers: line.servers,
        pages: line.pages,
        page: line.page,
        mark: mark_of(
            &line.config,
            line.managed.as_deref(),
            line.replaced,
            line.uptime_ms,
        )?,
        entries,
    })
}

/// What a line that is no answer says: a proxy that does not know the question, or has no such group, or nothing
/// that is the proxy's.
fn refusal_of<T>(line: &[u8], group_asked: bool) -> Asked<T> {
    let Ok(Refusal { result, reason }) = serde_json::from_slice(line) else {
        return Asked::Unreachable;
    };
    match (result.as_str(), reason.as_str()) {
        ("error", "malformed request" | "unknown op") => Asked::Older,
        ("error", "unknown group") if group_asked => Asked::Unknown,
        _ => Asked::Unreachable,
    }
}

impl Control {
    /// The groups of the configuration of the proxy, at `page` (0 to 63), 16 to a page.
    pub fn upstreams(&self, page: u8) -> Asked<GroupsPage> {
        let request = format!("{{\"op\":\"upstreams\",\"page\":{page}}}\n");
        self.question(&request, false, |line| groups_of(line, page))
    }

    /// The servers of the group `group` (the form of the name of a group) of the proxy, at `page` (0 to 63), 7 to a
    /// page.
    pub fn servers(&self, group: &str, page: u8) -> Asked<ServersPage> {
        let request = format!(
            "{}\n",
            json!({"op": "servers", "group": group, "page": page})
        );
        self.question(&request, true, |line| servers_of(line, group, page))
    }

    /// One question, asked again once after `ASK_AGAIN` when the proxy has no place for it. `read` makes the answer
    /// of a line, if it is one; `group_asked`: the question names a group.
    fn question<T>(
        &self,
        request: &str,
        group_asked: bool,
        read: impl Fn(&[u8]) -> Option<T>,
    ) -> Asked<T> {
        let mut heard = self.ask(request, self.ask_wait);
        if matches!(heard, Heard::Closed) {
            sleep(ASK_AGAIN);
            heard = self.ask(request, self.ask_wait);
        }
        match heard {
            Heard::Line(line) => match read(&line) {
                Some(answer) => Asked::Answer(Box::new(answer)),
                None => refusal_of(&line, group_asked),
            },
            Heard::Closed => Asked::Busy,
            Heard::Nothing => Asked::Unreachable,
        }
    }
}

#[cfg(test)]
mod tests;
