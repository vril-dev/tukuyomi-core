//! The answers of the control socket: how a switch order and a reload order ended, the figures of a status answer,
//! and the line of JSON and the record line that each answer makes.

use serde::Serialize;

use super::operate::Operated;
use crate::forward::group::{GroupState, HealthState, ServerState};
use crate::inbound::conn::Setup;
use crate::rules::bundle::{Fingerprint, hex};
use crate::run::start::Refusal;

/// The groups that an answer of the groups has at most, and the servers that an answer of the servers has.
const GROUPS_PER_PAGE: usize = 16;
const SERVERS_PER_PAGE: usize = 7;

/// How a switch order ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::run) enum Outcome {
    Switched,
    Unchanged,
    Refused,
    Failed,
    Busy,
}

impl Outcome {
    fn word(self) -> &'static str {
        match self {
            Outcome::Switched => "switched",
            Outcome::Unchanged => "unchanged",
            Outcome::Refused => "refused",
            Outcome::Failed => "failed",
            Outcome::Busy => "busy",
        }
    }
}

/// How a reload order ended.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::run) enum Reloaded {
    /// The configuration was replaced: the main file and the version that the order named serve now.
    Replaced,
    /// Nothing was replaced, for the reason that the refusal gives.
    Refused(Refusal),
    /// No reading was started for the order, or its end was not waited for; the word says why.
    Busy(&'static str),
}

impl Reloaded {
    fn word(&self) -> &'static str {
        match self {
            Reloaded::Replaced => "replaced",
            Reloaded::Refused(_) => "refused",
            Reloaded::Busy(_) => "busy",
        }
    }

    /// The reason of the answer and of its record line; `replaced` has none.
    fn reason(&self) -> Option<&'static str> {
        match self {
            Reloaded::Replaced => None,
            Reloaded::Refused(refusal) => Some(refusal.reason.word()),
            Reloaded::Busy(why) => Some(why),
        }
    }
}

/// The figures of the proxy that a status answer holds besides its state: what `/metrics` shows of the same, taken
/// when the answer is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::run) struct Figures {
    /// The milliseconds since the proxy started.
    pub(in crate::run) uptime_ms: u64,
    /// The requests of every class of the records, `closed` (no answer) included, and those of a route that writes no
    /// record.
    pub(in crate::run) requests: u64,
    /// The requests that a rule blocked.
    pub(in crate::run) blocked: u64,
    /// The requests that the access list, the list of the reputation store or the rate limit turned away.
    pub(in crate::run) policy_refused: u64,
    /// The failures of the servers of every upstream group of the configuration in force.
    pub(in crate::run) upstream_failures: u64,
    /// The SHA-256 of the configuration file in force.
    pub(in crate::run) config: [u8; 32],
    /// The name of the managed version in force, for a file with `managed`.
    pub(in crate::run) managed: Option<[u8; 32]>,
    /// The `forward.resolve_timeout_ms` of the configuration in force.
    pub(in crate::run) resolve_timeout_ms: u64,
    /// The readings of the configuration file again, by how they ended.
    pub(in crate::run) config_replaced: u64,
    pub(in crate::run) config_refused: u64,
    /// The list of the reputation store, for a configuration that has a reputation store; none for one that has not.
    pub(in crate::run) reputation: Option<ReputationFigures>,
}

/// What a status answer says of the list of the reputation store. The digest, the age and whether the list is old are
/// of the same list (see `Reputation::applied_standing`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::run) struct ReputationFigures {
    /// The configuration or some host policy has `reputation` on.
    pub(in crate::run) enabled: bool,
    /// The SHA-256 of the list in use; none while no list is in use.
    pub(in crate::run) applied: Option<[u8; 32]>,
    /// The milliseconds since the store said that the list in use is the chosen one, and whether that is as old as
    /// `max_age_ms` or older; both none when no list is in use or the clock is before that time.
    pub(in crate::run) age_ms: Option<u64>,
    pub(in crate::run) stale: Option<bool>,
}

impl ReputationFigures {
    /// The key `reputation` of a status answer with its value, after a comma.
    fn member(&self) -> String {
        format!(
            ",\"reputation\":{{\"enabled\":{},\"applied\":{},\"age_ms\":{},\"stale\":{}}}",
            self.enabled,
            self.applied
                .map_or_else(|| "null".to_owned(), |name| format!("\"{}\"", hex(&name))),
            self.age_ms
                .map_or_else(|| "null".to_owned(), |ms| ms.to_string()),
            self.stale
                .map_or_else(|| "null".to_owned(), |stale| stale.to_string()),
        )
    }
}

/// Which configuration an answer about the groups was read from: the SHA-256 of the main file and the managed version
/// (64 digits, or none), how many readings of the configuration file again have replaced the configuration since the
/// proxy started (the same readings can be told apart by it, for the same file gives the same digits), and the
/// milliseconds since the proxy started (it falls when the proxy is started again).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub(in crate::run) struct Mark {
    pub(in crate::run) config: String,
    pub(in crate::run) managed: Option<String>,
    pub(in crate::run) replaced: u64,
    pub(in crate::run) uptime_ms: u64,
}

/// One group of an answer of the groups: how many servers it has, how many can be chosen, and the requests that they
/// have all together.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(in crate::run) struct GroupLine {
    name: String,
    balance: &'static str,
    servers: usize,
    usable: usize,
    in_progress: u64,
}

/// One server of an answer of the servers; the keys are those of the answer, in its order.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(in crate::run) struct ServerLine {
    index: usize,
    address: String,
    weight: i64,
    weight_override: Option<i64>,
    backup: bool,
    max_fails: u32,
    fail_timeout_ms: u64,
    drain: bool,
    usable: bool,
    excluded_ms: u64,
    fails: u32,
    in_progress: u64,
    health: Option<HealthLine>,
}

/// What the checks have found of a server, as `servers` answers it; the keys are in this order. `reason` and
/// `checked_ms` are `null` for a server that was not checked yet.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(in crate::run) struct HealthLine {
    down: bool,
    streak: u32,
    status: Option<u16>,
    reason: Option<&'static str>,
    checked_ms: Option<u64>,
}

impl From<&HealthState> for HealthLine {
    fn from(health: &HealthState) -> HealthLine {
        HealthLine {
            down: health.down,
            streak: health.streak,
            status: health.status,
            reason: health.reason,
            checked_ms: health.checked_ms,
        }
    }
}

impl From<&ServerState> for ServerLine {
    fn from(server: &ServerState) -> ServerLine {
        ServerLine {
            index: server.index,
            address: server.address.to_string(),
            weight: server.weight,
            weight_override: server.weight_override,
            backup: server.backup,
            max_fails: server.max_fails,
            fail_timeout_ms: server.fail_timeout_ms,
            drain: server.drain,
            usable: server.usable,
            excluded_ms: server.excluded_ms,
            fails: server.fails,
            in_progress: server.in_progress,
            health: server.health.as_ref().map(HealthLine::from),
        }
    }
}

/// The answer to `upstreams`: the groups of one page, in the order of the configuration.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(in crate::run) struct GroupsPage {
    groups: usize,
    pages: usize,
    page: u8,
    #[serde(flatten)]
    mark: Mark,
    upstreams: Vec<GroupLine>,
}

/// The answer to `servers`: the servers of one page of the group, in the order of the group.
#[derive(Debug, PartialEq, Eq, Serialize)]
pub(in crate::run) struct ServersPage {
    group: String,
    balance: &'static str,
    servers: usize,
    pages: usize,
    page: u8,
    #[serde(flatten)]
    mark: Mark,
    entries: Vec<ServerLine>,
}

/// The answer to a line, as the connection writes it.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::run) enum Answer {
    Status {
        /// The state of the default engine, as the status of a proxy of an older version has it (see `engines`).
        generation: Fingerprint,
        mode: &'static str,
        engine: &'static str,
        phase: &'static str,
        switching: bool,
        reloading: bool,
        ready: bool,
        figures: Figures,
        /// The engines that run, in the order of their names, with the generation each serves.
        engines: Vec<EngineLine>,
    },
    Switch {
        outcome: Outcome,
        reason: Option<&'static str>,
        /// The generation that serves the engine of the order, none if the engine does not run.
        generation: Option<Fingerprint>,
    },
    /// The answer to a reload order, with the SHA-256 of the main file and the managed version in force when it is
    /// given.
    Reload {
        reloaded: Reloaded,
        config: [u8; 32],
        managed: Option<[u8; 32]>,
    },
    Upstreams(GroupsPage),
    Servers(ServersPage),
    /// The answer to an operation on a server.
    Operated(Operated),
    Error(&'static str),
}

/// The state of one engine that runs, as a status answer shows it.
#[derive(Debug, PartialEq, Eq)]
pub(in crate::run) struct EngineLine {
    pub(in crate::run) engine: &'static str,
    pub(in crate::run) generation: Fingerprint,
    pub(in crate::run) mode: &'static str,
    pub(in crate::run) phase: &'static str,
}

/// The answer to a reload order, written by the JSON writer with its keys in this order: `config` only for `replaced`,
/// and `managed` always (`null` for none). The writer escapes the sentence of a refusal, which has names of the
/// configuration in it.
#[derive(Serialize)]
struct ReloadLine<'a> {
    result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    detail: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    config: Option<String>,
    managed: Option<String>,
}

impl Answer {
    /// The answer to a reload order that ended as `reloaded`, while `setup` is in force.
    pub(super) fn reload(reloaded: Reloaded, setup: &Setup) -> Answer {
        Answer::Reload {
            reloaded,
            config: setup.sha256,
            managed: setup.managed,
        }
    }

    /// The answer to `upstreams` for `page`: of the `groups` groups of the configuration, which `states` gives in its
    /// order, the 16 of the page, if there are so many, read as `mark` says.
    pub(in crate::run) fn upstreams<'a>(
        page: u8,
        groups: usize,
        states: impl Iterator<Item = GroupState<'a>>,
        mark: Mark,
    ) -> Answer {
        Answer::Upstreams(GroupsPage {
            groups,
            pages: groups.div_ceil(GROUPS_PER_PAGE),
            page,
            mark,
            upstreams: states
                .skip(usize::from(page) * GROUPS_PER_PAGE)
                .take(GROUPS_PER_PAGE)
                .map(|group| GroupLine {
                    name: group.name.to_owned(),
                    balance: group.balance,
                    servers: group.servers.len(),
                    usable: group.usable(),
                    in_progress: group.in_progress(),
                })
                .collect(),
        })
    }

    /// The answer to `servers` for `page`: of the servers of `group`, the 7 of the page, if there are so many, read as
    /// `mark` says.
    pub(in crate::run) fn servers(page: u8, group: &GroupState<'_>, mark: Mark) -> Answer {
        let servers = group.servers.len();
        Answer::Servers(ServersPage {
            group: group.name.to_owned(),
            balance: group.balance,
            servers,
            pages: servers.div_ceil(SERVERS_PER_PAGE),
            page,
            mark,
            entries: group
                .servers
                .iter()
                .skip(usize::from(page) * SERVERS_PER_PAGE)
                .take(SERVERS_PER_PAGE)
                .map(ServerLine::from)
                .collect(),
        })
    }

    /// The line of JSON with its line feed. Every value but the sentence of a refused reload order is a fixed word, a
    /// boolean, a number or hexadecimal digits, so the lines of a status, a switch, an operation and an error are
    /// written as they are, with nothing to escape; the answers to a reload order and to the groups are written by the
    /// JSON writer.
    pub(in crate::run) fn line(&self) -> String {
        match self {
            Answer::Status {
                generation,
                mode,
                engine,
                phase,
                switching,
                reloading,
                ready,
                figures,
                engines,
            } => format!(
                "{{\"generation\":\"{}\",\"mode\":\"{mode}\",\"engine\":\"{engine}\",\"phase\":\"{phase}\",\"switching\":{switching},\"reloading\":{reloading},\"ready\":{ready},\"uptime_ms\":{},\"requests\":{},\"blocked\":{},\"policy_refused\":{},\"upstream_failures\":{},\"config\":\"{}\",\"managed\":{},\"resolve_timeout_ms\":{},\"config_reloads\":{{\"replaced\":{},\"refused\":{}}}{},\"engines\":[{}]}}\n",
                generation.hex(),
                figures.uptime_ms,
                figures.requests,
                figures.blocked,
                figures.policy_refused,
                figures.upstream_failures,
                hex(&figures.config),
                figures
                    .managed
                    .map_or_else(|| "null".to_owned(), |name| format!("\"{}\"", hex(&name))),
                figures.resolve_timeout_ms,
                figures.config_replaced,
                figures.config_refused,
                figures
                    .reputation
                    .map_or_else(String::new, |reputation| reputation.member()),
                engines
                    .iter()
                    .map(|line| format!(
                        "{{\"engine\":\"{}\",\"generation\":\"{}\",\"mode\":\"{}\",\"phase\":\"{}\"}}",
                        line.engine,
                        line.generation.hex(),
                        line.mode,
                        line.phase
                    ))
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            Answer::Switch {
                outcome,
                reason: Some(reason),
                generation,
            } => format!(
                "{{\"result\":\"{}\",\"reason\":\"{reason}\",\"generation\":{}}}\n",
                outcome.word(),
                quoted(*generation)
            ),
            Answer::Switch {
                outcome,
                reason: None,
                generation,
            } => format!(
                "{{\"result\":\"{}\",\"generation\":{}}}\n",
                outcome.word(),
                quoted(*generation)
            ),
            Answer::Reload {
                reloaded,
                config,
                managed,
            } => {
                let line = ReloadLine {
                    result: reloaded.word(),
                    reason: reloaded.reason(),
                    detail: match reloaded {
                        Reloaded::Refused(refusal) => Some(&refusal.detail),
                        Reloaded::Replaced | Reloaded::Busy(_) => None,
                    },
                    config: matches!(reloaded, Reloaded::Replaced).then(|| hex(config)),
                    managed: managed.map(|name| hex(&name)),
                };
                written(&line)
            }
            Answer::Upstreams(page) => written(page),
            Answer::Servers(page) => written(page),
            Answer::Operated(operated) => operated.line(),
            Answer::Error(reason) => format!("{{\"result\":\"error\",\"reason\":\"{reason}\"}}\n"),
        }
    }
}

/// `value` as a line of JSON with its line feed. The writer does not fail on these fields; an empty line would not be
/// taken for an answer.
fn written(value: &impl Serialize) -> String {
    let mut text = serde_json::to_string(value).unwrap_or_default();
    text.push('\n');
    text
}

/// A generation as a JSON value: the 64 digits in quotes, or `null` for none.
fn quoted(generation: Option<Fingerprint>) -> String {
    generation.map_or_else(
        || "null".to_owned(),
        |generation| format!("\"{}\"", generation.hex()),
    )
}

/// The record line of an answer to a switch order. `serving` is the generation that serves the engine of the order
/// then, none if it does not run.
pub(super) fn switch_line(
    expect: Fingerprint,
    outcome: Outcome,
    reason: Option<&'static str>,
    serving: Option<Fingerprint>,
) -> String {
    let why = reason.map_or_else(String::new, |reason| format!(" ({reason})"));
    format!(
        "control: switch expect {}: {}{why}, serving {}",
        expect.hex(),
        outcome.word(),
        serving.map_or_else(|| "none".to_owned(), |generation| generation.hex())
    )
}

/// The record line of an answer to a reload order for the version `managed`.
pub(super) fn reload_line(managed: [u8; 32], reloaded: &Reloaded) -> String {
    let why = reloaded
        .reason()
        .map_or_else(String::new, |reason| format!(" ({reason})"));
    format!(
        "control: reload {}: {}{why}",
        hex(&managed),
        reloaded.word()
    )
}
