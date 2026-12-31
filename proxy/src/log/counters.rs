//! The numbers that the status listener shows at `/metrics`: counters that only grow while the process runs and start
//! at 0, the number of connections that are open, and the time the process started. The control socket gives some
//! of them too (`status`), and the time since the start.
//!
//! A counter is added where the event it counts is already handled, from the same value that the record of the event
//! shows, so a count and its records agree. Every label comes from a fixed list; a label that is not in its list is
//! not counted. The connections that are open are counted here as well (`Open`): a connection raises the number when
//! it starts and lowers it when it ends, however it ends. The other numbers that fall as well as rise (the bytes of
//! the byte budget in use, the inspections that wait) are not kept here: they are read from the permits and the
//! configuration when the page is asked for. The counts of the upstream groups are kept by the groups
//! (`forward::group`), and the numbers of the records that were dropped or not written by the logger (`Log`). The
//! requests that the access list or the rate limit for their `Host` turned away are counted where they are turned
//! away (`policy`), and the clients that the rate limit counts, and those it dropped for lack of room, are read
//! from it when the page is asked for (`policy::rate`). The connections of a listener with `proxy_protocol` that
//! were closed for what the first bytes were (or were not) are counted where they are closed (`inbound::session`). The
//! connection attempts of QUIC that were sent a Retry or refused, and the handshakes of QUIC that failed, are counted
//! where the accept side decides and where a handshake ends (`inbound::http3`).

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tukuyomi_kernel::Reason;

/// The values of `class` in a record of the type `request`.
const CLASSES: [&str; 7] = [
    "forwarded",
    "blocked",
    "rejected",
    "redirected",
    "answered",
    "failed",
    "closed",
];

/// One word for each reason a request cannot be inspected (`Reason` of the kernel), in the order of `reason_label`.
const REASONS: [&str; 10] = [
    "invalid",
    "queue_full",
    "unavailable",
    "wait_deadline",
    "verdict_deadline",
    "inspector_lost",
    "protocol",
    "inspector_error",
    "not_created",
    "cancelled",
];

/// One word for each thing that can become of the inspection of a response: the verdict, or why it was not made.
pub const RESPONSE_RESULTS: [&str; 11] = [
    "allowed",
    "detected",
    "blocked",
    "failed",
    "skipped_busy",
    "skipped_bypass",
    "skipped_type",
    "skipped_encoding",
    "skipped_status",
    "skipped_empty",
    "skipped_wait",
];

/// The words for the reasons a response cannot be inspected: those of `REASONS` (the kernel's), and three of the
/// proxy's own. `refused`: the kernel did not take the response; `no_answer`: the ticket was not taken or not answered
/// in time; `body_wait`: on a route that blocks, no byte of the body came before the request time was used up.
const RESPONSE_REASONS: [&str; 13] = [
    "invalid",
    "queue_full",
    "unavailable",
    "wait_deadline",
    "verdict_deadline",
    "inspector_lost",
    "protocol",
    "inspector_error",
    "not_created",
    "cancelled",
    "refused",
    "no_answer",
    "body_wait",
];

/// The word for `reason`; the codes that some reasons carry are left out.
fn reason_label(reason: Reason) -> &'static str {
    match reason {
        Reason::Invalid => "invalid",
        Reason::QueueFull => "queue_full",
        Reason::Unavailable => "unavailable",
        Reason::WaitDeadline => "wait_deadline",
        Reason::VerdictDeadline => "verdict_deadline",
        Reason::InspectorLost => "inspector_lost",
        Reason::Protocol => "protocol",
        Reason::InspectorError { .. } => "inspector_error",
        Reason::NotCreated { .. } => "not_created",
        Reason::Cancelled => "cancelled",
    }
}

/// What a rule did to a request it matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuleHit {
    /// The request was answered with the rule's status.
    Block,
    /// The rules only detect: the request went on.
    Detect,
}

impl RuleHit {
    fn label(self) -> &'static str {
        match self {
            RuleHit::Block => "block",
            RuleHit::Detect => "detect",
        }
    }
}

/// What turned a request away before its route was looked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    /// The `access` of the configuration or of a host policy.
    Access,
    /// The `rate_limit` of the configuration or of a host policy.
    RateLimit,
    /// The list of the reputation store, for the hosts that have `reputation` on.
    Reputation,
}

impl Policy {
    fn label(self) -> &'static str {
        match self {
            Policy::Access => "access",
            Policy::RateLimit => "rate_limit",
            Policy::Reputation => "reputation",
        }
    }
}

/// Why a connection to a listener with `proxy_protocol` was closed before it had a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProxyProtocolRefusal {
    /// The peer is not in `trusted_cidrs`: nothing was read from it.
    Untrusted,
    /// What the peer sent first is not a header that is accepted.
    Invalid,
    /// The header was not whole when the time of the first head ran out.
    Timeout,
    /// The peer closed the connection, or the connection failed, before the header was whole.
    Closed,
}

impl ProxyProtocolRefusal {
    fn label(self) -> &'static str {
        match self {
            ProxyProtocolRefusal::Untrusted => "untrusted",
            ProxyProtocolRefusal::Invalid => "invalid",
            ProxyProtocolRefusal::Timeout => "timeout",
            ProxyProtocolRefusal::Closed => "closed",
        }
    }
}

/// How the switch to another generation of the rules ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SwitchResult {
    Switched,
    /// The rules store did not give a generation to switch to.
    Refused,
    /// The generation was chosen but did not start, or the driver did not take the order.
    Failed,
}

impl SwitchResult {
    fn label(self) -> &'static str {
        match self {
            SwitchResult::Switched => "switched",
            SwitchResult::Refused => "refused",
            SwitchResult::Failed => "failed",
        }
    }
}

/// How the reading of the certificate and key files, or of the configuration file, again ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReloadResult {
    Replaced,
    Refused,
}

impl ReloadResult {
    fn label(self) -> &'static str {
        match self {
            ReloadResult::Replaced => "replaced",
            ReloadResult::Refused => "refused",
        }
    }
}

/// One number that only grows.
#[derive(Default)]
pub struct Counter(AtomicU64);

impl Counter {
    pub fn add(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }
}

/// The number of connections that are open now. It rises with `count` and falls when the `Counted` that `count`
/// returned is dropped.
#[derive(Default)]
pub struct Open(AtomicUsize);

impl Open {
    /// One more connection is open until the returned value is dropped.
    pub fn count(self: &Arc<Open>) -> Counted {
        self.0.fetch_add(1, Ordering::Relaxed);
        Counted(self.clone())
    }

    pub fn get(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

/// One connection that is counted in `Open`; it is taken off when this is dropped.
pub struct Counted(Arc<Open>);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Counters under a fixed list of labels.
pub struct Family<const N: usize> {
    labels: [&'static str; N],
    counts: [Counter; N],
}

impl<const N: usize> Family<N> {
    fn new(labels: [&'static str; N]) -> Family<N> {
        Family {
            labels,
            counts: std::array::from_fn(|_| Counter::default()),
        }
    }

    /// Counts one more under `label`; a label that is not in the list is not counted.
    pub fn add(&self, label: &str) {
        if let Some(at) = self.labels.iter().position(|&known| known == label) {
            self.counts[at].add();
        }
    }

    /// Every label of the list with its count, in the order of the list.
    pub fn samples(&self) -> [(&'static str, u64); N] {
        std::array::from_fn(|at| (self.labels[at], self.counts[at].get()))
    }

    /// The counts of all the labels added up.
    pub fn total(&self) -> u64 {
        self.counts
            .iter()
            .map(Counter::get)
            .fold(0, u64::saturating_add)
    }

    /// The count under `label`; 0 for a label that is not in the list.
    pub fn get(&self, label: &str) -> u64 {
        self.labels
            .iter()
            .position(|&known| known == label)
            .map_or(0, |at| self.counts[at].get())
    }
}

/// Everything the process counts for `/metrics`. Shared by the connections (through `Shared`), the signal handlers and
/// the status listener; every number is read and written one at a time.
pub struct Counters {
    /// The requests that were answered, by `class` of their record.
    pub requests: Family<7>,
    /// The requests a rule decided, by what the rule did.
    pub rule_hits: Family<2>,
    /// The requests that could not be inspected, by the reason the kernel gave.
    pub uninspectable: Family<10>,
    /// The responses of routes with `inspect_response`, by what became of the inspection (`RESPONSE_RESULTS`).
    pub responses: Family<11>,
    /// The inspected responses whose body goes on past the bytes that were inspected.
    pub responses_cut: Counter,
    /// The inspected responses whose head was larger than the inspector takes, and was cut for it.
    pub responses_head_cut: Counter,
    /// The responses that could not be inspected, by the reason (`RESPONSE_REASONS`).
    pub response_uninspectable: Family<13>,
    /// The requests turned away before their route was looked for, by what turned them away.
    pub policy_refusals: Family<3>,
    /// The connections of a listener with `proxy_protocol` that were closed before they had a request, by the reason
    /// they were closed.
    pub proxy_protocol_refusals: Family<4>,
    /// The switches to another generation of the rules, by how they ended.
    pub switches: Family<3>,
    /// The readings of the certificate files again, by how they ended.
    pub reloads: Family<2>,
    /// The readings of the configuration file again, by how they ended.
    pub config_reloads: Family<2>,
    /// The connections that were accepted.
    pub accepted: Counter,
    /// The connections that are open now.
    pub open: Arc<Open>,
    /// The TLS handshakes that failed or were not finished in time.
    pub tls_failures: Counter,
    /// The QUIC connection attempts of clients whose address was not verified that were answered with a Retry.
    pub quic_retries: Counter,
    /// The QUIC connection attempts that were refused: no permit of the connections was left, or a Retry could not be
    /// sent.
    pub quic_refusals: Counter,
    /// The QUIC handshakes that failed or were not finished in time.
    pub quic_failures: Counter,
    /// The requests of a route whose records are required that were answered with 503 for want of a place to keep
    /// their record.
    pub records_refused: Counter,
    /// When the process started, in seconds since the epoch of Unix time (`started`).
    began_unix: u64,
    /// The same moment on the clock that only goes forward, for the time since the start (`uptime`).
    began: Instant,
}

impl Counters {
    /// All numbers at 0, and the time of the start taken now.
    pub fn start() -> Counters {
        Counters {
            requests: Family::new(CLASSES),
            rule_hits: Family::new([RuleHit::Block.label(), RuleHit::Detect.label()]),
            uninspectable: Family::new(REASONS),
            responses: Family::new(RESPONSE_RESULTS),
            responses_cut: Counter::default(),
            responses_head_cut: Counter::default(),
            response_uninspectable: Family::new(RESPONSE_REASONS),
            policy_refusals: Family::new([
                Policy::Access.label(),
                Policy::RateLimit.label(),
                Policy::Reputation.label(),
            ]),
            proxy_protocol_refusals: Family::new([
                ProxyProtocolRefusal::Untrusted.label(),
                ProxyProtocolRefusal::Invalid.label(),
                ProxyProtocolRefusal::Timeout.label(),
                ProxyProtocolRefusal::Closed.label(),
            ]),
            switches: Family::new([
                SwitchResult::Switched.label(),
                SwitchResult::Refused.label(),
                SwitchResult::Failed.label(),
            ]),
            reloads: Family::new([
                ReloadResult::Replaced.label(),
                ReloadResult::Refused.label(),
            ]),
            config_reloads: Family::new([
                ReloadResult::Replaced.label(),
                ReloadResult::Refused.label(),
            ]),
            accepted: Counter::default(),
            open: Arc::new(Open::default()),
            tls_failures: Counter::default(),
            quic_retries: Counter::default(),
            quic_refusals: Counter::default(),
            quic_failures: Counter::default(),
            records_refused: Counter::default(),
            began_unix: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
            began: Instant::now(),
        }
    }

    /// A request of this `class` (the word of the record), whether or not an answer was written to it and a record is
    /// written for it.
    pub fn add_request(&self, class: &str) {
        self.requests.add(class);
    }

    pub fn add_rule_hit(&self, decision: RuleHit) {
        self.rule_hits.add(decision.label());
    }

    pub fn add_uninspectable(&self, reason: Reason) {
        self.uninspectable.add(reason_label(reason));
    }

    /// The inspection of a response came to `result`, one of `RESPONSE_RESULTS`.
    pub fn add_response(&self, result: &str) {
        self.responses.add(result);
    }

    /// A response could not be inspected, for this reason of the kernel.
    pub fn add_response_uninspectable(&self, reason: Reason) {
        self.response_uninspectable.add(reason_label(reason));
    }

    /// A response could not be inspected for a reason of the proxy: `refused`, `unavailable`, `no_answer` or
    /// `body_wait` (`RESPONSE_REASONS`).
    pub fn add_response_unanswered(&self, reason: &str) {
        debug_assert!(RESPONSE_REASONS.contains(&reason));
        self.response_uninspectable.add(reason);
    }

    pub fn add_policy_refusal(&self, policy: Policy) {
        self.policy_refusals.add(policy.label());
    }

    pub fn add_proxy_protocol_refusal(&self, why: ProxyProtocolRefusal) {
        self.proxy_protocol_refusals.add(why.label());
    }

    pub fn add_switch(&self, result: SwitchResult) {
        self.switches.add(result.label());
    }

    pub fn add_reload(&self, result: ReloadResult) {
        self.reloads.add(result.label());
    }

    pub fn add_config_reload(&self, result: ReloadResult) {
        self.config_reloads.add(result.label());
    }

    /// The requests that a rule blocked.
    pub fn blocked(&self) -> u64 {
        self.rule_hits.get(RuleHit::Block.label())
    }

    /// The readings of the configuration file again that ended as `result`.
    pub fn config_reloaded(&self, result: ReloadResult) -> u64 {
        self.config_reloads.get(result.label())
    }

    /// The time the process started, in seconds since the epoch of Unix time.
    pub fn started(&self) -> u64 {
        self.began_unix
    }

    /// The time since the process started.
    pub fn uptime(&self) -> Duration {
        self.began.elapsed()
    }
}

#[cfg(test)]
mod tests;
