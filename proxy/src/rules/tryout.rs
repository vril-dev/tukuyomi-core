//! The try of an edit of the rules: the same requests are inspected with the rules of the base generation and with the
//! rules that the edit makes, and the two answers are compared. The try shows what an edit would change; it does not
//! show that a real request will pass, and it changes nothing in the rules store.
//!
//! A run is one inspector started on one bundle, with the requests inspected one after the other, as the trial of an
//! import does (see `trial`, whose steps and kernel it uses): every request is submitted and its verdict, with the
//! rules that matched it, is waited for. A request under a route of the bundle that skips the inspection is not
//! submitted, as the proxy does not inspect it. The run ends at the first failure, and `shutdown` is always called.
//! A `Detected` from a bundle that blocks is not believed (see `gateway::inspect::slot`): it is a failure of the run.
//!
//! The requests are made by `inbound::conn::probe` (the pasted request and, through `samples`, the sample attacks);
//! `compare` says what the two runs show.

use std::sync::atomic::AtomicBool;
use std::time::Instant;

use tukuyomi_kernel::{Config, Matched, Phase, Reason, Request, Supervisor, Verdict};

use crate::inbound::conn::probe::Probed;
use crate::rules::bundle::Mode;
use crate::rules::routes::Routes;
use crate::rules::trial::{Failed, Limits, TrialKernel, after, exchange, ready};

pub mod compare;
pub mod samples;

/// The addresses of the requests. They are documentation addresses (RFC 5737), as those of the trial.
const CLIENT: &str = "192.0.2.10";
const CLIENT_PORT: u16 = 49152;
const SERVER: &[u8] = b"192.0.2.1";
const SERVER_PORT: u16 = 80;

/// A request of the try: the form that the inspection gets, with the name that a failure and the answer give it and
/// the address of the client.
#[derive(Debug)]
pub struct Case {
    pub name: &'static str,
    /// Where the request is: a sample attack is put in the query, in the body of a form or in a cookie. `None` for the
    /// request that was written.
    pub place: Option<samples::Place>,
    /// The text of the address of the client.
    pub client: String,
    pub probed: Probed,
}

impl Case {
    /// The host that the routes of a bundle are asked about: the first field of the request is the `Host`.
    fn host(&self) -> Option<&[u8]> {
        self.probed.headers.first().map(|(_, value)| &value[..])
    }

    pub fn new(
        name: &'static str,
        place: Option<samples::Place>,
        client: Option<&str>,
        probed: Probed,
    ) -> Case {
        Case {
            name,
            place,
            client: client.unwrap_or(CLIENT).to_owned(),
            probed,
        }
    }
}

/// What the rules said of a request: a `Verdict` that is not `Uninspectable`. A request that could not be inspected
/// says nothing about the rules, and a run that has one fails, so no `Decided` can hold it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decided {
    Allow,
    Detected { rule_id: i64, status: u16 },
    Block { rule_id: i64, status: u16 },
}

impl Decided {
    /// The verdict, or why it says nothing about the rules.
    fn of(verdict: Verdict) -> Result<Decided, Reason> {
        match verdict {
            Verdict::Allow => Ok(Decided::Allow),
            Verdict::Detected { rule_id, status } => Ok(Decided::Detected { rule_id, status }),
            Verdict::Block {
                rule_id, status, ..
            } => Ok(Decided::Block { rule_id, status }),
            Verdict::Uninspectable(reason) => Err(reason),
        }
    }
}

/// What became of a request in a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// A route of the bundle skips the inspection: the request was not submitted.
    Bypassed,
    /// What the rules said, and the rules that matched.
    Judged(Decided, Matched),
}

/// The end of a run.
#[derive(Debug)]
pub struct Ran {
    /// The fate of every case in the order they were given, or why the run failed.
    pub result: Result<Vec<Fate>, Failed>,
    /// What the inspector left in `start-failure`, if it refused to start. The bytes are the inspector's own.
    pub detail: Option<Vec<u8>>,
    /// The process is gone and its directory is removed.
    pub clean: bool,
}

impl Ran {
    /// Every request got a verdict, and the inspector ended as it was asked: it is gone and its directory is removed. A run
    /// that is not clean fails the try, as the trial of an import fails (see `Finish::passed`).
    pub fn passed(&self) -> bool {
        self.result.is_ok() && self.clean
    }
}

/// Runs the cases on the kernel, whatever happens ends with `shutdown`. `mode` is what the rules of the bundle do to a
/// request they match, and `routes` are the routes of the bundle. The kernel is checked at every step for `interrupt`,
/// which a signal handler or the stop of the process sets.
pub fn run(
    kernel: &mut impl TrialKernel,
    limits: &Limits,
    routes: &Routes,
    interrupt: &AtomicBool,
    cases: &[Case],
) -> Ran {
    let result = judge(kernel, limits, routes, interrupt, cases);
    let now = Instant::now();
    let done = kernel.shutdown(after(now, limits.stop_inspect));
    let result = match result {
        Ok(_) if done.phase != Phase::Stopped => Err(Failed::NotStopped),
        other => other,
    };
    Ran {
        result,
        detail: kernel.start_detail(),
        clean: done.exit_confirmed && done.dir_removed,
    }
}

/// The run on a supervisor whose configuration is the one of the proxy except `restarts`, which is 0. The caller has
/// called `host::check`, which the supervisor requires.
pub fn run_supervised(
    mut kernel: Config,
    limits: &Limits,
    routes: &Routes,
    interrupt: &AtomicBool,
    cases: &[Case],
) -> Result<Ran, &'static str> {
    kernel.restarts = 0;
    let mut supervisor = Supervisor::new(kernel).map_err(|e| e.0)?;
    Ok(run(&mut supervisor, limits, routes, interrupt, cases))
}

fn judge(
    kernel: &mut impl TrialKernel,
    limits: &Limits,
    routes: &Routes,
    interrupt: &AtomicBool,
    cases: &[Case],
) -> Result<Vec<Fate>, Failed> {
    ready(kernel, limits, interrupt)?;
    // The requests of a run share the time of one verdict, so that the whole of it is bounded by `ready_wait`,
    // `inspect_wait` and `stop_inspect` and not by the number of the requests.
    let by = after(Instant::now(), limits.inspect_wait);
    let mut fates = Vec::with_capacity(cases.len());
    for case in cases {
        let left = by.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(Failed::NoVerdict { probe: case.name });
        }
        let limits = Limits {
            inspect_wait: left,
            ..*limits
        };
        let limits = &limits;
        if routes.matches(case.host(), &case.probed.target) {
            fates.push(Fate::Bypassed);
            continue;
        }
        let probed = &case.probed;
        let headers: Vec<(&[u8], &[u8])> = probed
            .headers
            .iter()
            .map(|(name, value)| (&name[..], &value[..]))
            .collect();
        let (verdict, matched) = exchange(
            kernel,
            limits,
            interrupt,
            case.name,
            &Request {
                client_addr: case.client.as_bytes(),
                client_port: CLIENT_PORT,
                server_addr: SERVER,
                server_port: SERVER_PORT,
                method: &probed.method,
                uri: &probed.target,
                proto: probed.proto,
                headers: &headers,
                body: &probed.body,
                body_cut: probed.cut,
            },
        )?;
        match Decided::of(verdict) {
            Err(reason) => {
                return Err(Failed::Uninspectable {
                    probe: case.name,
                    reason,
                });
            }
            // A bundle that blocks has no request that is only detected: the inspector is not believed.
            Ok(Decided::Detected { .. }) if limits.mode == Mode::Block => {
                return Err(Failed::Uninspectable {
                    probe: case.name,
                    reason: Reason::Protocol,
                });
            }
            Ok(decided) => fates.push(Fate::Judged(decided, matched)),
        }
    }
    Ok(fates)
}

#[cfg(test)]
mod tests;
