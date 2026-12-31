//! What two runs of the same requests show: for the request that was written, whether the edit lets it through and
//! which rules still stop it; for the sample attacks, which ones the base stopped and the edit lets through; and
//! whether the edit changed anything that was tried.

use tukuyomi_kernel::Matched;

use super::samples::Place;
use super::{Case, Decided, Fate};

/// How a request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Allow,
    /// A rule matched while the rules only detect: the same as a block, for a bundle that blocks.
    Detected,
    Block,
    /// A route of the bundle skips the inspection.
    Bypassed,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Allow => "allow",
            Kind::Detected => "detected",
            Kind::Block => "block",
            Kind::Bypassed => "bypassed",
        }
    }
}

/// What a run says of one request: numbers of the rule set only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seen {
    pub kind: Kind,
    /// The rule that decided: for a block or a detection.
    pub rule: Option<i64>,
    pub status: Option<u16>,
    /// The rules that matched besides the one that decided, in the order they matched, each once, at most 16.
    pub rules: Vec<i64>,
    /// More rules matched than are listed.
    pub more: bool,
    pub score: Option<i32>,
    pub severity: Option<u8>,
}

/// Whether no exclusion takes the rule `id` away: the rules of the CRS that add up the score and decide on the verdict
/// (949000 to 949999, 959000 to 959999 and 980000 to 980999) and the numbers that the inspector keeps for its own rules
/// (4000001 to 4000013). The screen of the candidates of a false positive has the same ranges (`ruleProblem`).
pub fn fixed(id: i64) -> bool {
    matches!(id, 949_000..=949_999 | 959_000..=959_999 | 980_000..=980_999 | 4_000_001..=4_000_013)
}

impl Seen {
    /// The numbers, among the rule that decided and the rules that matched, that no exclusion takes away (see `fixed`).
    pub fn fixed(&self) -> Vec<i64> {
        self.rule
            .iter()
            .chain(&self.rules)
            .copied()
            .filter(|&id| fixed(id))
            .collect()
    }

    /// What the fate of a request says. A rule that matched twice is listed once (ModSecurity lists some twice).
    pub fn of(fate: &Fate) -> Seen {
        let (kind, rule, status, matched) = match *fate {
            Fate::Bypassed => {
                return Seen {
                    kind: Kind::Bypassed,
                    rule: None,
                    status: None,
                    rules: Vec::new(),
                    more: false,
                    score: None,
                    severity: None,
                };
            }
            Fate::Judged(Decided::Allow, matched) => (Kind::Allow, None, None, matched),
            Fate::Judged(Decided::Detected { rule_id, status }, matched) => {
                (Kind::Detected, Some(rule_id), Some(status), matched)
            }
            Fate::Judged(Decided::Block { rule_id, status }, matched) => {
                (Kind::Block, Some(rule_id), Some(status), matched)
            }
        };
        let mut rules: Vec<i64> = Vec::new();
        for &id in matched.ids() {
            if !rules.contains(&id) {
                rules.push(id);
            }
        }
        Seen {
            kind,
            rule,
            status,
            rules,
            more: matched.more,
            // As the record of the proxy has it: a score of 0 is left out.
            score: (matched.score > 0).then_some(matched.score),
            severity: (matched.severity != Matched::NONE.severity).then_some(matched.severity),
        }
    }

    /// A rule stopped the request, or would have stopped it if the rules did not only detect.
    pub fn stopped(&self) -> bool {
        matches!(self.kind, Kind::Detected | Kind::Block)
    }
}

/// What the edit does to a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// The base stops it and the edit does not.
    Passes,
    /// Both stop it.
    StillStopped,
    /// Neither stops it: the base does not reproduce what was stopped.
    NotReproduced,
    /// The edit stops what the base did not.
    NewlyStopped,
}

impl Effect {
    pub fn name(self) -> &'static str {
        match self {
            Effect::Passes => "passes",
            Effect::StillStopped => "still_stopped",
            Effect::NotReproduced => "not_reproduced",
            Effect::NewlyStopped => "newly_stopped",
        }
    }
}

/// The two runs of one request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pair {
    pub base: Seen,
    pub edited: Seen,
}

impl Pair {
    pub fn result(&self) -> Effect {
        match (self.base.stopped(), self.edited.stopped()) {
            (true, false) => Effect::Passes,
            (true, true) => Effect::StillStopped,
            (false, false) => Effect::NotReproduced,
            (false, true) => Effect::NewlyStopped,
        }
    }

    /// The runs say different things: how it ended, the rule that decided, the rules that matched or the score.
    pub fn differs(&self) -> bool {
        let sorted = |seen: &Seen| {
            let mut rules = seen.rules.clone();
            rules.sort_unstable();
            rules
        };
        self.base.kind != self.edited.kind
            || self.base.rule != self.edited.rule
            || self.base.score != self.edited.score
            || sorted(&self.base) != sorted(&self.edited)
    }
}

/// A sample in a place, with the two runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SampleResult {
    pub name: &'static str,
    pub place: Place,
    pub pair: Pair,
}

/// What a try shows.
#[derive(Debug)]
pub struct Tried {
    /// The request that was written; `None` when the try had none.
    pub request: Option<Pair>,
    pub samples: Vec<SampleResult>,
}

impl Tried {
    /// The samples that the base stops and the edit does not, as name and place.
    pub fn newly_passing(&self) -> impl Iterator<Item = &SampleResult> {
        self.samples
            .iter()
            .filter(|s| s.pair.result() == Effect::Passes)
    }

    /// The samples that the edit stops and the base does not.
    pub fn newly_stopped(&self) -> impl Iterator<Item = &SampleResult> {
        self.samples
            .iter()
            .filter(|s| s.pair.result() == Effect::NewlyStopped)
    }

    /// The samples that the base does not stop: they say nothing about the edit.
    pub fn not_stopped_by_base(&self) -> impl Iterator<Item = &SampleResult> {
        self.samples.iter().filter(|s| !s.pair.base.stopped())
    }

    /// Whether any request that was tried has a different result with the edit.
    pub fn changed(&self) -> bool {
        self.request.as_ref().is_some_and(Pair::differs)
            || self.samples.iter().any(|s| s.pair.differs())
    }
}

/// Puts the two runs side by side. `cases` are the cases of both runs, in order, and each run has the fate of every
/// case. The case without a place is the request that was written.
pub fn compare(cases: &[Case], base: &[Fate], edited: &[Fate]) -> Tried {
    let mut request = None;
    let mut samples = Vec::new();
    for (at, case) in cases.iter().enumerate() {
        let pair = Pair {
            base: Seen::of(&base[at]),
            edited: Seen::of(&edited[at]),
        };
        match case.place {
            Some(place) => samples.push(SampleResult {
                name: case.name,
                place,
                pair,
            }),
            None => request = Some(pair),
        }
    }
    Tried { request, samples }
}
