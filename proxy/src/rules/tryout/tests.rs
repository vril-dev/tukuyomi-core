use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use tukuyomi_kernel::{Refused, ReqId, Shutdown, Status};

use super::compare::{Effect, Kind, Pair, Seen, compare, fixed};
use super::samples::{self, Place, SAMPLES, Shape, cases, places};
use super::*;
use crate::inbound::conn::probe::{Terms, Wire, Written, probed};
use crate::rules::routes::Route;

const TERMS: Terms = Terms {
    max_head_bytes: 8192,
    max_body: 1 << 20,
    inspect_body: 16384,
};

/// A kernel that is ready at the first step and answers each request after `delay`, as it is told.
struct Fake {
    phase: Phase,
    verdicts: VecDeque<(Verdict, Matched)>,
    delay: Duration,
    waiting: Vec<(ReqId, Instant)>,
    answers: Vec<(ReqId, Verdict, Matched)>,
    sent: usize,
    shutdowns: u32,
}

impl Fake {
    fn new(verdicts: &[(Verdict, Matched)], delay: Duration) -> Fake {
        Fake {
            phase: Phase::Starting,
            verdicts: verdicts.iter().copied().collect(),
            delay,
            waiting: Vec::new(),
            answers: Vec::new(),
            sent: 0,
            shutdowns: 0,
        }
    }
}

impl TrialKernel for Fake {
    fn submit(&mut self, _: &Request<'_>) -> Result<ReqId, Refused> {
        let id = ReqId::try_from(self.sent).unwrap();
        self.sent += 1;
        self.waiting.push((id, Instant::now() + self.delay));
        Ok(id)
    }

    fn cancel(&mut self, _: ReqId) {}

    fn poll(&mut self, _: Instant) -> Vec<(ReqId, Verdict, Matched)> {
        self.phase = Phase::Ready;
        thread::sleep(Duration::from_millis(1));
        let now = Instant::now();
        while let Some(&(id, due)) = self.waiting.first() {
            if due > now {
                break;
            }
            self.waiting.remove(0);
            if let Some((verdict, matched)) = self.verdicts.pop_front() {
                self.answers.push((id, verdict, matched));
            }
        }
        std::mem::take(&mut self.answers)
    }

    fn status(&self) -> Status {
        Status {
            phase: self.phase,
            inc: 1,
            restarts: 0,
            waiting: 0,
            held: 0,
            records: 0,
        }
    }

    fn shutdown(&mut self, _: Instant) -> Shutdown {
        self.shutdowns += 1;
        Shutdown {
            results: Vec::new(),
            phase: Phase::Stopped,
            bye: true,
            exit_confirmed: true,
            dir_removed: true,
            held_left: 0,
            waiting_left: 0,
        }
    }

    fn start_detail(&self) -> Option<Vec<u8>> {
        None
    }
}

fn limits(mode: Mode) -> Limits {
    Limits {
        ready_wait: Duration::from_millis(100),
        inspect_wait: Duration::from_millis(100),
        stop_inspect: Duration::from_secs(1),
        slice: Duration::from_millis(5),
        accept_block: false,
        mode,
    }
}

fn case(host: &str, target: &str) -> Case {
    let written = Written {
        wire: Wire::H1,
        method: "GET",
        host,
        target,
        fields: &[],
        body_type: None,
        body: b"",
        engine: tukuyomi_kernel::Engine::Coraza,
    };
    Case::new("x", None, None, probed(&written, &TERMS).unwrap())
}

const ALLOW: (Verdict, Matched) = (Verdict::Allow, Matched::NONE);
const BLOCK: Verdict = Verdict::Block {
    phase: 1,
    rule_id: 949110,
    status: 403,
};

fn matched(ids: &[i64], score: i32) -> Matched {
    let mut out = Matched::NONE;
    out.count = ids.len() as u8;
    out.ids[..ids.len()].copy_from_slice(ids);
    out.score = score;
    out.severity = 2;
    out
}

// ---- a run ----

#[test]
fn a_run_gives_the_fate_of_each_request_and_a_request_under_a_route_is_not_submitted() {
    let routes = Routes::new(vec![Route::new(Some("skip.example"), "/a").unwrap()]).unwrap();
    let cases = [
        case("shop.example", "/a"),
        case("skip.example", "/a"),
        case("shop.example", "/b"),
    ];
    let mut kernel = Fake::new(&[(BLOCK, matched(&[941100], 20)), ALLOW], Duration::ZERO);
    let ran = run(
        &mut kernel,
        &limits(Mode::Block),
        &routes,
        &AtomicBool::new(false),
        &cases,
    );
    let fates = ran.result.unwrap();
    assert_eq!(
        fates[0],
        Fate::Judged(
            Decided::Block {
                rule_id: 949110,
                status: 403
            },
            matched(&[941100], 20)
        )
    );
    assert_eq!(fates[1], Fate::Bypassed);
    assert_eq!(fates[2], Fate::Judged(Decided::Allow, Matched::NONE));
    // Two were submitted, and the kernel was shut down once.
    assert_eq!((kernel.sent, kernel.shutdowns, ran.clean), (2, 1, true));
}

#[test]
fn a_request_that_could_not_be_inspected_fails_the_run_and_is_never_an_allow() {
    let cases = [case("shop.example", "/a"), case("shop.example", "/b")];
    let mut kernel = Fake::new(
        &[
            ALLOW,
            (
                Verdict::Uninspectable(Reason::VerdictDeadline),
                Matched::NONE,
            ),
        ],
        Duration::ZERO,
    );
    let ran = run(
        &mut kernel,
        &limits(Mode::Block),
        &Routes::default(),
        &AtomicBool::new(false),
        &cases,
    );
    assert!(
        matches!(
            ran.result,
            Err(Failed::Uninspectable {
                reason: Reason::VerdictDeadline,
                ..
            })
        ),
        "{:?}",
        ran.result
    );
    assert_eq!(kernel.shutdowns, 1);
}

#[test]
fn a_detection_from_a_bundle_that_blocks_is_not_believed_and_one_from_a_bundle_that_detects_is() {
    let detected = Verdict::Detected {
        rule_id: 949110,
        status: 403,
    };
    let cases = [case("shop.example", "/a")];
    let mut kernel = Fake::new(&[(detected, matched(&[941100], 20))], Duration::ZERO);
    let ran = run(
        &mut kernel,
        &limits(Mode::Block),
        &Routes::default(),
        &AtomicBool::new(false),
        &cases,
    );
    assert!(matches!(
        ran.result,
        Err(Failed::Uninspectable {
            reason: Reason::Protocol,
            ..
        })
    ));
    let mut kernel = Fake::new(&[(detected, matched(&[941100], 20))], Duration::ZERO);
    let ran = run(
        &mut kernel,
        &limits(Mode::Detect),
        &Routes::default(),
        &AtomicBool::new(false),
        &cases,
    );
    assert_eq!(
        ran.result.unwrap()[0],
        Fate::Judged(
            Decided::Detected {
                rule_id: 949110,
                status: 403
            },
            matched(&[941100], 20)
        )
    );
}

#[test]
fn the_requests_of_a_run_share_the_time_of_one_verdict_and_a_stop_ends_the_run() {
    // Each answer takes 30 ms and the time is 100 ms: one request would pass, but six of them do not.
    let cases: Vec<Case> = (0..6)
        .map(|n| case("shop.example", &format!("/{n}")))
        .collect();
    let mut kernel = Fake::new(&[ALLOW; 6], Duration::from_millis(30));
    let ran = run(
        &mut kernel,
        &limits(Mode::Block),
        &Routes::default(),
        &AtomicBool::new(false),
        &cases,
    );
    assert!(
        matches!(ran.result, Err(Failed::NoVerdict { .. })),
        "{:?}",
        ran.result
    );
    let mut kernel = Fake::new(&[ALLOW; 2], Duration::from_millis(30));
    assert!(
        run(
            &mut kernel,
            &limits(Mode::Block),
            &Routes::default(),
            &AtomicBool::new(false),
            &cases[..2]
        )
        .result
        .is_ok()
    );
    // The interrupt that the stop of the process sets ends the run, and the kernel is shut down all the same.
    let stop = AtomicBool::new(true);
    let mut kernel = Fake::new(&[ALLOW; 6], Duration::ZERO);
    let ran = run(
        &mut kernel,
        &limits(Mode::Block),
        &Routes::default(),
        &stop,
        &cases,
    );
    assert_eq!(ran.result.unwrap_err(), Failed::Interrupted);
    assert_eq!(kernel.shutdowns, 1);
    stop.store(false, Ordering::SeqCst);
}

// ---- the comparison ----

fn seen(kind: Kind, rule: Option<i64>, rules: &[i64], score: Option<i32>) -> Seen {
    Seen {
        kind,
        rule,
        status: None,
        rules: rules.to_vec(),
        more: false,
        score,
        severity: None,
    }
}

#[test]
fn what_the_edit_does_to_a_request_is_one_of_four_and_a_detection_counts_as_stopped() {
    let stopped = |kind| seen(kind, Some(949110), &[941100], Some(20));
    let open = seen(Kind::Allow, None, &[], None);
    let effect = |base: &Seen, edited: &Seen| {
        Pair {
            base: base.clone(),
            edited: edited.clone(),
        }
        .result()
    };
    assert_eq!(effect(&stopped(Kind::Block), &open), Effect::Passes);
    assert_eq!(effect(&stopped(Kind::Detected), &open), Effect::Passes);
    assert_eq!(
        effect(&stopped(Kind::Block), &stopped(Kind::Detected)),
        Effect::StillStopped
    );
    assert_eq!(effect(&open, &open), Effect::NotReproduced);
    assert_eq!(effect(&open, &stopped(Kind::Block)), Effect::NewlyStopped);
    // A request that a route skips is not stopped.
    assert_eq!(
        effect(
            &stopped(Kind::Block),
            &seen(Kind::Bypassed, None, &[], None)
        ),
        Effect::Passes
    );
    // The same rules in another order are no difference, a lower score is.
    let a = seen(Kind::Block, Some(949110), &[941100, 941110], Some(20));
    let b = seen(Kind::Block, Some(949110), &[941110, 941100], Some(20));
    assert!(
        !Pair {
            base: a.clone(),
            edited: b
        }
        .differs()
    );
    assert!(
        Pair {
            base: a.clone(),
            edited: seen(Kind::Block, Some(949110), &[941100, 941110], Some(15))
        }
        .differs()
    );
}

#[test]
fn a_run_says_a_rule_once_leaves_a_score_of_0_out_and_names_the_rules_that_no_exclusion_takes_away()
{
    let fate = Fate::Judged(
        Decided::Block {
            rule_id: 949110,
            status: 403,
        },
        matched(&[941100, 941100, 941110, 4000003], 0),
    );
    let got = Seen::of(&fate);
    assert_eq!(
        (got.kind, got.rule, got.rules.clone(), got.score),
        (
            Kind::Block,
            Some(949110),
            vec![941100, 941110, 4000003],
            None
        )
    );
    assert_eq!(got.fixed(), vec![949110, 4000003]);
    let mut many = matched(&[1; 16], 145);
    many.more = true;
    assert!(Seen::of(&Fate::Judged(Decided::Allow, many)).more);
    assert_eq!(Seen::of(&Fate::Bypassed).kind, Kind::Bypassed);
    // The ranges: the same as `ruleProblem` of the screen of the candidates.
    for (id, is) in [
        (948_999, false),
        (949_000, true),
        (949_999, true),
        (950_000, false),
        (958_999, false),
        (959_000, true),
        (959_999, true),
        (979_999, false),
        (980_000, true),
        (980_999, true),
        (981_000, false),
        (4_000_000, false),
        (4_000_001, true),
        (4_000_013, true),
        (4_000_014, false),
    ] {
        assert_eq!(fixed(id), is, "{id}");
    }
}

#[test]
fn the_two_runs_are_put_side_by_side_and_the_case_without_a_place_is_the_request_that_was_written()
{
    let cases = vec![case("shop.example", "/a"), {
        let mut sample = case("shop.example", "/a?q=1");
        sample.place = Some(Place::Query);
        sample.name = "sample";
        sample
    }];
    let blocked = Fate::Judged(
        Decided::Block {
            rule_id: 949110,
            status: 403,
        },
        matched(&[941100], 20),
    );
    let open = Fate::Judged(Decided::Allow, Matched::NONE);
    let tried = compare(&cases, &[blocked, blocked], &[open, blocked]);
    assert_eq!(
        tried.request.as_ref().map(Pair::result),
        Some(Effect::Passes)
    );
    assert_eq!(tried.samples.len(), 1);
    assert_eq!(tried.newly_passing().count(), 0);
    assert!(tried.changed());
    let same = compare(&cases, &[blocked, blocked], &[blocked, blocked]);
    assert!(!same.changed());
    let passing = compare(&cases[1..], &[blocked], &[open]);
    assert_eq!(
        passing
            .newly_passing()
            .map(|s| (s.name, s.place))
            .collect::<Vec<_>>(),
        [("sample", Place::Query)]
    );
    let none = compare(&cases[1..], &[open], &[open]);
    assert_eq!(none.not_stopped_by_base().count(), 1);
}

// ---- the samples ----

#[test]
fn the_nine_samples_are_put_in_the_query_the_form_and_a_cookie_of_a_method_that_has_a_body() {
    let terms = TERMS;
    let shape = |method| Shape {
        wire: Wire::H1,
        host: "shop.example",
        method,
        path: "/cart",
        arg: "q",
        engine: tukuyomi_kernel::Engine::Coraza,
        client: None,
    };
    assert_eq!(
        (
            SAMPLES.len(),
            places("GET"),
            places("HEAD").len(),
            places("POST").len(),
            places("DELETE").len()
        ),
        (9, vec![Place::Query, Place::Cookie], 2, 3, 3)
    );
    let get = cases(&shape("GET"), &terms).unwrap();
    let post = cases(&shape("POST"), &terms).unwrap();
    assert_eq!((get.len(), post.len()), (18, 27));
    // The first sample, in the three places, as a client sends it.
    let first = &post[..3];
    assert_eq!(
        first.iter().map(|c| c.place).collect::<Vec<_>>(),
        [Some(Place::Query), Some(Place::Form), Some(Place::Cookie)]
    );
    assert_eq!(
        &first[0].probed.target[..],
        b"/cart?q=1%27%20or%20%271%27%3D%271%27%20--%20"
    );
    assert_eq!(
        (&first[1].probed.target[..], &first[1].probed.body[..]),
        (
            &b"/cart"[..],
            &b"q=1%27%20or%20%271%27%3D%271%27%20--%20"[..]
        )
    );
    let cookie = first[2]
        .probed
        .headers
        .iter()
        .find(|(name, _)| &name[..] == b"Cookie")
        .unwrap();
    // The head check takes the blanks off the end of a value, as it does for a request that came in.
    assert_eq!(&cookie.1[..], b"q=1' or '1'='1' --");
    // Every request has the host, a user agent and an accept, so that the rules of the CRS add nothing for their absence.
    for one in get.iter().chain(&post) {
        let names: Vec<_> = one
            .probed
            .headers
            .iter()
            .map(|(name, _)| name.to_vec())
            .collect();
        assert_eq!(names[0], b"Host");
        assert!(names.contains(&b"User-Agent".to_vec()) && names.contains(&b"Accept".to_vec()));
    }
    // A name for the samples is the name of the argument and of the cookie.
    let mut named = shape("POST");
    named.arg = "user.name";
    let got = cases(&named, &terms).unwrap();
    assert!(got[0].probed.target.starts_with(b"/cart?user.name="));
}

#[test]
fn a_run_that_got_every_verdict_but_did_not_end_cleanly_is_not_passed() {
    let cases = [case("shop.example", "/a")];
    let mut kernel = Fake::new(&[ALLOW], Duration::ZERO);
    let ran = run(
        &mut kernel,
        &limits(Mode::Block),
        &Routes::default(),
        &AtomicBool::new(false),
        &cases,
    );
    assert!(ran.passed());
    // The inspector is gone and its directory is not removed, or the exit is not confirmed.
    let mut left = Ran {
        result: ran.result,
        detail: None,
        clean: false,
    };
    assert!(!left.passed());
    left.clean = true;
    assert!(left.passed());
    let failed = Ran {
        result: Err(Failed::NotReady),
        detail: None,
        clean: true,
    };
    assert!(!failed.passed());
}

#[test]
fn the_longest_path_lets_every_sample_fit_in_the_target_and_one_byte_more_does_not() {
    fn shape<'a>(path: &'a str, method: &'a str, arg: &'a str) -> Shape<'a> {
        Shape {
            wire: Wire::H1,
            host: "shop.example",
            method,
            path,
            arg,
            engine: tukuyomi_kernel::Engine::Coraza,
            client: None,
        }
    }
    // The longest name of the samples is 128 bytes and the limit of the kernel for the target is 4096 (`limits::URI`).
    let arg = "a".repeat(128);
    let path = |extra: usize| format!("/{}", "a".repeat(samples::PATH_MOST - 1 + extra));
    let (fits, over) = (path(0), path(1));
    for method in ["GET", "HEAD", "POST", "PUT", "DELETE"] {
        let got = cases(&shape(&fits, method, &arg), &TERMS).expect("every sample fits");
        assert_eq!(got.len(), SAMPLES.len() * places(method).len());
        let longest = got.iter().map(|one| one.probed.target.len()).max().unwrap();
        assert_eq!(longest, 4096, "{method}");
        assert!(
            cases(&shape(&over, method, &arg), &TERMS).is_err(),
            "{method}"
        );
    }
    // The limit of the screen is the same number, and the API refuses a path that is longer.
    assert_eq!(samples::PATH_MOST, 3908);
}
