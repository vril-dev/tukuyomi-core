use super::*;

const COOLDOWN: Duration = Duration::from_secs(60);

fn judge(steps: usize) -> Judge {
    Judge {
        steps,
        active: 10,
        escalated: 20,
        cooldown: COOLDOWN,
    }
}

/// An engine and the clock that the observations are made by: ten seconds between two.
struct Rig {
    engine: Engine,
    now: Instant,
    start: u64,
    block: u64,
}

impl Rig {
    fn new(steps: usize) -> Rig {
        Rig {
            engine: Engine::new(judge(steps)),
            now: Instant::now(),
            start: 1_800_000_000,
            block: 1_000,
        }
    }

    /// The next observation, with what the observation is; the notices go into the queue (all of them).
    fn feed(&mut self, seen: Observed) -> Vec<Notice> {
        self.now += Duration::from_secs(10);
        let notices = self.engine.observe(self.now, seen);
        for notice in &notices {
            self.engine.queued(notice.kind(), self.now);
        }
        notices
    }

    /// An observation that reads: the counter of the blocks has gone up by `more`.
    fn rise(&mut self, more: u64, up: bool) -> Vec<Notice> {
        self.block += more;
        let seen = self.normal(up);
        self.feed(seen)
    }

    fn normal(&self, up: bool) -> Observed {
        Observed::Normal {
            start: self.start,
            up,
            counters: Counters {
                block: self.block,
                access: 5,
                rate_limit: 6,
                reputation: None,
            },
        }
    }
}

/// The sentence that a notice has for the form `slack`.
fn says(notice: &Notice) -> String {
    let body = super::super::webhook::Form::Slack
        .body(notice, "", 0)
        .unwrap();
    let object: serde_json::Value = serde_json::from_slice(&body).unwrap();
    object["text"].as_str().unwrap().to_owned()
}

fn sentences(notices: &[Notice]) -> Vec<String> {
    notices.iter().map(says).collect()
}

#[test]
fn the_first_observation_is_a_base_and_says_nothing_and_the_window_is_judged_when_it_is_whole() {
    let mut rig = Rig::new(3);
    assert!(rig.rise(0, true).is_empty());
    let view = rig.engine.view();
    assert_eq!(view.status, Some(State::Normal));
    assert_eq!(view.inspector, Some(State::Up));
    assert_eq!(view.refusals, None);
    // Three increases make the window: the third observation after the base.
    assert!(rig.rise(0, true).is_empty());
    assert!(rig.rise(0, true).is_empty());
    assert_eq!(rig.engine.view().refusals, None);
    assert!(rig.rise(0, true).is_empty());
    assert_eq!(rig.engine.view().refusals, Some(State::Quiet));
    // The window slides: the increases of the three last observations are what is judged.
    assert!(rig.rise(9, true).is_empty());
    let said = sentences(&rig.rise(1, true));
    assert_eq!(
        said,
        ["Tukuyomi recorded 10 refusals in 30 seconds and the alert is active."]
    );
    assert_eq!(rig.engine.view().refusals, Some(State::Active));
}

#[test]
fn the_nine_changes_of_the_refusals_are_a_notice_or_nothing() {
    use State::{Active as A, Escalated as E, Quiet as Q};
    let rises = |state: State| match state {
        Q => 3,
        A => 12,
        _ => 25,
    };
    let said = |before: State, after: State| -> Vec<String> {
        // One increase is the window: the state of the first is made, then the second is judged.
        let mut rig = Rig::new(1);
        rig.rise(0, true);
        rig.rise(rises(before), true);
        // The cooldown has not gone: a state that stays is not said again.
        sentences(&rig.rise(rises(after), true))
    };
    assert!(said(Q, Q).is_empty());
    assert_eq!(
        said(Q, A),
        ["Tukuyomi recorded 12 refusals in 10 seconds and the alert is active."]
    );
    assert_eq!(
        said(Q, E),
        ["Tukuyomi recorded 25 refusals in 10 seconds and the alert is escalated."]
    );
    assert_eq!(
        said(A, Q),
        ["The Tukuyomi refusal alert cleared with 3 refusals in 10 seconds."]
    );
    assert!(said(A, A).is_empty());
    assert_eq!(
        said(A, E),
        ["The Tukuyomi alert escalated with 25 refusals in 10 seconds."]
    );
    assert_eq!(
        said(E, Q),
        ["The Tukuyomi refusal alert cleared with 3 refusals in 10 seconds."]
    );
    assert_eq!(
        said(E, A),
        ["The Tukuyomi alert eased to active with 12 refusals in 10 seconds."]
    );
    assert!(said(E, E).is_empty());
}

#[test]
fn a_state_that_stays_wrong_is_said_again_when_the_cooldown_is_over_since_the_notice_went_in_the_queue()
 {
    let mut rig = Rig::new(1);
    rig.rise(0, true);
    assert_eq!(rig.rise(12, true).len(), 1);
    // Ten seconds apart: five observations pass without a word, the sixth is the cooldown of 60 seconds.
    for _ in 0..5 {
        assert!(rig.rise(12, true).is_empty());
    }
    let said = sentences(&rig.rise(12, true));
    assert_eq!(
        said,
        ["The Tukuyomi alert remains active with 12 refusals in 10 seconds."]
    );
    assert!(rig.rise(12, true).is_empty());
    // A notice that the queue did not take starts no cooldown: it is due again at the next observation.
    let mut rig = Rig::new(1);
    rig.rise(0, true);
    rig.block += 12;
    let seen = rig.normal(true);
    rig.now += Duration::from_secs(10);
    assert_eq!(rig.engine.observe(rig.now, seen).len(), 1);
    // (No `queued`: the queue took nothing.) The same state ten seconds later is due again, as a repeat, for no
    // cooldown has started.
    rig.block += 12;
    let seen = rig.normal(true);
    rig.now += Duration::from_secs(10);
    let again = rig.engine.observe(rig.now, seen);
    assert_eq!(
        sentences(&again),
        ["The Tukuyomi alert remains active with 12 refusals in 10 seconds."]
    );
    // A recovery does not wait for the cooldown.
    let recovered = rig.rise(0, true);
    assert_eq!(
        sentences(&recovered),
        ["The Tukuyomi refusal alert cleared with 0 refusals in 10 seconds."]
    );
}

#[test]
fn a_proxy_that_started_again_a_counter_that_went_back_and_a_series_that_came_make_a_new_base() {
    let mut rig = Rig::new(2);
    rig.rise(0, true);
    rig.rise(15, true);
    let said = sentences(&rig.rise(15, true));
    assert_eq!(
        said,
        ["Tukuyomi recorded 30 refusals in 20 seconds and the alert is escalated."]
    );
    // The proxy starts again: the counters begin again, and the window is built again without a word.
    rig.start += 5;
    rig.block = 0;
    assert!(rig.rise(0, true).is_empty());
    assert_eq!(rig.engine.view().refusals, None);
    assert!(rig.rise(0, true).is_empty());
    assert_eq!(rig.engine.view().refusals, None);
    // Whole again: the window says quiet, and the alert that was there is over.
    let said = sentences(&rig.rise(0, true));
    assert_eq!(
        said,
        ["The Tukuyomi refusal alert cleared with 0 refusals in 20 seconds."]
    );
    // A counter that went back with the same start time is a new base as well.
    rig.rise(1, true);
    rig.block -= 1;
    assert!(rig.rise(0, true).is_empty());
    assert_eq!(rig.engine.view().refusals, None);
    // The reputation counter appears: the sum is not the same sum, and so a new base.
    rig.rise(0, true);
    rig.rise(0, true);
    assert_eq!(rig.engine.view().refusals, Some(State::Quiet));
    let with = Observed::Normal {
        start: rig.start,
        up: true,
        counters: Counters {
            block: rig.block,
            access: 5,
            rate_limit: 6,
            reputation: Some(40),
        },
    };
    assert!(rig.feed(with).is_empty());
    assert_eq!(rig.engine.view().refusals, None);
}

#[test]
fn a_round_that_was_missed_is_a_new_base_and_not_an_increase_of_nothing() {
    let mut rig = Rig::new(2);
    rig.rise(0, true);
    rig.rise(0, true);
    rig.rise(0, true);
    assert_eq!(rig.engine.view().refusals, Some(State::Quiet));
    rig.engine.skipped();
    assert_eq!(rig.engine.view().refusals, None);
    // The counters went up a great deal in the time that was not looked at: that is not one window of it.
    rig.block += 500;
    assert!(rig.rise(0, true).is_empty());
    assert!(rig.rise(0, true).is_empty());
    assert_eq!(rig.engine.view().refusals, None);
    assert!(rig.rise(0, true).is_empty());
    assert_eq!(rig.engine.view().refusals, Some(State::Quiet));
}

#[test]
fn the_status_is_unreadable_after_two_failures_in_a_row_and_one_failure_says_nothing() {
    let mut rig = Rig::new(2);
    // Before anything was read: two failures are the first word.
    assert!(rig.feed(Observed::Unreadable).is_empty());
    assert_eq!(rig.engine.view().status, None);
    assert_eq!(
        sentences(&rig.feed(Observed::Unreadable)),
        ["Tukuyomi proxy status cannot be read."]
    );
    // It stays, and is said again when the cooldown is over.
    for _ in 0..5 {
        assert!(rig.feed(Observed::Unreadable).is_empty());
    }
    assert_eq!(
        sentences(&rig.feed(Observed::Unreadable)),
        ["Tukuyomi proxy status still cannot be read."]
    );
    // A page that is read again is the recovery, and it is the first of the window that has to be built again.
    assert_eq!(
        sentences(&rig.rise(0, true)),
        ["Tukuyomi proxy status is readable again."]
    );
    // One failure between two that read breaks the count of the failures and the window, and says nothing.
    rig.rise(0, true);
    rig.rise(0, true);
    assert_eq!(rig.engine.view().refusals, Some(State::Quiet));
    assert!(rig.feed(Observed::Unreadable).is_empty());
    assert_eq!(rig.engine.view().status, Some(State::Normal));
    assert!(rig.rise(0, true).is_empty());
    assert_eq!(rig.engine.view().refusals, None);
    assert!(rig.feed(Observed::Unreadable).is_empty());
    assert!(rig.rise(0, true).is_empty());
}

#[test]
fn a_proxy_that_says_that_it_starts_or_stops_is_said_and_a_stop_that_cannot_be_read_goes_on_from_the_stop()
 {
    let mut rig = Rig::new(2);
    rig.rise(0, true);
    assert_eq!(
        sentences(&rig.feed(Observed::Stopping)),
        ["The Tukuyomi proxy is stopping."]
    );
    for _ in 0..5 {
        assert!(rig.feed(Observed::Stopping).is_empty());
    }
    assert_eq!(
        sentences(&rig.feed(Observed::Stopping)),
        ["The Tukuyomi proxy is still stopping."]
    );
    // The proxy does not answer any more: after two failures the status is no longer the stop.
    assert!(rig.feed(Observed::Unreadable).is_empty());
    assert_eq!(
        sentences(&rig.feed(Observed::Unreadable)),
        ["Tukuyomi proxy status cannot be read."]
    );
    assert_eq!(
        sentences(&rig.feed(Observed::Starting)),
        ["The Tukuyomi proxy is starting."]
    );
    assert_eq!(
        sentences(&rig.rise(0, true)),
        ["Tukuyomi proxy status is readable again."]
    );
    // Neither a start nor a stop is a time of the counters: the window begins again.
    assert_eq!(rig.engine.view().refusals, None);
}

#[test]
fn the_inspection_is_down_and_up_on_what_both_pages_say_and_is_not_changed_by_what_was_not_read() {
    let mut rig = Rig::new(2);
    assert!(rig.rise(0, true).is_empty());
    assert_eq!(
        sentences(&rig.rise(0, false)),
        ["Tukuyomi inspection is unavailable."]
    );
    assert_eq!(rig.engine.view().inspector, Some(State::Down));
    for _ in 0..5 {
        assert!(rig.rise(0, false).is_empty());
    }
    assert_eq!(
        sentences(&rig.rise(0, false)),
        ["Tukuyomi inspection is still unavailable."]
    );
    // The status cannot be read: the inspection is not said, and it is not up again either.
    rig.feed(Observed::Unreadable);
    rig.feed(Observed::Unreadable);
    let view = rig.engine.view();
    assert_eq!(
        (view.status, view.inspector, view.refusals),
        (Some(State::Unreadable), None, None)
    );
    // It reads again and the inspection is still down: the status is back, and the inspection is not new.
    assert_eq!(
        sentences(&rig.rise(0, false)),
        ["Tukuyomi proxy status is readable again."]
    );
    assert_eq!(rig.engine.view().inspector, Some(State::Down));
    assert_eq!(
        sentences(&rig.rise(0, true)),
        ["Tukuyomi inspection is available again."]
    );
    // A first observation that finds the inspection down says so.
    let mut rig = Rig::new(2);
    assert_eq!(
        sentences(&rig.rise(0, false)),
        ["Tukuyomi inspection is unavailable."]
    );
}

#[test]
fn a_count_that_does_not_fit_is_saturated_and_the_window_is_at_most_360_steps() {
    let mut rig = Rig::new(360);
    rig.rise(0, true);
    for _ in 0..359 {
        rig.rise(0, true);
    }
    assert_eq!(rig.engine.view().refusals, None);
    rig.rise(0, true);
    assert_eq!(rig.engine.view().refusals, Some(State::Quiet));
    // Counters that jump by the most that they can: the sum stops at the largest number.
    let mut rig = Rig::new(1);
    rig.rise(0, true);
    rig.block = 0;
    rig.engine.skipped();
    rig.rise(0, true);
    let seen = Observed::Normal {
        start: rig.start,
        up: true,
        counters: Counters {
            block: u64::MAX,
            access: u64::MAX,
            rate_limit: u64::MAX,
            reputation: None,
        },
    };
    assert_eq!(
        sentences(&rig.feed(seen)),
        [
            "Tukuyomi recorded 18446744073709551615 refusals in 10 seconds and the alert is escalated."
        ]
    );
}

#[test]
fn a_change_of_state_ends_the_cooldown_of_what_was_said_before_it_whether_its_notice_was_taken_or_not()
 {
    let mut rig = Rig::new(1);
    rig.rise(0, true);
    // The alert is active and its notice goes into the queue: the cooldown of 60 seconds begins.
    assert_eq!(rig.rise(12, true).len(), 1);
    // The alert is escalated; its notice cannot be made, and nothing is queued (the engine is not told).
    rig.block += 25;
    let seen = rig.normal(true);
    rig.now += Duration::from_secs(10);
    let escalated = rig.engine.observe(rig.now, seen);
    assert_eq!(
        sentences(&escalated),
        ["The Tukuyomi alert escalated with 25 refusals in 10 seconds."]
    );
    // It is still escalated at the next look: the state that was never said is not held back by the cooldown of the
    // state before it, and is said again at once.
    rig.block += 25;
    let seen = rig.normal(true);
    rig.now += Duration::from_secs(10);
    let again = rig.engine.observe(rig.now, seen);
    assert_eq!(
        sentences(&again),
        ["The Tukuyomi alert remains escalated with 25 refusals in 10 seconds."]
    );
}
