use super::super::webhook::{Counts, Kind, State};
use super::*;

const SECOND: Duration = Duration::from_secs(1);

fn counts() -> Option<Counts> {
    Some(Counts {
        window_ms: 60_000,
        count: 120,
        active: 100,
        escalated: 500,
    })
}

/// A change of the refusals from quiet to active.
fn change() -> Notice {
    Notice::new(
        Kind::Refusals,
        Some(State::Quiet),
        State::Active,
        false,
        counts(),
    )
    .unwrap()
}

/// The same state of the refusals said again.
fn repeat() -> Notice {
    Notice::new(
        Kind::Refusals,
        Some(State::Active),
        State::Active,
        true,
        counts(),
    )
    .unwrap()
}

fn status_repeat() -> Notice {
    Notice::new(
        Kind::Status,
        Some(State::Unreadable),
        State::Unreadable,
        true,
        None,
    )
    .unwrap()
}

fn body(text: &'static str) -> Bytes {
    Bytes::from_static(text.as_bytes())
}

fn queue_with(notice: Notice) -> (Queue, Instant) {
    let now = Instant::now();
    let mut queue = Queue::new();
    assert!(queue.push(notice, body("one"), now));
    (queue, now)
}

#[test]
fn an_event_is_sent_once_and_what_was_sent_is_settled() {
    let (mut queue, now) = queue_with(change());
    assert_eq!(queue.waiting(), 1);
    let attempt = queue.due(now).unwrap();
    assert_eq!(attempt.body, body("one"));
    assert_eq!(attempt.deadline, now + ATTEMPT_TIME);
    assert_eq!((queue.waiting(), queue.sending()), (0, true));
    // Nothing else is sent while one is being sent, and nothing is waiting for a time.
    assert!(queue.due(now).is_none());
    assert_eq!(queue.wake(), None);
    queue.finished(Ok(200), now + SECOND, 1_800_000_000_000);
    assert_eq!(
        queue.last,
        Some(Settled {
            at_ms: 1_800_000_000_000,
            fault: None
        })
    );
    assert_eq!((queue.failed, queue.dropped), (0, 0));
    assert!(queue.due(now + SECOND).is_none());
    assert!(!queue.sending());
}

#[test]
fn a_fault_that_may_pass_is_tried_again_after_1_and_after_5_seconds_and_then_it_is_a_failure() {
    let (mut queue, now) = queue_with(change());
    queue.due(now).unwrap();
    queue.finished(Err(Fault::Connect), now + 2 * SECOND, 1);
    // The second attempt is one second after the failure, with the same body.
    assert_eq!(queue.wake(), Some(now + 3 * SECOND));
    assert!(queue.due(now + 2 * SECOND).is_none());
    let attempt = queue.due(now + 3 * SECOND).unwrap();
    assert_eq!(attempt.body, body("one"));
    queue.finished(Err(Fault::Timeout), now + 4 * SECOND, 2);
    assert_eq!(queue.wake(), Some(now + 9 * SECOND));
    assert!(queue.due(now + 8 * SECOND).is_none());
    queue.due(now + 9 * SECOND).unwrap();
    // The third failure is the last: no wait for a fourth, and the event is one failure, whatever the attempts.
    queue.finished(Err(Fault::Dns), now + 10 * SECOND, 3);
    assert_eq!((queue.failed, queue.dropped), (1, 0));
    assert_eq!(
        queue.last,
        Some(Settled {
            at_ms: 3,
            fault: Some(Fault::Dns)
        })
    );
    assert!(queue.due(now + 100 * SECOND).is_none());
    assert_eq!(queue.wake(), None);
}

#[test]
fn a_fault_that_does_not_pass_ends_the_event_at_once_and_the_answers_that_may_pass_are_408_429_and_5xx()
 {
    for (fault, again) in [
        (Fault::Address, false),
        (Fault::Tls, false),
        (Fault::InvalidResponse, false),
        (Fault::Local, false),
        (Fault::Http(301), false),
        (Fault::Http(400), false),
        (Fault::Http(404), false),
        (Fault::Http(407), false),
        (Fault::Http(408), true),
        (Fault::Http(429), true),
        (Fault::Http(499), false),
        (Fault::Http(500), true),
        (Fault::Http(503), true),
        (Fault::Http(599), true),
        (Fault::Dns, true),
        (Fault::Connect, true),
        (Fault::Timeout, true),
    ] {
        let (mut queue, now) = queue_with(change());
        queue.due(now).unwrap();
        queue.finished(Err(fault), now + SECOND, 1);
        assert_eq!(queue.failed, u64::from(!again), "{fault:?}");
        assert_eq!(queue.wake().is_some(), again, "{fault:?}");
    }
}

#[test]
fn an_event_that_is_300_seconds_old_is_not_sent_and_an_attempt_ends_with_its_life() {
    // Waiting: thrown away at 300 seconds, counted, and the queue says when it needs to look.
    let (mut queue, now) = queue_with(change());
    assert_eq!(queue.wake(), Some(now + LIFE));
    assert!(queue.due(now + LIFE - SECOND).is_some());
    let (mut queue, now) = queue_with(change());
    assert!(queue.due(now + LIFE).is_none());
    assert_eq!((queue.waiting(), queue.dropped), (0, 1));
    // An attempt that begins near the end is given what is left.
    let (mut queue, now) = queue_with(change());
    let attempt = queue.due(now + LIFE - 4 * SECOND).unwrap();
    assert_eq!(attempt.deadline, now + LIFE);
    // A retry that would begin at or after the end is not waited for: the event is a failure.
    let (mut queue, now) = queue_with(change());
    queue.due(now).unwrap();
    queue.finished(Err(Fault::Connect), now + LIFE - SECOND, 1);
    assert_eq!((queue.failed, queue.wake()), (1, None));
    // One that waits for its next attempt is thrown away when its life is over.
    let (mut queue, now) = queue_with(change());
    queue.due(now).unwrap();
    queue.finished(Err(Fault::Connect), now + LIFE - 2 * SECOND, 1);
    assert_eq!(queue.wake(), Some(now + LIFE - SECOND));
    assert!(queue.due(now + LIFE).is_none());
    assert_eq!((queue.failed, queue.dropped), (0, 1));
}

/// The inspection goes down: a change of a kind that has no repeat among the ones of the tests.
fn down() -> Notice {
    Notice::new(Kind::Inspector, Some(State::Up), State::Down, false, None).unwrap()
}

fn fill(queue: &mut Queue, now: Instant, n: usize) {
    for _ in 0..n {
        assert!(queue.push(down(), body("c"), now));
    }
}

#[test]
fn a_queue_that_is_full_takes_a_change_in_the_place_of_a_repeat_or_the_oldest_change_and_never_a_repeat()
 {
    let now = Instant::now();
    let mut queue = Queue::new();
    // One repeat of each of two kinds among the changes: 32 wait.
    fill(&mut queue, now, 15);
    assert!(queue.push(repeat(), body("r"), now));
    fill(&mut queue, now, 15);
    assert!(queue.push(status_repeat(), body("s"), now));
    assert_eq!(queue.waiting(), WAITING_MOST);
    // A repeat of a state that does not wait has no room, and is counted; the queue is as it was.
    let other = Notice::new(
        Kind::Refusals,
        Some(State::Escalated),
        State::Escalated,
        true,
        counts(),
    )
    .unwrap();
    assert!(!queue.push(other, body("x"), now));
    assert_eq!((queue.waiting(), queue.dropped), (WAITING_MOST, 1));
    // A change takes the place of the oldest repeat (the one of the refusals).
    assert!(queue.push(down(), body("c"), now));
    assert_eq!((queue.waiting(), queue.dropped), (WAITING_MOST, 2));
    // The change of a kind has thrown away the repeats of that kind: the repeat of the refusals is gone already,
    // and one of the status goes when a change of the status comes.
    let status = Notice::new(
        Kind::Status,
        Some(State::Normal),
        State::Starting,
        false,
        None,
    )
    .unwrap();
    queue.supersede(Kind::Status);
    assert!(queue.push(status, body("n"), now));
    assert_eq!(queue.dropped, 3);
    assert_eq!(queue.waiting(), WAITING_MOST);
    // No repeat is left: a change takes the place of the oldest change.
    assert!(queue.push(down(), body("c"), now));
    assert_eq!((queue.waiting(), queue.dropped), (WAITING_MOST, 4));
    // The attempt that runs is not touched by any of it.
    let first = queue.due(now).unwrap();
    assert_eq!(first.body, body("c"));
    assert!(queue.push(down(), body("c"), now));
    assert!(queue.sending());
    assert_eq!(queue.waiting(), WAITING_MOST);
}

#[test]
fn a_repeat_is_not_taken_when_the_same_state_of_the_kind_waits_or_is_being_sent() {
    let now = Instant::now();
    let mut queue = Queue::new();
    assert!(queue.push(repeat(), body("r"), now));
    assert!(!queue.push(repeat(), body("r"), now));
    // That is no loss: nothing is counted.
    assert_eq!(queue.dropped, 0);
    assert!(queue.push(status_repeat(), body("s"), now));
    // The first is being sent: the same is not taken either.
    queue.due(now).unwrap();
    assert!(!queue.push(repeat(), body("r"), now));
    let escalated = Notice::new(
        Kind::Refusals,
        Some(State::Escalated),
        State::Escalated,
        true,
        counts(),
    )
    .unwrap();
    assert!(queue.push(escalated, body("e"), now));
}

#[test]
fn the_stop_throws_away_what_waits_and_ends_the_attempt_that_runs_without_a_new_try() {
    let (mut queue, now) = queue_with(change());
    fill(&mut queue, now, 2);
    queue.due(now).unwrap();
    queue.stop();
    assert_eq!((queue.waiting(), queue.dropped), (0, 2));
    assert!(!queue.push(change(), body("n"), now));
    assert!(queue.due(now + 20 * SECOND).is_none());
    // The attempt that runs ends with a fault that would pass: it is a failure, with no wait for the next.
    queue.finished(Err(Fault::Connect), now + SECOND, 7);
    assert_eq!((queue.failed, queue.wake()), (1, None));
    // And one that does not end in time is a failure of an unknown end.
    let (mut queue, now) = queue_with(change());
    queue.due(now).unwrap();
    queue.stop();
    queue.abandoned(8);
    assert_eq!(
        queue.last,
        Some(Settled {
            at_ms: 8,
            fault: Some(Fault::Timeout)
        })
    );
    assert_eq!(queue.failed, 1);
    // One that waits for its next attempt is not waited for.
    let (mut queue, now) = queue_with(change());
    queue.due(now).unwrap();
    queue.finished(Err(Fault::Connect), now, 1);
    queue.stop();
    assert_eq!((queue.dropped, queue.wake()), (1, None));
}

#[test]
fn the_counts_stop_at_the_largest_number_and_a_body_that_could_not_be_made_is_a_failure() {
    let (mut queue, now) = queue_with(change());
    queue.failed = u64::MAX;
    queue.dropped = u64::MAX;
    queue.due(now).unwrap();
    queue.finished(Err(Fault::Address), now, 1);
    assert_eq!(queue.failed, u64::MAX);
    queue.unmade(2);
    assert_eq!(queue.failed, u64::MAX);
    assert_eq!(
        queue.last,
        Some(Settled {
            at_ms: 2,
            fault: Some(Fault::Local)
        })
    );
    // What waits when the process stops is thrown away and counted, and the count does not go round.
    assert!(queue.push(change(), body("x"), now));
    queue.stop();
    assert_eq!(queue.dropped, u64::MAX);
}

#[test]
fn the_repeats_of_a_kind_are_thrown_away_when_its_state_changes_and_the_other_events_are_not() {
    let now = Instant::now();
    let mut queue = Queue::new();
    assert!(queue.push(repeat(), body("r"), now));
    assert!(queue.push(status_repeat(), body("s"), now));
    assert!(queue.push(change(), body("c"), now));
    // The change of the status is seen, and the notice of it could not be made: the repeat of the status is gone all
    // the same, and what is of the refusals is left.
    queue.supersede(Kind::Status);
    assert_eq!((queue.waiting(), queue.dropped), (2, 1));
    queue.supersede(Kind::Status);
    assert_eq!(queue.dropped, 1);
    // A change in the queue is a change, and is never thrown away by this.
    queue.supersede(Kind::Refusals);
    assert_eq!((queue.waiting(), queue.dropped), (1, 2));
    assert_eq!(queue.due(now).unwrap().body, body("c"));
}
