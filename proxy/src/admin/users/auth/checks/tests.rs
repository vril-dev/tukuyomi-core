use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use super::*;

#[test]
fn two_checks_run_eight_wait_and_the_next_is_not_made() {
    let checks = Checks::new(Duration::from_secs(60));
    let first = checks.take().unwrap();
    let second = checks.take().unwrap();
    let made = AtomicUsize::new(0);
    thread::scope(|scope| {
        for _ in 0..WAITING {
            scope.spawn(|| {
                let _seat = checks.take().unwrap();
                made.fetch_add(1, Ordering::SeqCst);
            });
        }
        while checks.state.lock().unwrap().waiting < WAITING {
            thread::yield_now();
        }
        assert!(checks.take().is_none());
        assert_eq!(made.load(Ordering::SeqCst), 0);
        // The ones that wait come in when a place is free.
        drop(first);
        drop(second);
    });
    assert_eq!(made.load(Ordering::SeqCst), WAITING);
    assert!(checks.take().is_some());
}

#[test]
fn a_check_that_gets_no_place_in_time_is_not_made_and_leaves_no_trace() {
    let checks = Checks::new(Duration::from_millis(50));
    let seats = [checks.take().unwrap(), checks.take().unwrap()];
    assert!(checks.take().is_none());
    assert_eq!(checks.state.lock().unwrap().waiting, 0);
    drop(seats);
    assert!(checks.take().is_some());
}
