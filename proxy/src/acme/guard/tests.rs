use std::fs;
use std::time::{Duration, Instant};

use super::*;
use crate::acme::tests::Scratch;

fn hosts(names: &[&str]) -> Vec<String> {
    names.iter().map(|name| (*name).to_owned()).collect()
}

fn run<F: std::future::Future>(body: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(body)
}

#[test]
fn the_lock_is_taken_by_one_run_at_a_time_and_is_free_when_it_ends() {
    let dir = Scratch::new();
    let first = Guard::take(dir.path()).unwrap();
    assert_eq!(Guard::take(dir.path()).err(), Some(Refused::Held));
    drop(first);
    assert!(Guard::take(dir.path()).is_ok());
    // A directory that is not there is a refusal of its own, not a lock that is held.
    assert_eq!(Guard::take(&dir.join("no")).err(), Some(Refused::Cannot));
    // The lock is a regular file of the directory and no token.
    assert!(dir.join(".lock").is_file());
}

#[test]
fn a_run_takes_the_lock_when_it_first_needs_it_waits_only_when_it_may_and_does_not_ask_again_after_a_refusal()
 {
    let dir = Scratch::new();
    // A run that holds nothing touches no file: a directory that is not there is no fault until the lock is needed.
    let mut held = Held::new(None);
    assert!(held.guard().is_none());
    run(async {
        let other = Guard::take(dir.path()).unwrap();
        // A run that does not wait is refused at once, and keeps the refusal.
        let started = Instant::now();
        assert_eq!(held.take(dir.path()).await.err(), Some(Refused::Held));
        assert!(started.elapsed() < Duration::from_millis(500));
        drop(other);
        assert_eq!(held.take(dir.path()).await.err(), Some(Refused::Held));
        // A run that waits tries once a second and gets the lock when the other lets it go.
        let other = Guard::take(dir.path()).unwrap();
        let mut waiting = Held::new(Some(Duration::from_secs(5)));
        let release = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1500)).await;
            drop(other);
        });
        let started = Instant::now();
        assert_eq!(waiting.take(dir.path()).await, Ok(()));
        let took = started.elapsed();
        assert!(
            took >= Duration::from_millis(1000) && took < Duration::from_secs(4),
            "{took:?}"
        );
        release.await.unwrap();
        assert!(waiting.guard().is_some());
        // The lock that a run holds is taken once.
        assert_eq!(waiting.take(dir.path()).await, Ok(()));
        // A run that waits gives up when the time is over.
        let mut late = Held::new(Some(Duration::from_millis(1200)));
        let started = Instant::now();
        assert_eq!(late.take(dir.path()).await.err(), Some(Refused::Held));
        assert!(started.elapsed() >= Duration::from_millis(1000));
        // A directory that cannot hold the lock is the other refusal, at once.
        let mut none = Held::new(Some(Duration::from_secs(5)));
        let started = Instant::now();
        assert_eq!(
            none.take(&dir.join("no")).await.err(),
            Some(Refused::Cannot)
        );
        assert!(started.elapsed() < Duration::from_millis(500));
    });
}

#[test]
fn a_host_that_failed_three_times_in_an_hour_is_held_until_the_oldest_of_the_three_leaves_the_hour()
{
    let dir = Scratch::new();
    let guard = Guard::take(dir.path()).unwrap();
    let now = 1_900_000_000;
    let a = hosts(&["a.test"]);
    assert_eq!(held_until(dir.path(), &a, now), None);
    guard.failed(&a, now).unwrap();
    guard.failed(&a, now + 100).unwrap();
    assert_eq!(held_until(dir.path(), &a, now + 100), None);
    guard
        .failed(&hosts(&["A.Test", "b.test"]), now + 200)
        .unwrap();
    // The third failure of a.test holds it until an hour after the first; b.test has one failure.
    assert_eq!(
        held_until(dir.path(), &a, now + 200),
        Some(("a.test".to_owned(), now + 3600))
    );
    assert_eq!(held_until(dir.path(), &hosts(&["B.TEST"]), now + 200), None);
    // A site of two hosts is held until the latest of its hosts, with the host that says so.
    guard.failed(&hosts(&["b.test"]), now + 300).unwrap();
    guard.failed(&hosts(&["b.test"]), now + 400).unwrap();
    assert_eq!(
        held_until(dir.path(), &hosts(&["a.test", "b.test"]), now + 400),
        Some(("b.test".to_owned(), now + 200 + 3600))
    );
    // One second before the hour, and at it: the hour counts from the oldest of the three.
    assert!(held_until(dir.path(), &a, now + 3599).is_some());
    assert_eq!(held_until(dir.path(), &a, now + 3600), None);
    // A fourth failure keeps the newest three, so the hold moves on.
    guard.failed(&a, now + 3700).unwrap();
    assert_eq!(held_until(dir.path(), &a, now + 3700), None);
    let text = fs::read_to_string(dir.join(".failed")).unwrap();
    assert!(
        text.lines()
            .any(|line| line == format!("a.test {} {}", now + 200, now + 3700)),
        "{text}"
    );
}

#[test]
fn the_record_is_read_as_what_is_not_trusted_and_is_kept_to_its_limits() {
    let dir = Scratch::new();
    let guard = Guard::take(dir.path()).unwrap();
    let now = 1_900_000_000;
    let a = hosts(&["a.test"]);
    // Lines that are not of the form, a host in capitals, a time that is not a number and one that is after the clock.
    fs::write(
        dir.join(".failed"),
        format!(
            "garbage\nA.TEST {n} {n} {n}\na.test x\na.test {} {} {}\n\n",
            now + 1000,
            now + 1000,
            now + 1000,
            n = now
        ),
    )
    .unwrap();
    assert_eq!(held_until(dir.path(), &a, now), None);
    // A record over 256 KiB, and one that is not a regular file, are not read.
    fs::write(
        dir.join(".failed"),
        format!("a.test {now} {now} {now}\n").repeat(20_000),
    )
    .unwrap();
    assert_eq!(held_until(dir.path(), &a, now), None);
    fs::remove_file(dir.join(".failed")).unwrap();
    fs::create_dir(dir.join(".failed")).unwrap();
    assert_eq!(held_until(dir.path(), &a, now), None);
    fs::remove_dir(dir.join(".failed")).unwrap();
    // More than 512 hosts keep the 512 that failed last, and a host with no time in the hour is dropped.
    let many: Vec<String> = (0..600).map(|n| format!("h{n}.test")).collect();
    guard.failed(&many, now).unwrap();
    guard.failed(&hosts(&["last.test"]), now + 10).unwrap();
    let text = fs::read_to_string(dir.join(".failed")).unwrap();
    assert_eq!(text.lines().count(), 512);
    assert!(text.contains("last.test"));
    guard.failed(&a, now + 7200).unwrap();
    assert_eq!(
        fs::read_to_string(dir.join(".failed")).unwrap(),
        format!("a.test {}\n", now + 7200)
    );
}
