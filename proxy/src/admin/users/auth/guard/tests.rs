use std::net::{Ipv4Addr, Ipv6Addr};

use super::*;

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
/// The `changed` of the users of the tests.
const CHANGED: u64 = 1000;

fn later(base: Instant, secs: u64) -> Instant {
    base + Duration::from_secs(secs)
}

#[test]
fn five_failures_in_a_row_lock_a_user_for_fifteen_minutes_and_a_try_while_locked_starts_it_again() {
    let guard = Guard::new();
    let t0 = Instant::now();
    for n in 1..=4 {
        assert!(!guard.failed("alice", CHANGED, later(t0, n)), "failure {n}");
        assert!(!guard.locked("alice", CHANGED, later(t0, n)));
    }
    // The fifth locks, and only the fifth reports that it did.
    assert!(guard.failed("alice", CHANGED, later(t0, 5)));
    assert!(guard.locked("alice", CHANGED, later(t0, 6)));
    assert!(!guard.locked("bob", CHANGED, later(t0, 6)));
    // A try during the lock is a failure and the lock runs 15 minutes from it.
    assert!(!guard.failed("alice", CHANGED, later(t0, 600)));
    assert!(guard.locked("alice", CHANGED, later(t0, 600 + 899)));
    assert!(!guard.locked("alice", CHANGED, later(t0, 600 + 900)));
    // After the lock has run out the count starts again.
    assert!(!guard.failed("alice", CHANGED, later(t0, 2000)));
    assert!(!guard.locked("alice", CHANGED, later(t0, 2001)));
    for n in 1..=3 {
        assert!(!guard.failed("alice", CHANGED, later(t0, 2000 + n)));
    }
    assert!(guard.failed("alice", CHANGED, later(t0, 2004)));
    // A success clears the count.
    guard.succeeded("alice");
    assert!(!guard.locked("alice", CHANGED, later(t0, 2005)));
    assert!(!guard.failed("alice", CHANGED, later(t0, 2006)));
}

#[test]
fn failures_counted_before_the_user_was_changed_do_not_count_and_the_count_starts_again() {
    let guard = Guard::new();
    let t0 = Instant::now();
    for n in 1..=5 {
        guard.failed("alice", CHANGED, later(t0, n));
    }
    assert!(guard.locked("alice", CHANGED, later(t0, 6)));
    // The user was changed, as a password set again by another process does: the lock is gone, and so is the count.
    assert!(!guard.locked("alice", CHANGED + 1, later(t0, 6)));
    for n in 1..=4 {
        assert!(
            !guard.failed("alice", CHANGED + 1, later(t0, 10 + n)),
            "failure {n}"
        );
    }
    assert!(!guard.locked("alice", CHANGED + 1, later(t0, 15)));
    assert!(guard.failed("alice", CHANGED + 1, later(t0, 16)));
    // A request that read the user before the change does not take the later time away.
    assert!(!guard.failed("alice", CHANGED, later(t0, 17)));
    assert!(guard.locked("alice", CHANGED + 1, later(t0, 18)));
}

#[test]
fn five_wrong_passwords_lock_a_user_for_the_client_that_sent_them_and_for_no_other() {
    let guard = Guard::new();
    let t0 = Instant::now();
    let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8));
    let fail = |ip, secs| guard.login_failed("alice", ip, CHANGED, later(t0, secs));
    let locked = |name, ip, secs| guard.login_locked(name, ip, CHANGED, later(t0, secs));
    for n in 1..=4 {
        assert!(!fail(CLIENT, n), "failure {n}");
    }
    assert!(!locked("alice", CLIENT, 4));
    assert!(fail(CLIENT, 5));
    assert!(locked("alice", CLIENT, 6));
    assert!(!locked("alice", other, 6));
    assert!(!locked("bob", CLIENT, 6));
    // The user is not locked for what only a person who has the password or a session can try.
    assert!(!guard.locked("alice", CHANGED, later(t0, 6)));
    // A try during the lock starts its 15 minutes again, and the right password from elsewhere does not end it.
    assert!(!fail(CLIENT, 600));
    guard.login_passed("alice", other);
    assert!(locked("alice", CLIENT, 600 + 899));
    assert!(!locked("alice", CLIENT, 600 + 900));
    // A user that was changed is not locked; the right password clears the count of its client.
    assert!(!guard.login_locked("alice", CLIENT, CHANGED + 1, later(t0, 601)));
    guard.login_passed("alice", CLIENT);
    assert!(!locked("alice", CLIENT, 601));
}

#[test]
fn a_user_that_is_locked_is_locked_for_the_logins_of_every_client_and_a_refused_login_does_not_prolong_it()
 {
    let guard = Guard::new();
    let t0 = Instant::now();
    for n in 1..=5 {
        guard.failed("alice", CHANGED, later(t0, n));
    }
    assert!(guard.login_locked("alice", CLIENT, CHANGED, later(t0, 6)));
    // The tries that it refuses are not counted for their client, which is not locked when it has ended.
    for n in 1..=5 {
        assert!(!guard.login_failed("alice", CLIENT, CHANGED, later(t0, 800 + n)));
    }
    assert!(guard.login_locked("alice", CLIENT, CHANGED, later(t0, 5 + 899)));
    assert!(!guard.login_locked("alice", CLIENT, CHANGED, later(t0, 5 + 900)));
}

#[test]
fn a_new_pair_takes_the_place_of_the_one_that_failed_longest_ago_when_the_table_is_full() {
    let guard = Guard::new();
    let t0 = Instant::now();
    let address = |n: usize| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + u32::try_from(n).unwrap()));
    let fail = |n, secs| guard.login_failed("alice", address(n), CHANGED, later(t0, secs));
    let locked = |n| guard.login_locked("alice", address(n), CHANGED, later(t0, 4));
    for _ in 0..5 {
        fail(0, 0);
        fail(1, 2);
    }
    for n in 2..MAX_LOGINS {
        fail(n, 1);
    }
    assert!(locked(0) && locked(1));
    fail(MAX_LOGINS, 3);
    assert_eq!(guard.logins.lock().unwrap().len(), MAX_LOGINS);
    assert!(!locked(0) && locked(1));
}

#[test]
fn a_client_is_taken_thirty_times_in_a_minute_and_not_the_thirty_first() {
    let guard = Guard::new();
    let t0 = Instant::now();
    for n in 0..30 {
        assert!(guard.allow_client(CLIENT, later(t0, n)), "try {n}");
    }
    assert!(!guard.allow_client(CLIENT, later(t0, 59)));
    // A refused try is not counted: the first try leaves the window at 60 s, and one place is free.
    assert!(guard.allow_client(CLIENT, later(t0, 60)));
    assert!(!guard.allow_client(CLIENT, later(t0, 60)));
    // Another client has its own count.
    let other = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 8));
    assert!(guard.allow_client(other, later(t0, 60)));
}

#[test]
fn the_addresses_of_one_ipv6_network_are_one_client() {
    let guard = Guard::new();
    let t0 = Instant::now();
    let address =
        |network, host| IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, network, host, 0, 0, host));
    for n in 0..30 {
        assert!(guard.allow_client(address(1, n), t0), "try {n}");
    }
    assert!(!guard.allow_client(address(1, 30), t0));
    assert!(guard.exhausted(address(1, 31), t0));
    assert!(guard.allow_client(address(2, 0), t0));
}

#[test]
fn a_new_client_takes_the_place_of_the_one_that_tried_longest_ago_when_the_table_is_full() {
    let guard = Guard::new();
    let t0 = Instant::now();
    let address = |n: usize| IpAddr::V4(Ipv4Addr::from(0x0a00_0000 + u32::try_from(n).unwrap()));
    for _ in 0..30 {
        assert!(guard.allow_client(address(0), t0));
        assert!(guard.allow_client(address(1), later(t0, 2)));
    }
    for n in 2..MAX_CLIENTS {
        assert!(guard.allow_client(address(n), later(t0, 1)));
    }
    // All of them tried within the minute, and the next one is taken all the same.
    assert!(guard.allow_client(address(MAX_CLIENTS), later(t0, 3)));
    assert_eq!(guard.clients.lock().unwrap().len(), MAX_CLIENTS);
    // The first gave its place up and starts again; the second is still held to its count.
    assert!(!guard.exhausted(address(0), later(t0, 3)));
    assert!(!guard.allow_client(address(1), later(t0, 3)));
}
