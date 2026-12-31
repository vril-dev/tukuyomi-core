use std::net::Ipv4Addr;

use super::guard::LOCK_AFTER;
use super::*;
use crate::admin::server::tests::{PASSWORD, rig};

const CLIENT: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));

#[test]
fn a_right_password_is_refused_when_the_tries_of_a_burst_locked_the_user_while_it_was_checked() {
    let rig = rig();
    let auth = &rig.app.auth;
    let user = rig.user("vera");
    let who = auth.who(&user, user.role);
    let cx = Cx {
        id: "0123456789abcdef-1",
        client: CLIENT,
    };
    let now = Instant::now();
    let check = |verified| auth.password_checked(&who, &user, verified, "password", &cx, now);
    // Nothing is counted yet: a right password passes.
    assert_eq!(check(true), Ok(()));
    // Five tries of a burst were past the first look when they were checked, and all were wrong.
    for n in 1..=LOCK_AFTER {
        assert_eq!(check(false), Err(Refusal::Password), "try {n}");
    }
    // The next one had a right password and had looked at the lock before it was set: it is refused all the same,
    // with the answer of a wrong password, as a try while the user is locked.
    assert_eq!(check(true), Err(Refusal::Password));
    let last = rig.audit().pop().unwrap();
    assert_eq!(
        (last["result"].as_str(), last["reason"].as_str()),
        (Some("denied"), Some("locked"))
    );
    // A later try is refused before the hash.
    let right = Secret::new(PASSWORD.to_owned());
    assert_eq!(
        auth.confirm_password(&who, &user, &right, "password", &cx, now),
        Err(Refusal::Password)
    );
}

#[test]
fn a_check_that_finds_no_place_is_busy_and_a_login_does_not_take_the_places_of_the_others() {
    let rig = rig();
    let auth = &rig.app.auth;
    let cx = Cx {
        id: "r",
        client: CLIENT,
    };
    let now = Instant::now();
    let user = rig.user("alice");
    let who = auth.who(&user, user.role);
    let wrong = Secret::new("not the password".to_owned());
    // The places of the logins are taken, and so are those of the ones that wait.
    let full = |checks: &Checks, then: &dyn Fn()| {
        let _seats = [checks.take().unwrap(), checks.take().unwrap()];
        checks.fill_the_wait(then);
    };
    full(&auth.logins, &|| {
        assert!(matches!(auth.login("alice", &wrong, &cx, now), Login::Busy));
        assert_eq!(
            auth.confirm_password(&who, &user, &wrong, "password", &cx, now),
            Err(Refusal::Password)
        );
    });
    full(&auth.confirmations, &|| {
        assert_eq!(
            auth.confirm_password(&who, &user, &wrong, "password", &cx, now),
            Err(Refusal::Busy)
        );
    });
    // Only the check that was made is written and counts against the user.
    assert_eq!(rig.audit().len(), 1);
}
