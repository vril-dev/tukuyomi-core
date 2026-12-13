use super::*;
use crate::rules::bundle::Fingerprint;

const LIMIT: Duration = Duration::from_secs(60);
const CHECKED: SystemTime = SystemTime::UNIX_EPOCH;

fn age_at(after: Duration) -> (Option<u64>, Option<bool>) {
    age_of(CHECKED, CHECKED + after, LIMIT)
}

#[test]
fn a_list_is_old_from_the_limit_on_by_the_times_and_its_age_is_not_known_before_the_check() {
    // One millisecond before the limit, the limit, and one millisecond after it.
    assert_eq!(
        age_at(LIMIT - Duration::from_millis(1)),
        (Some(59_999), Some(false))
    );
    assert_eq!(age_at(LIMIT), (Some(60_000), Some(true)));
    assert_eq!(
        age_at(LIMIT + Duration::from_millis(1)),
        (Some(60_001), Some(true))
    );
    // The comparison is of the times: less than a millisecond short of the limit is shown as 59999 ms and is not old.
    assert_eq!(
        age_at(LIMIT - Duration::from_micros(1)),
        (Some(59_999), Some(false))
    );
    assert_eq!(age_at(Duration::ZERO), (Some(0), Some(false)));
    // A clock before the check tells neither the age nor whether the list is old.
    assert_eq!(
        age_of(CHECKED + Duration::from_secs(1), CHECKED, LIMIT),
        (None, None)
    );
}

#[test]
fn the_time_of_the_record_is_shown_from_the_epoch_on_and_not_before_it() {
    assert_eq!(epoch_ms(SystemTime::UNIX_EPOCH), Some(0));
    assert_eq!(
        epoch_ms(SystemTime::UNIX_EPOCH + Duration::from_millis(1_800_000_000_000)),
        Some(1_800_000_000_000)
    );
    assert_eq!(
        epoch_ms(SystemTime::UNIX_EPOCH - Duration::from_secs(1)),
        None
    );
}

#[test]
fn what_the_proxy_says_is_shown_as_it_is() {
    let sha256 = Fingerprint::of(b"list").bytes();
    let said = |applied, age_ms, stale| ReputationStatus {
        enabled: true,
        applied,
        age_ms,
        stale,
    };
    assert_eq!(
        proxy_of(said(Some(sha256), Some(5_000), Some(false))),
        json!({"enabled": true, "applied": hex(&sha256), "age_ms": 5_000, "stale": false})
    );
    // No list in use, and a list in use whose age the proxy does not know.
    assert_eq!(
        proxy_of(said(None, None, None)),
        json!({"enabled": true, "applied": null, "age_ms": null, "stale": null})
    );
    assert_eq!(
        proxy_of(said(Some(sha256), None, None))["age_ms"],
        Value::Null
    );
    // The age is the proxy's, whatever it is.
    let largest = proxy_of(said(Some(sha256), Some(u64::MAX), Some(true)));
    assert_eq!(
        (largest["age_ms"].as_u64(), largest["stale"].as_bool()),
        (Some(u64::MAX), Some(true))
    );
}
