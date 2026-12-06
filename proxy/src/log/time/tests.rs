use super::*;
use std::time::Duration;

fn at(secs: u64, millis: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_millis(secs * 1000 + millis)
}

#[test]
fn the_epoch_a_leap_day_and_a_date_of_2026() {
    assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
    // 2000 is a leap year because 400 divides it.
    assert_eq!(rfc3339(at(951_782_400, 500)), "2000-02-29T00:00:00.500Z");
    assert_eq!(rfc3339(at(951_868_800, 0)), "2000-03-01T00:00:00.000Z");
    assert_eq!(rfc3339(at(1_792_915_200, 123)), "2026-10-25T08:00:00.123Z");
    // The last millisecond of a day, and the start of the next.
    assert_eq!(rfc3339(at(86_399, 999)), "1970-01-01T23:59:59.999Z");
    assert_eq!(rfc3339(at(86_400, 0)), "1970-01-02T00:00:00.000Z");
}

#[test]
fn a_time_outside_the_text_is_held_to_its_ends() {
    assert_eq!(
        rfc3339(UNIX_EPOCH - Duration::from_secs(1)),
        "1970-01-01T00:00:00.000Z"
    );
    assert_eq!(rfc3339(at(LAST_SECOND, 0)), "9999-12-31T23:59:59.000Z");
    assert_eq!(rfc3339(at(LAST_SECOND + 1, 0)), "9999-12-31T23:59:59.999Z");
}

#[test]
fn a_date_of_a_field_of_http_has_the_day_of_the_week() {
    // The example of RFC 9110, section 5.6.7, the epoch (a Thursday), and a leap day.
    assert_eq!(
        http_date(at(784_111_777, 0)),
        "Sun, 06 Nov 1994 08:49:37 GMT"
    );
    assert_eq!(http_date(UNIX_EPOCH), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(
        http_date(at(951_782_400, 500)),
        "Tue, 29 Feb 2000 00:00:00 GMT"
    );
    assert_eq!(
        http_date(at(LAST_SECOND + 1, 0)),
        "Fri, 31 Dec 9999 23:59:59 GMT"
    );
}
