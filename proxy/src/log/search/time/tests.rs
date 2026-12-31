use super::*;

#[test]
fn a_time_is_read_and_written_with_six_digits() {
    for (text, written) in [
        ("2026-10-25T08:00:00Z", "2026-10-25T08:00:00.000000Z"),
        ("2026-10-25T08:00:00.1Z", "2026-10-25T08:00:00.100000Z"),
        ("2026-10-25T08:00:00.123Z", "2026-10-25T08:00:00.123000Z"),
        (
            "2026-10-25T08:00:00.123456789Z",
            "2026-10-25T08:00:00.123456Z",
        ),
        ("2000-02-29T23:59:59.999999Z", "2000-02-29T23:59:59.999999Z"),
        ("1000-01-01T00:00:00Z", "1000-01-01T00:00:00.000000Z"),
        ("9999-12-31T23:59:59.999999Z", "9999-12-31T23:59:59.999999Z"),
    ] {
        let time = Micros::parse(text).unwrap_or_else(|| panic!("{text}"));
        assert_eq!(time.text(), written);
        assert_eq!(Micros::parse(&time.text()), Some(time));
    }
    assert_eq!(
        Micros::parse("1970-01-01T00:00:01.5Z").map(Micros::since_epoch),
        Some(1_500_000)
    );
    assert_eq!(
        Micros::parse("2026-10-25T08:00:00Z").map(Micros::since_epoch),
        Some(1_792_915_200 * SECOND)
    );
}

#[test]
fn a_time_that_is_not_one_is_refused() {
    for bad in [
        "",
        "2026-10-25T08:00:00",
        "2026-10-25 08:00:00Z",
        "2026-10-25T08:00:00+09:00",
        "2026-10-25T08:00:00.Z",
        "2026-10-25T08:00:00.1234567890Z",
        "2026-10-25T08:00:00.12a4Z",
        // The 7th to the 9th digits are cut, and are looked at all the same.
        "2026-10-25T08:00:00.123456aZ",
        "2026-10-25T08:00:00.1234567-9Z",
        "2026-10-25T08:00:00.123456789 Z",
        "2026-13-01T00:00:00Z",
        "2026-00-01T00:00:00Z",
        "2026-02-29T00:00:00Z",
        "2026-04-31T00:00:00Z",
        "2026-10-25T24:00:00Z",
        "2026-10-25T08:60:00Z",
        "2026-10-25T08:00:60Z",
        "0999-12-31T23:59:59Z",
        "10000-01-01T00:00:00Z",
        "２０２６-10-25T08:00:00Z",
    ] {
        assert_eq!(Micros::parse(bad), None, "{bad}");
    }
}

#[test]
fn the_ends_of_the_years_a_time_can_have() {
    let first = Micros::parse("1000-01-01T00:00:00Z").unwrap();
    let last = Micros::parse("9999-12-31T23:59:59.999999Z").unwrap();
    assert_eq!(first.since_epoch(), FIRST);
    assert_eq!(last.since_epoch(), LAST);
    assert_eq!(first.plus(-1), None);
    assert_eq!(last.plus(1), None);
    assert_eq!(
        first.plus(1).map(Micros::text).as_deref(),
        Some("1000-01-01T00:00:00.000001Z")
    );
    assert_eq!(Micros::from_epoch(FIRST - 1), None);
    assert_eq!(Micros::from_epoch(LAST + 1), None);
    assert_eq!(last.since(first), LAST - FIRST);
    assert!(Micros::now() > Micros::parse("2026-01-01T00:00:00Z").unwrap());
}

#[test]
fn a_time_is_cut_down_to_milliseconds_also_before_1970() {
    let time = Micros::parse("2026-10-25T08:00:00.123999Z").unwrap();
    assert_eq!(time.floor_millis().text(), "2026-10-25T08:00:00.123000Z");
    let early = Micros::parse("1969-12-31T23:59:59.000001Z").unwrap();
    assert_eq!(early.floor_millis().text(), "1969-12-31T23:59:59.000000Z");
    assert_eq!(Micros::FIRST.floor_millis(), Micros::FIRST);
    assert_eq!(
        Micros::LAST.floor_millis().text(),
        "9999-12-31T23:59:59.999000Z"
    );
}

#[test]
fn the_parts_of_a_time_before_1970_and_of_a_leap_day() {
    let time = Micros::parse("1969-12-31T23:59:59.000001Z").unwrap();
    assert_eq!(time.since_epoch(), -999_999);
    assert_eq!(
        time.parts(),
        Parts {
            year: 1969,
            month: 12,
            day: 31,
            hour: 23,
            minute: 59,
            second: 59,
            micro: 1
        }
    );
    let leap = Micros::parse("2024-02-29T12:30:45.5Z").unwrap();
    assert_eq!((leap.parts().month, leap.parts().day), (2, 29));
    assert_eq!(leap.text(), "2024-02-29T12:30:45.500000Z");
}
