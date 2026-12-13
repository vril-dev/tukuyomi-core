use std::path::PathBuf;

use super::*;

const ID: &str = "0123456789abcdef0123456789abcdef";
/// The bytes 1 to 32, as a key file writes them.
const KEY: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

fn counts(count: u64) -> Counts {
    Counts {
        window_ms: 60_000,
        count,
        active: 100,
        escalated: 500,
    }
}

fn refusals(previous: State, state: State, repeat: bool, count: u64) -> Notice {
    Notice::new(
        Kind::Refusals,
        Some(previous),
        state,
        repeat,
        Some(counts(count)),
    )
    .unwrap()
}

fn signed() -> Form {
    let format = Format::SignedJson {
        secret_file: PathBuf::from("/k"),
    };
    Form::of(&format, Some(KEY.as_bytes())).unwrap()
}

fn text(notice: &Notice) -> String {
    let body = Form::Slack.body(notice, ID, 1_800_000_000).unwrap();
    let object: serde_json::Value = serde_json::from_slice(&body).unwrap();
    // One member, `text`, and nothing else.
    assert_eq!(object.as_object().unwrap().len(), 1);
    object["text"].as_str().unwrap().to_owned()
}

#[test]
fn the_test_notice_is_the_fixed_json_with_no_numbers() {
    let body = signed().body(&Notice::test(), ID, 1_800_000_000).unwrap();
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        r#"{"version":1,"event_id":"0123456789abcdef0123456789abcdef","occurred_at":1800000000,"kind":"test","event":"test","previous":null,"state":"test"}"#
    );
}

#[test]
fn a_notice_about_the_refusals_has_the_state_before_and_the_numbers() {
    let notice = refusals(State::Active, State::Escalated, false, 532);
    let body = signed().body(&notice, ID, 1_800_000_000).unwrap();
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        r#"{"version":1,"event_id":"0123456789abcdef0123456789abcdef","occurred_at":1800000000,"kind":"refusals","event":"transition","previous":"active","state":"escalated","window_ms":60000,"count":532,"active":100,"escalated":500}"#
    );
    // A repeat names the same state twice and says `repeat`.
    let body = signed()
        .body(&refusals(State::Active, State::Active, true, 120), ID, 7)
        .unwrap();
    let object: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(object["event"], "repeat");
    assert_eq!(object["previous"], "active");
    assert_eq!(object["state"], "active");
    // The state of the status and of the inspection is without numbers, and the first look has no state before.
    let first = Notice::new(Kind::Status, None, State::Unreadable, false, None).unwrap();
    let body = signed().body(&first, ID, 7).unwrap();
    assert_eq!(
        std::str::from_utf8(&body).unwrap(),
        r#"{"version":1,"event_id":"0123456789abcdef0123456789abcdef","occurred_at":7,"kind":"status","event":"transition","previous":null,"state":"unreadable"}"#
    );
}

#[test]
fn the_signature_is_the_hmac_of_the_version_the_second_and_the_body_with_the_32_bytes_of_the_key() {
    let form = signed();
    let body = form.body(&Notice::test(), ID, 1_800_000_000).unwrap();
    let fields = form.fields(&body, 1_800_000_005);
    assert_eq!(
        fields,
        vec![
            (
                "x-tukuyomi-signature",
                "v1=513a52738dc4fe133e6ab548eb392b29d0ff9abf15a01e6dd7d1d685681dae95".to_owned()
            ),
            ("x-tukuyomi-timestamp", "1800000005".to_owned()),
        ]
    );
    // A byte more in the body, or another second, is another signature.
    let mut other = body.to_vec();
    other.push(b' ');
    assert_eq!(
        form.fields(&other, 1_800_000_005)[0].1,
        "v1=81e4983302c488c411f6e2a8d72092f7f39a579b64a32fe34c9f0130c2dc5909"
    );
    assert_eq!(
        form.fields(&body, 1_800_000_006)[0].1,
        "v1=728a95639e38ce59fa8c20d1b5c1c3d61ab1027b3e35c25c6af93ed4654b317e"
    );
    // Only the form `slack` has no signature and no timestamp.
    assert!(Form::Slack.fields(&body, 1_800_000_005).is_empty());
}

#[test]
fn the_form_has_the_key_that_the_format_says_and_a_key_that_is_not_64_lowercase_digits_is_refused()
{
    let signed = Format::SignedJson {
        secret_file: PathBuf::from("/k"),
    };
    assert!(Form::of(&signed, Some(KEY.as_bytes())).is_ok());
    assert!(Form::of(&signed, None).is_err());
    assert!(Form::of(&Format::Slack, Some(KEY.as_bytes())).is_err());
    assert!(matches!(Form::of(&Format::Slack, None), Ok(Form::Slack)));
    for bad in [&KEY[..63], &KEY.to_uppercase()[..], "", "xyz"] {
        assert!(Form::of(&signed, Some(bad.as_bytes())).is_err(), "{bad}");
    }
}

#[test]
fn every_notice_that_is_sent_has_one_sentence_for_slack_and_it_holds_only_the_words_and_the_two_numbers()
 {
    let q = State::Quiet;
    let (a, e) = (State::Active, State::Escalated);
    for (notice, sentence) in [
        (
            refusals(q, a, false, 120),
            "Tukuyomi recorded 120 refusals in 60 seconds and the alert is active.",
        ),
        (
            refusals(q, e, false, 600),
            "Tukuyomi recorded 600 refusals in 60 seconds and the alert is escalated.",
        ),
        (
            refusals(a, e, false, 532),
            "The Tukuyomi alert escalated with 532 refusals in 60 seconds.",
        ),
        (
            refusals(e, a, false, 200),
            "The Tukuyomi alert eased to active with 200 refusals in 60 seconds.",
        ),
        (
            refusals(a, q, false, 3),
            "The Tukuyomi refusal alert cleared with 3 refusals in 60 seconds.",
        ),
        (
            refusals(e, q, false, 0),
            "The Tukuyomi refusal alert cleared with 0 refusals in 60 seconds.",
        ),
        (
            refusals(a, a, true, 150),
            "The Tukuyomi alert remains active with 150 refusals in 60 seconds.",
        ),
        (
            refusals(e, e, true, 900),
            "The Tukuyomi alert remains escalated with 900 refusals in 60 seconds.",
        ),
        (
            Notice::new(
                Kind::Status,
                Some(State::Starting),
                State::Normal,
                false,
                None,
            )
            .unwrap(),
            "Tukuyomi proxy status is readable again.",
        ),
        (
            Notice::new(
                Kind::Status,
                Some(State::Normal),
                State::Starting,
                false,
                None,
            )
            .unwrap(),
            "The Tukuyomi proxy is starting.",
        ),
        (
            Notice::new(Kind::Status, None, State::Stopping, false, None).unwrap(),
            "The Tukuyomi proxy is stopping.",
        ),
        (
            Notice::new(
                Kind::Status,
                Some(State::Stopping),
                State::Unreadable,
                false,
                None,
            )
            .unwrap(),
            "Tukuyomi proxy status cannot be read.",
        ),
        (
            Notice::new(
                Kind::Status,
                Some(State::Starting),
                State::Starting,
                true,
                None,
            )
            .unwrap(),
            "The Tukuyomi proxy is still starting.",
        ),
        (
            Notice::new(
                Kind::Status,
                Some(State::Stopping),
                State::Stopping,
                true,
                None,
            )
            .unwrap(),
            "The Tukuyomi proxy is still stopping.",
        ),
        (
            Notice::new(
                Kind::Status,
                Some(State::Unreadable),
                State::Unreadable,
                true,
                None,
            )
            .unwrap(),
            "Tukuyomi proxy status still cannot be read.",
        ),
        (
            Notice::new(Kind::Inspector, Some(State::Up), State::Down, false, None).unwrap(),
            "Tukuyomi inspection is unavailable.",
        ),
        (
            Notice::new(Kind::Inspector, None, State::Down, false, None).unwrap(),
            "Tukuyomi inspection is unavailable.",
        ),
        (
            Notice::new(Kind::Inspector, Some(State::Down), State::Down, true, None).unwrap(),
            "Tukuyomi inspection is still unavailable.",
        ),
        (
            Notice::new(Kind::Inspector, Some(State::Down), State::Up, false, None).unwrap(),
            "Tukuyomi inspection is available again.",
        ),
        (Notice::test(), "This is a Tukuyomi test notification."),
    ] {
        assert_eq!(text(&notice), sentence);
    }
    // The count and the seconds are the only numbers in a sentence, written without any mark.
    let big = refusals(State::Quiet, State::Active, false, u64::MAX);
    assert!(text(&big).contains("18446744073709551615 refusals in 60 seconds"));
}

#[test]
fn a_notice_that_is_not_a_change_or_a_repeat_that_is_said_is_not_made() {
    let none = |kind, previous, state, repeat, counts| {
        Notice::new(kind, previous, state, repeat, counts).is_none()
    };
    let c = Some(counts(1));
    // The state of the other kinds, and the numbers where they do not belong.
    assert!(none(
        Kind::Refusals,
        Some(State::Quiet),
        State::Up,
        false,
        c
    ));
    assert!(none(
        Kind::Refusals,
        Some(State::Up),
        State::Active,
        false,
        c
    ));
    assert!(none(
        Kind::Refusals,
        Some(State::Quiet),
        State::Active,
        false,
        None
    ));
    assert!(none(
        Kind::Status,
        Some(State::Normal),
        State::Starting,
        false,
        c
    ));
    assert!(none(
        Kind::Inspector,
        Some(State::Up),
        State::Down,
        false,
        c
    ));
    assert!(none(Kind::Test, None, State::Test, false, c));
    // No change is a repeat, and a repeat is a change of nothing.
    assert!(none(
        Kind::Refusals,
        Some(State::Active),
        State::Active,
        false,
        c
    ));
    assert!(none(
        Kind::Refusals,
        Some(State::Active),
        State::Escalated,
        true,
        c
    ));
    // What is all well is not said again, and a first look that is all well says nothing.
    assert!(none(
        Kind::Refusals,
        Some(State::Quiet),
        State::Quiet,
        false,
        c
    ));
    assert!(none(
        Kind::Refusals,
        Some(State::Quiet),
        State::Quiet,
        true,
        c
    ));
    assert!(none(Kind::Refusals, None, State::Active, false, c));
    assert!(none(Kind::Status, None, State::Normal, false, None));
    assert!(none(
        Kind::Status,
        Some(State::Normal),
        State::Normal,
        false,
        None
    ));
    assert!(none(
        Kind::Status,
        Some(State::Normal),
        State::Normal,
        true,
        None
    ));
    assert!(none(Kind::Inspector, None, State::Up, false, None));
    assert!(none(
        Kind::Inspector,
        Some(State::Up),
        State::Up,
        false,
        None
    ));
    assert!(none(
        Kind::Inspector,
        Some(State::Up),
        State::Up,
        true,
        None
    ));
    assert!(none(
        Kind::Inspector,
        Some(State::Down),
        State::Down,
        false,
        None
    ));
    assert!(none(Kind::Test, Some(State::Test), State::Test, true, None));
}

#[test]
fn the_identifier_and_the_second_come_from_the_random_source_and_the_clock() {
    let one = event_id().unwrap();
    assert_eq!(one.len(), 32);
    assert!(
        one.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    assert_ne!(one, event_id().unwrap());
    // After 2020 and before the year 2200.
    assert!((1_577_836_800..7_258_118_400).contains(&now().unwrap()));
}
