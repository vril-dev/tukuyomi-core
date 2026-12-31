use super::*;

fn wire() -> Wire {
    Wire {
        op: "search".to_owned(),
        from: Some("2026-12-30T00:00:00Z".to_owned()),
        to: Some("2026-12-31T00:00:00Z".to_owned()),
        ..Wire::default()
    }
}

fn refused(wire: Wire) -> &'static str {
    Request::from_wire(&wire).expect_err("the request is refused")
}

fn micros(text: &str) -> Micros {
    Micros::parse(text).unwrap()
}

#[test]
fn a_request_with_every_filter_is_read_and_written_in_one_form() {
    let wire = Wire {
        kind: Some("request".to_owned()),
        class: Some("blocked".to_owned()),
        status: Some("403".to_owned()),
        rule: Some("-5".to_owned()),
        id: Some("0186af5443bddbd9-1".to_owned()),
        client: Some("::ffff:192.0.2.1".to_owned()),
        generation: Some("a".repeat(64)),
        engine: Some("modsecurity".to_owned()),
        ruled: true,
        after_ts: Some("2026-12-30T12:00:00.123456789Z".to_owned()),
        after_id: Some("9223372036854775807".to_owned()),
        ..wire()
    };
    let request = Request::from_wire(&wire).unwrap();
    assert_eq!(request.filter.client.as_deref(), Some("192.0.2.1"));
    assert_eq!(
        request.filter.generation.as_deref(),
        Some("aaaaaaaaaaaaaaaa")
    );
    assert_eq!(request.filter.status, Some(403));
    assert_eq!(request.filter.rule, Some(-5));
    assert_eq!(
        request.after,
        Some(Position {
            ts: micros("2026-12-30T12:00:00.123456Z"),
            id: i64::MAX
        })
    );
    let line = request.to_line();
    assert!(line.len() <= REQUEST_MAX, "{}", line.len());
    assert!(line.ends_with('\n'));
    assert_eq!(
        Request::from_line(line.trim_end().as_bytes()).unwrap(),
        request
    );
    // The longest values of every key still fit the line.
    let longest = Wire {
        class: Some("a".repeat(32)),
        rule: Some("-9223372036854775808".to_owned()),
        id: Some("a".repeat(ID_MAX)),
        client: Some("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe".to_owned()),
        generation: Some("f".repeat(64)),
        after_ts: Some("9999-12-31T23:59:59.999000Z".to_owned()),
        after_id: Some("9223372036854775807".to_owned()),
        from: Some("9999-12-01T00:00:00.999999Z".to_owned()),
        to: Some("9999-12-31T23:59:59.999999Z".to_owned()),
        ..wire.clone()
    };
    let line = Request::from_wire(&longest).unwrap().to_line();
    assert!(line.len() <= REQUEST_MAX, "{}", line.len());
}

#[test]
fn a_filter_that_is_not_of_its_form_is_refused() {
    let with = |change: fn(&mut Wire)| {
        let mut wire = wire();
        change(&mut wire);
        refused(wire)
    };
    let bad = refusal::FIELD;
    assert_eq!(with(|w| w.op = "delete".to_owned()), bad);
    assert_eq!(with(|w| w.kind = Some("unknown".to_owned())), bad);
    assert_eq!(with(|w| w.class = Some("Blocked".to_owned())), bad);
    assert_eq!(with(|w| w.class = Some("a".repeat(33))), bad);
    assert_eq!(with(|w| w.class = Some(String::new())), bad);
    assert_eq!(with(|w| w.status = Some("1000".to_owned())), bad);
    assert_eq!(with(|w| w.status = Some("-1".to_owned())), bad);
    assert_eq!(with(|w| w.rule = Some("1; DROP TABLE x".to_owned())), bad);
    assert_eq!(
        with(|w| w.rule = Some("9223372036854775808".to_owned())),
        bad
    );
    assert_eq!(with(|w| w.id = Some("A".to_owned())), bad);
    assert_eq!(with(|w| w.id = Some("a".repeat(ID_MAX + 1))), bad);
    assert_eq!(with(|w| w.client = Some("192.0.2.1/24".to_owned())), bad);
    assert_eq!(with(|w| w.client = Some("example.test".to_owned())), bad);
    assert_eq!(with(|w| w.generation = Some("a".repeat(15))), bad);
    assert_eq!(with(|w| w.generation = Some("A".repeat(16))), bad);
    assert_eq!(with(|w| w.engine = Some("Coraza".to_owned())), bad);
    assert_eq!(with(|w| w.engine = Some("' OR 1=1 --".to_owned())), bad);
    // The filters that are right at their limits are taken.
    for good in [
        |w: &mut Wire| w.class = Some("a".repeat(32)),
        |w: &mut Wire| w.status = Some("999".to_owned()),
        |w: &mut Wire| w.id = Some("a".repeat(ID_MAX)),
        |w: &mut Wire| w.generation = Some("a".repeat(16)),
        |w: &mut Wire| w.kind = Some("dropped".to_owned()),
    ] {
        let mut wire = wire();
        good(&mut wire);
        assert!(Request::from_wire(&wire).is_ok());
    }
}

#[test]
fn the_range_is_needed_and_is_at_most_31_days() {
    let with = |from: Option<&str>, to: Option<&str>, id: Option<&str>| {
        Request::from_wire(&Wire {
            from: from.map(str::to_owned),
            to: to.map(str::to_owned),
            id: id.map(str::to_owned),
            ..wire()
        })
    };
    let start = "2026-12-01T00:00:00Z";
    assert!(with(Some(start), Some("2026-12-02T00:00:00Z"), None).is_ok());
    // 31 days to the millisecond, and one millisecond more. The range is in milliseconds: what is finer is cut off, as in
    // the search of the record files.
    assert!(with(Some(start), Some("2027-01-01T00:00:00Z"), None).is_ok());
    assert!(with(Some(start), Some("2027-01-01T00:00:00.000999Z"), None).is_ok());
    assert_eq!(
        with(Some(start), Some("2027-01-01T00:00:00.001Z"), None),
        Err(refusal::LONG)
    );
    let cut = with(
        Some("2026-12-01T00:00:00.1239999Z"),
        Some("2026-12-01T00:00:00.1239999Z"),
        None,
    )
    .unwrap();
    let ms = micros("2026-12-01T00:00:00.123Z");
    assert_eq!(cut.range, Some((ms, ms)));
    assert!(with(Some(start), Some(start), None).is_ok());
    assert_eq!(
        with(Some("2026-12-02T00:00:00Z"), Some(start), None),
        Err(refusal::BACKWARDS)
    );
    assert_eq!(with(Some(start), None, None), Err(refusal::NO_RANGE));
    assert_eq!(with(None, Some(start), None), Err(refusal::NO_RANGE));
    assert_eq!(with(None, Some(start), Some("a1")), Err(refusal::NO_RANGE));
    // A search by the number of a request alone has no range, and nothing else may go without one.
    assert_eq!(with(None, None, None), Err(refusal::NO_FROM));
    let by_id = with(None, None, Some("0186af5443bddbd9-1")).unwrap();
    assert_eq!(by_id.range, None);
    // With a range, the number of the request is one more filter.
    assert!(with(Some(start), Some("2026-12-02T00:00:00Z"), Some("a1")).is_ok());
    assert_eq!(
        with(Some("not a time"), Some("2026-12-02T00:00:00Z"), None),
        Err(refusal::FIELD)
    );
}

#[test]
fn the_position_has_both_parts_and_is_in_the_range() {
    let with = |ts: Option<&str>, id: Option<&str>| {
        Request::from_wire(&Wire {
            after_ts: ts.map(str::to_owned),
            after_id: id.map(str::to_owned),
            ..wire()
        })
    };
    assert!(with(None, None).unwrap().after.is_none());
    assert_eq!(
        with(Some("2026-12-30T12:00:00Z"), None),
        Err(refusal::AFTER)
    );
    assert_eq!(with(None, Some("5")), Err(refusal::AFTER));
    // The first and the last time of the range are in it, and a microsecond outside is not.
    assert!(with(Some("2026-12-30T00:00:00Z"), Some("0")).is_ok());
    assert!(with(Some("2026-12-31T00:00:00Z"), Some("1")).is_ok());
    assert_eq!(
        with(Some("2026-12-29T23:59:59.999999Z"), Some("1")),
        Err(refusal::OUTSIDE)
    );
    assert_eq!(
        with(Some("2026-12-31T00:00:00.000001Z"), Some("1")),
        Err(refusal::OUTSIDE)
    );
    for id in [
        "",
        "-1",
        "1.5",
        "9223372036854775808",
        "99999999999999999999",
    ] {
        assert_eq!(
            with(Some("2026-12-30T12:00:00Z"), Some(id)),
            Err(refusal::FIELD),
            "{id}"
        );
    }
    // A search by the number of a request has no range to hold the position to.
    let by_id = Request::from_wire(&Wire {
        from: None,
        to: None,
        id: Some("a1".to_owned()),
        after_ts: Some("2026-12-30T12:00:00Z".to_owned()),
        after_id: Some("3".to_owned()),
        ..wire()
    });
    assert!(by_id.is_ok());
}

#[test]
fn a_line_has_exactly_the_keys_of_a_request() {
    let full = r#"{"op":"search","from":"2026-12-30T00:00:00Z","to":"2026-12-31T00:00:00Z","type":null,"class":null,"status":null,"rule":null,"id":null,"client":null,"generation":null,"engine":null,"ruled":false,"after_ts":null,"after_id":null}"#;
    assert!(Request::from_line(full.as_bytes()).is_ok());
    for bad in [
        // A key that is not known, a key that is left out, and a value of another kind.
        full.replace("\"op\":\"search\",", "\"op\":\"search\",\"sql\":\"x\","),
        full.replace("\"engine\":null,", ""),
        full.replace("\"ruled\":false", "\"ruled\":null"),
        full.replace("\"status\":null", "\"status\":403"),
        full.replace("\"after_id\":null", "\"after_id\":[]"),
        full.replace("\"type\":null,", "\"type\":null,\"type\":null,"),
        String::new(),
        "[]".to_owned(),
        "{}".to_owned(),
    ] {
        assert_eq!(
            Request::from_line(bad.as_bytes()),
            Err(refusal::FIELD),
            "{bad}"
        );
    }
}
