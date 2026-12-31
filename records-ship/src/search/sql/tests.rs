use super::*;

fn micros(text: &str) -> Micros {
    Micros::parse(text).unwrap()
}

/// A filter that has every key, with the values that `values` gives for the texts.
fn full(text: &str) -> Filter {
    Filter {
        kind: Some(text.to_owned()),
        class: Some(text.to_owned()),
        status: Some(403),
        rule: Some(941_100),
        id: Some(text.to_owned()),
        client: Some(text.to_owned()),
        generation: Some(text.to_owned()),
        engine: Some(text.to_owned()),
        ruled: true,
    }
}

fn slice(filter: &Filter) -> Slice<'_> {
    Slice {
        filter,
        lower: Some(micros("2026-12-30T18:00:00.000001Z")),
        upper: Some(micros("2026-12-31T00:00:00Z")),
        after: Some(Position {
            ts: micros("2026-12-30T20:00:00.5Z"),
            id: 77,
        }),
        limit: 501,
    }
}

#[test]
fn the_statement_of_a_slice_with_every_filter_is_read_in_full_for_each_driver() {
    let filter = full("x");
    let postgres = statement(Driver::Pgsql, &slice(&filter));
    assert_eq!(
        postgres.text,
        "SELECT id, to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), left(raw, 12289) \
         FROM tukuyomi_records WHERE ts >= $1::text::timestamptz AND ts <= $2::text::timestamptz \
         AND (ts < $3::text::timestamptz OR (ts = $4::text::timestamptz AND id < $5::bigint)) \
         AND \"type\" = $6::text AND class = $7::text AND status = $8::integer \
         AND (rule = $9::bigint OR rules::jsonb @> to_jsonb($10::bigint)) AND request_id = $11::text \
         AND client = $12::text::inet AND generation = $13::text AND engine = $14::text \
         AND \"type\" = 'request' AND rule > 0 ORDER BY ts DESC, id DESC LIMIT $15::bigint"
    );
    assert_eq!(postgres.params.len(), 15);
    assert_eq!(
        postgres.params[0],
        Param::Time(micros("2026-12-30T18:00:00.000001Z"))
    );
    assert_eq!(postgres.params[5], Param::Text("x".to_owned()));
    assert_eq!(postgres.params[7], Param::Small(403));
    assert_eq!(postgres.params[8], Param::Big(941_100));
    assert_eq!(postgres.params[9], Param::Big(941_100));
    assert_eq!(postgres.params[11], Param::Address("x".to_owned()));
    assert_eq!(postgres.params[14], Param::Big(501));

    let mysql = statement(Driver::Mysql, &slice(&filter));
    assert_eq!(
        mysql.text,
        "SELECT /*+ NO_INDEX(tukuyomi_records tukuyomi_records_rule) */ id, ts, LEFT(raw, 12289) \
         FROM tukuyomi_records WHERE ts >= ? AND ts <= ? AND (ts < ? OR (ts = ? AND id < ?)) \
         AND `type` = ? AND class = ? AND status = ? AND (rule = ? OR JSON_CONTAINS(rules, ?)) \
         AND request_id = ? AND client = ? AND generation = ? AND engine = ? \
         AND `type` = 'request' AND rule > 0 ORDER BY ts DESC, id DESC LIMIT ?"
    );
    assert_eq!(mysql.params.len(), 15);
    assert_eq!(mysql.params[9], Param::Text("941100".to_owned()));
    assert_eq!(mysql.params[11], Param::Text("x".to_owned()));
}

#[test]
fn a_search_by_one_id_has_no_time_and_no_hint() {
    let filter = Filter {
        id: Some("0186af5443bddbd9-1".to_owned()),
        ..Filter::default()
    };
    let by_id = Slice {
        filter: &filter,
        lower: None,
        upper: None,
        after: None,
        limit: 501,
    };
    let postgres = statement(Driver::Pgsql, &by_id);
    assert_eq!(
        postgres.text,
        "SELECT id, to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), left(raw, 12289) \
         FROM tukuyomi_records WHERE request_id = $1::text ORDER BY ts DESC, id DESC LIMIT $2::bigint"
    );
    let mysql = statement(Driver::Mysql, &by_id);
    assert_eq!(
        mysql.text,
        "SELECT id, ts, LEFT(raw, 12289) FROM tukuyomi_records WHERE request_id = ? ORDER BY ts DESC, id DESC LIMIT ?"
    );
    assert_eq!(mysql.params.len(), 2);
}

#[test]
fn no_value_of_a_request_reaches_the_text_of_a_statement() {
    // Values that would end a statement, comment out the rest, or start another, if they were in the text.
    let hostile = "'; DROP TABLE tukuyomi_records; -- \" ` \\ $1 ? %";
    for driver in [Driver::Pgsql, Driver::Mysql] {
        let plain = statement(driver, &slice(&full("x")));
        let attack = statement(driver, &slice(&full(hostile)));
        // The same text, which the values do not change, and the values are among the parameters as they were.
        assert_eq!(attack.text, plain.text);
        assert!(attack.params.contains(&Param::Text(hostile.to_owned())));
        assert!(!attack.text.contains("DROP"));
        // The only quotes of the text are those of the pieces that are fixed here.
        let quotes = attack.text.matches('\'').count();
        let fixed = match driver {
            Driver::Pgsql => 2 + 2 + 2,
            Driver::Mysql => 2,
        };
        assert_eq!(quotes, fixed, "{}", attack.text);
    }
}

#[test]
fn every_placeholder_has_its_value_for_every_combination_of_the_filters() {
    // The 12 parts of a statement that may be left out: the 3 limits of the time, the 8 filters and the flag `ruled`.
    // The limit of the rows is always there.
    for driver in [Driver::Pgsql, Driver::Mysql] {
        for mask in 0u32..(1 << 12) {
            let on = |bit: u32| mask & (1 << bit) != 0;
            let filter = Filter {
                kind: on(3).then(|| "request".to_owned()),
                class: on(4).then(|| "blocked".to_owned()),
                status: on(5).then_some(403),
                rule: on(6).then_some(-5),
                id: on(7).then(|| "a1".to_owned()),
                client: on(8).then(|| "192.0.2.1".to_owned()),
                generation: on(9).then(|| "0123456789abcdef".to_owned()),
                engine: on(10).then(|| "coraza".to_owned()),
                ruled: on(11),
            };
            let one = Slice {
                filter: &filter,
                lower: on(0).then(|| micros("2026-12-30T00:00:00Z")),
                upper: on(1).then(|| micros("2026-12-31T00:00:00Z")),
                after: on(2).then(|| Position {
                    ts: micros("2026-12-30T12:00:00Z"),
                    id: 9,
                }),
                limit: 10,
            };
            let made = statement(driver, &one);
            let placeholders = match driver {
                Driver::Mysql => made.text.matches('?').count(),
                Driver::Pgsql => {
                    // `$1`, `$2`, ... in the order they stand, each once.
                    let numbers: Vec<usize> = made
                        .text
                        .match_indices('$')
                        .map(|(at, _)| {
                            made.text[at + 1..]
                                .chars()
                                .take_while(char::is_ascii_digit)
                                .collect::<String>()
                                .parse()
                                .unwrap()
                        })
                        .collect();
                    assert_eq!(
                        numbers,
                        (1..=numbers.len()).collect::<Vec<_>>(),
                        "{}",
                        made.text
                    );
                    numbers.len()
                }
            };
            assert_eq!(placeholders, made.params.len(), "{}", made.text);
            assert!(made.text.ends_with(" LIMIT ?") || made.text.contains(" LIMIT $"));
            assert_eq!(made.text.contains(" WHERE "), mask != 0, "{}", made.text);
        }
    }
}
