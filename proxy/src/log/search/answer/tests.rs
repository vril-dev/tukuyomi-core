use super::*;

fn position(text: &str, id: i64) -> Position {
    Position {
        ts: Micros::parse(text).unwrap(),
        id,
    }
}

fn page(lines: &[&str]) -> Page {
    Page {
        lines: lines.iter().map(|line| (*line).to_owned()).collect(),
        next: Some(position("2026-12-31T00:00:00.5Z", 77)),
        latest: Micros::parse("2026-12-31T00:00:01Z"),
    }
}

fn head(count: usize) -> String {
    format!("{{\"result\":\"ok\",\"count\":{count},\"next\":null,\"latest\":null}}\n")
}

#[test]
fn a_page_goes_over_the_socket_and_comes_back_the_same() {
    let sent = page(&["{\"ts\":\"a\"}", "{\"ts\":\"b\"}"]);
    let bytes = encode(&Reply::Page(sent.clone()));
    assert_eq!(
        String::from_utf8_lossy(&bytes),
        "{\"result\":\"ok\",\"count\":2,\"next\":{\"ts\":\"2026-12-31T00:00:00.500000Z\",\"id\":\"77\"},\"latest\":\"2026-12-31T00:00:01.000000Z\"}\n{\"ts\":\"a\"}\n{\"ts\":\"b\"}\n"
    );
    assert_eq!(parse(&bytes), Some(Reply::Page(sent)));
    let empty = Page {
        lines: Vec::new(),
        next: None,
        latest: None,
    };
    let bytes = encode(&Reply::Page(empty.clone()));
    assert_eq!(String::from_utf8_lossy(&bytes), head(0));
    assert_eq!(parse(&bytes), Some(Reply::Page(empty)));
}

#[test]
fn every_failure_has_its_word_and_comes_back() {
    for failure in Failure::ALL {
        let bytes = encode(&Reply::Failed(failure));
        assert_eq!(
            String::from_utf8_lossy(&bytes),
            format!(
                "{{\"result\":\"error\",\"reason\":\"{}\"}}\n",
                failure.word()
            )
        );
        assert_eq!(parse(&bytes), Some(Reply::Failed(failure)));
    }
}

#[test]
fn an_answer_that_is_not_the_one_of_the_search_process_is_refused() {
    assert!(parse(format!("{}x\n", head(1)).as_bytes()).is_some());
    for bad in [
        // The count and the lines differ, or a line feed is missing.
        head(1),
        format!("{}x", head(1)),
        format!("{}x\ny\n", head(1)),
        format!("{}\n", head(1)),
        format!("{}x\n\n", head(1)),
        // The header has another key, lacks one, or has a value that is not of its form.
        "{\"result\":\"ok\",\"count\":0,\"next\":null,\"latest\":null,\"more\":1}\n".to_owned(),
        "{\"result\":\"ok\",\"count\":0,\"next\":null}\n".to_owned(),
        head(ROWS + 1),
        "{\"result\":\"ok\",\"count\":0,\"next\":{\"ts\":\"x\",\"id\":\"1\"},\"latest\":null}\n"
            .to_owned(),
        "{\"result\":\"ok\",\"count\":0,\"next\":{\"ts\":\"2026-12-31T00:00:00Z\",\"id\":\"-1\"},\"latest\":null}\n"
            .to_owned(),
        "{\"result\":\"ok\",\"count\":0,\"next\":{\"ts\":\"2026-12-31T00:00:00Z\",\"id\":\"9999999999999999999\"},\"latest\":null}\n"
            .to_owned(),
        "{\"result\":\"ok\",\"count\":0,\"next\":null,\"latest\":\"later\"}\n".to_owned(),
        "{\"result\":\"error\",\"reason\":\"the database said so\"}\n".to_owned(),
        "{\"result\":\"error\",\"reason\":\"failed\"}\nx\n".to_owned(),
        "{\"result\":\"maybe\"}\n".to_owned(),
        "not json\n".to_owned(),
        String::new(),
    ] {
        assert_eq!(parse(bad.as_bytes()), None, "{bad}");
    }
    // Not UTF-8.
    let mut bytes = head(1).into_bytes();
    bytes.extend_from_slice(b"\xff\xfe\n");
    assert_eq!(parse(&bytes), None);
}

#[test]
fn the_sizes_of_an_answer_are_held_at_their_limits() {
    let at_limit = format!("{}{}\n", head(1), "x".repeat(LINE_MAX));
    assert!(parse(at_limit.as_bytes()).is_some());
    let over = format!("{}{}\n", head(1), "x".repeat(LINE_MAX + 1));
    assert_eq!(parse(over.as_bytes()), None);

    // 500 lines is the most; 2 MiB of them in all.
    let short = format!("{}\n", "y".repeat(100));
    let five_hundred = format!("{}{}", head(ROWS), short.repeat(ROWS));
    assert!(parse(five_hundred.as_bytes()).is_some());
    let too_many = format!("{}{}", head(ROWS + 1), short.repeat(ROWS + 1));
    assert_eq!(parse(too_many.as_bytes()), None);

    let each = ANSWER_BYTES / ROWS;
    let lines = |size: usize| {
        format!(
            "{}{}",
            head(ROWS),
            format!("{}\n", "z".repeat(size)).repeat(ROWS)
        )
    };
    assert!(each * ROWS <= ANSWER_BYTES && (each + 1) * ROWS > ANSWER_BYTES);
    assert!(parse(lines(each).as_bytes()).is_some());
    assert_eq!(parse(lines(each + 1).as_bytes()), None);

    // A header that is not short is not a header.
    let long_head = format!(
        "{{\"result\":\"ok\",\"count\":0,\"next\":null,\"latest\":null,\"x\":\"{}\"}}\n",
        "a".repeat(HEAD_MAX)
    );
    assert_eq!(parse(long_head.as_bytes()), None);
}
