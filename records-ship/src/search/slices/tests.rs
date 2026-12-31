use std::time::Duration;

use tukuyomi_proxy::log::search::{Micros, Wire};

use super::*;

/// What one statement asked for: the first and the last time, the position and the limit.
type Read = (Option<Micros>, Option<Micros>, Option<Position>, usize);

/// A table in memory that reads as the statements do: the records with the time in the range, after the position,
/// newest first by the time and the number, at most the limit.
struct Table {
    rows: Vec<Found>,
    reads: Vec<Read>,
    failing: Option<usize>,
}

impl Table {
    fn new(mut rows: Vec<Found>) -> Table {
        rows.sort_by_key(|row| std::cmp::Reverse((row.ts, row.id)));
        Table {
            rows,
            reads: Vec::new(),
            failing: None,
        }
    }
}

impl Backend for Table {
    async fn latest(&mut self) -> Result<Option<Micros>, Error> {
        Ok(self.rows.first().map(|row| row.ts))
    }

    async fn read(&mut self, slice: &Slice<'_>) -> Result<Vec<Found>, Error> {
        self.reads
            .push((slice.lower, slice.upper, slice.after, slice.limit));
        if self.failing == Some(self.reads.len()) {
            return Err(Error::new(crate::store::TIMEOUT));
        }
        Ok(self
            .rows
            .iter()
            .filter(|row| slice.lower.is_none_or(|lower| row.ts >= lower))
            .filter(|row| slice.upper.is_none_or(|upper| row.ts <= upper))
            .filter(|row| {
                slice
                    .after
                    .is_none_or(|after| (row.ts, row.id) < (after.ts, after.id))
            })
            .take(slice.limit)
            .cloned()
            .collect())
    }
}

fn micros(text: &str) -> Micros {
    Micros::parse(text).unwrap()
}

fn row(id: i64, ts: &str) -> Found {
    Found {
        id,
        ts: micros(ts),
        raw: format!("{{\"ts\":\"{ts}\",\"id\":{id}}}"),
    }
}

fn request(from: &str, to: &str, after: Option<(&str, i64)>) -> Request {
    let wire = Wire {
        op: "search".to_owned(),
        from: Some(from.to_owned()),
        to: Some(to.to_owned()),
        after_ts: after.map(|(ts, _)| ts.to_owned()),
        after_id: after.map(|(_, id)| id.to_string()),
        ..Wire::default()
    };
    Request::from_wire(&wire).unwrap()
}

fn run(table: &mut Table, request: &Request, budget: Duration) -> Result<Page, Error> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(search(table, request, Instant::now(), budget))
}

const WIDE: Duration = Duration::from_secs(3600);

/// The numbers of the records of a page, in order.
fn ids(page: &Page) -> Vec<i64> {
    page.lines
        .iter()
        .map(|line| {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            value["id"].as_i64().unwrap()
        })
        .collect()
}

/// The pages of the request, going on from each `next` until there is none.
fn all_pages(table: &mut Table, first: Request, budget: Duration) -> Vec<Vec<i64>> {
    let mut request = first;
    let mut pages = Vec::new();
    for _ in 0..1000 {
        let page = run(table, &request, budget).unwrap();
        pages.push(ids(&page));
        match page.next {
            None => return pages,
            Some(next) => request.after = Some(next),
        }
    }
    panic!("the pages do not end");
}

#[test]
fn a_range_with_a_few_records_is_one_page_that_reads_every_slice_of_it() {
    let mut table = Table::new(vec![
        row(1, "2026-12-30T01:00:00Z"),
        row(2, "2026-12-30T07:00:00Z"),
        row(3, "2026-12-30T23:59:59.999999Z"),
    ]);
    let asked = request("2026-12-30T00:00:00Z", "2026-12-31T00:00:00Z", None);
    let page = run(&mut table, &asked, WIDE).unwrap();
    assert_eq!(page.next, None);
    assert_eq!(page.latest, Some(micros("2026-12-30T23:59:59.999999Z")));
    assert_eq!(ids(&page), [3, 2, 1]);
    // Slices of 6 hours from the end of the range back, none with a position. The range is 24 hours and a microsecond
    // long (both ends are in it), so a fifth slice holds its first microsecond.
    assert_eq!(table.reads.len(), 5);
    assert_eq!(
        table.reads[0],
        (
            Some(micros("2026-12-30T18:00:00.000001Z")),
            Some(micros("2026-12-31T00:00:00Z")),
            None,
            501
        )
    );
    // The slices touch and do not overlap.
    assert_eq!(table.reads[1].1, Some(micros("2026-12-30T18:00:00Z")));
    assert_eq!(
        table.reads[1].0,
        Some(micros("2026-12-30T12:00:00.000001Z"))
    );
    assert_eq!(
        table.reads[4],
        (
            Some(micros("2026-12-30T00:00:00Z")),
            Some(micros("2026-12-30T00:00:00Z")),
            None,
            // Three records are held already, so room for 497 more, and one to tell that there are more.
            498
        )
    );
}

#[test]
fn pages_of_many_records_have_no_gap_and_no_repeat() {
    // 1300 records over a day, three of each time, so that the number has to tell them apart.
    let rows: Vec<Found> = (0..1300)
        .map(|n| {
            let second = n / 3 * 66;
            row(
                n + 1,
                &format!(
                    "2026-12-30T{:02}:{:02}:{:02}Z",
                    second / 3600,
                    second % 3600 / 60,
                    second % 60
                ),
            )
        })
        .collect();
    let mut table = Table::new(rows);
    let newest_first: Vec<i64> = table.rows.iter().map(|row| row.id).collect();
    let pages = all_pages(
        &mut table,
        request("2026-12-30T00:00:00Z", "2026-12-31T00:00:00Z", None),
        WIDE,
    );
    assert_eq!(
        pages.iter().map(Vec::len).collect::<Vec<_>>(),
        [500, 500, 300]
    );
    assert_eq!(pages.concat(), newest_first);
    // A statement asks for one record more than the answer has room for.
    assert!(table.reads.iter().all(|read| (1..=501).contains(&read.3)));
}

#[test]
fn the_longest_range_is_125_slices_and_each_ends_where_the_next_begins() {
    let mut table = Table::new(Vec::new());
    let page = run(
        &mut table,
        &request("2026-12-01T00:00:00Z", "2027-01-01T00:00:00Z", None),
        WIDE,
    )
    .unwrap();
    assert_eq!((page.lines.len(), page.next, page.latest), (0, None, None));
    assert_eq!(table.reads.len(), 125);
    for pair in table.reads.windows(2) {
        let (above, below) = (pair[0].0.unwrap(), pair[1].1.unwrap());
        assert_eq!(above.since(below), 1);
    }
    assert_eq!(table.reads[124].0, Some(micros("2026-12-01T00:00:00Z")));
}

#[test]
fn an_answer_that_is_full_at_the_end_of_a_slice_goes_on_from_the_start_of_that_slice() {
    // 500 records, all in the newest slice of a day.
    let rows: Vec<Found> = (0..500)
        .map(|n| {
            row(
                n + 1,
                &format!("2026-12-30T23:{:02}:{:02}Z", n / 60, n % 60),
            )
        })
        .collect();
    let mut table = Table::new(rows);
    let asked = request("2026-12-30T00:00:00Z", "2026-12-31T00:00:00Z", None);
    let page = run(&mut table, &asked, WIDE).unwrap();
    assert_eq!(page.lines.len(), ROWS);
    let boundary = Position {
        ts: micros("2026-12-30T18:00:00.000001Z"),
        id: 0,
    };
    assert_eq!(page.next, Some(boundary));
    assert_eq!(table.reads.len(), 1);
    // The next request goes on from there and finds nothing more.
    let mut asked = asked;
    asked.after = page.next;
    let rest = run(&mut table, &asked, WIDE).unwrap();
    assert_eq!((rest.lines.len(), rest.next), (0, None));
    assert_eq!(
        table.reads[1],
        (
            Some(micros("2026-12-30T12:00:00.000002Z")),
            Some(micros("2026-12-30T18:00:00.000001Z")),
            Some(boundary),
            501
        )
    );
}

#[test]
fn a_search_that_has_found_nothing_when_its_time_is_up_says_how_far_it_got() {
    let mut table = Table::new(vec![row(1, "2026-12-30T01:00:00Z")]);
    let asked = request("2026-12-30T00:00:00Z", "2026-12-31T00:00:00Z", None);
    // No time at all: one slice is read all the same, and the answer is empty and goes on from its start.
    let page = run(&mut table, &asked, Duration::ZERO).unwrap();
    assert_eq!(page.lines.len(), 0);
    assert_eq!(table.reads.len(), 1);
    assert_eq!(
        page.next,
        Some(Position {
            ts: micros("2026-12-30T18:00:00.000001Z"),
            id: 0
        })
    );
    // Asked again and again, it gets back to the record, one slice at a time, and ends.
    let pages = all_pages(&mut table, asked, Duration::ZERO);
    assert_eq!(pages.len(), 5);
    assert_eq!(pages.concat(), [1]);
}

#[test]
fn a_position_inside_a_slice_starts_there_and_a_tie_in_time_is_told_by_the_number() {
    let mut table = Table::new(vec![
        row(1, "2026-12-30T10:00:00Z"),
        row(2, "2026-12-30T10:00:00Z"),
        row(3, "2026-12-30T10:00:00Z"),
        row(4, "2026-12-30T10:00:01Z"),
    ]);
    let asked = request(
        "2026-12-30T00:00:00Z",
        "2026-12-31T00:00:00Z",
        Some(("2026-12-30T10:00:00Z", 3)),
    );
    let page = run(&mut table, &asked, WIDE).unwrap();
    assert_eq!(ids(&page), [2, 1]);
    // The first statement ends at the time of the position and has the position; the next have neither.
    assert_eq!(table.reads[0].1, Some(micros("2026-12-30T10:00:00Z")));
    assert!(table.reads[0].2.is_some());
    assert!(table.reads[1..].iter().all(|read| read.2.is_none()));
}

#[test]
fn the_bytes_of_an_answer_are_held_and_the_pages_still_have_every_record_once() {
    let long = "x".repeat(LINE_MAX - 40);
    let rows: Vec<Found> = (0..400)
        .map(|n| Found {
            id: n + 1,
            ts: micros("2026-12-30T10:00:00Z").plus(n * 1000).unwrap(),
            raw: format!("{{\"id\":{},\"pad\":\"{long}\"}}", n + 1),
        })
        .collect();
    let mut table = Table::new(rows);
    let newest_first: Vec<i64> = table.rows.iter().map(|row| row.id).collect();
    let mut request = request("2026-12-30T00:00:00Z", "2026-12-31T00:00:00Z", None);
    let (mut seen, mut pages) = (Vec::new(), 0);
    loop {
        let page = run(&mut table, &request, WIDE).unwrap();
        let bytes: usize = page.lines.iter().map(String::len).sum();
        assert!(bytes <= ANSWER_BYTES && page.lines.len() <= ROWS);
        seen.extend(ids(&page));
        pages += 1;
        match page.next {
            None => break,
            Some(next) => request.after = Some(next),
        }
    }
    assert_eq!(seen, newest_first);
    // About 12 KiB a line: 2 MiB holds a little over 170 of them.
    assert!((2..=4).contains(&pages), "{pages}");
}

#[test]
fn a_line_that_cannot_be_sent_is_left_out_and_not_counted() {
    let mut rows = vec![
        row(1, "2026-12-30T10:00:00Z"),
        row(5, "2026-12-30T10:00:05Z"),
    ];
    for (n, raw) in [
        (2, String::new()),
        (3, "x".repeat(LINE_MAX + 1)),
        (4, "a\nb".to_owned()),
    ] {
        rows.push(Found {
            id: n,
            ts: micros("2026-12-30T10:00:00Z")
                .plus(n * SECOND_MICROS)
                .unwrap(),
            raw,
        });
    }
    let mut table = Table::new(rows);
    let asked = request("2026-12-30T00:00:00Z", "2026-12-31T00:00:00Z", None);
    let page = run(&mut table, &asked, WIDE).unwrap();
    assert_eq!(ids(&page), [5, 1]);
    // A line of exactly the longest length is sent.
    let at_limit = Found {
        id: 9,
        ts: micros("2026-12-30T11:00:00Z"),
        raw: "y".repeat(LINE_MAX),
    };
    let mut table = Table::new(vec![at_limit]);
    assert_eq!(run(&mut table, &asked, WIDE).unwrap().lines.len(), 1);
}

#[test]
fn rows_that_cannot_be_sent_count_for_the_limit_and_the_slice_is_read_on_after_them() {
    // 600 rows in one slice, and the 10 newest, and some in the middle, cannot be sent. The first statement has a limit
    // of 501 and comes back with that many rows, 10 of them unsendable: the answer has room, the slice has more.
    let base = micros("2026-12-30T20:00:00Z");
    let unsendable = |n: i64| n > 590 || n % 97 == 0;
    let rows: Vec<Found> = (1..=600)
        .map(|n| Found {
            id: n,
            ts: base.plus(n * 1000).unwrap(),
            raw: if unsendable(n) {
                String::new()
            } else {
                format!("{{\"ts\":\"x\",\"id\":{n}}}")
            },
        })
        .collect();
    let want: Vec<i64> = (1..=600).rev().filter(|n| !unsendable(*n)).collect();
    let mut table = Table::new(rows.clone());
    let asked = request("2026-12-30T00:00:00Z", "2026-12-31T00:00:00Z", None);
    let first = run(&mut table, &asked, WIDE).unwrap();
    // The answer is full, not "finished", and it has the 500 newest that can be sent.
    assert_eq!(first.lines.len(), ROWS);
    assert_eq!(ids(&first), want[..ROWS]);
    assert!(first.next.is_some());
    // The second statement of the slice goes on after the last row found (id 100, not the last row taken), with the
    // limit that the room of the answer leaves, and no new slice began meanwhile.
    assert_eq!(table.reads[0].3, 501);
    assert_eq!(table.reads[1].2.map(|after| after.id), Some(100));
    // 15 of the 501 rows could not be sent (the 10 newest and 5 in the middle), so the answer has 486 and room for 14.
    assert_eq!(table.reads[1].3, 15);
    assert_eq!(table.reads[1].1, table.reads[1].2.map(|after| after.ts));
    // All the pages together give every row that can be sent, once, whatever the time that a search has.
    for budget in [WIDE, Duration::ZERO] {
        let mut table = Table::new(rows.clone());
        let pages = all_pages(&mut table, asked.clone(), budget);
        assert_eq!(pages.concat(), want);
        assert!(pages.iter().all(|page| page.len() <= ROWS));
    }
}

#[test]
fn a_search_by_the_number_of_a_request_goes_on_past_rows_that_cannot_be_sent() {
    let rows: Vec<Found> = (1..=700)
        .map(|n| Found {
            id: n,
            ts: micros("2026-12-30T10:00:00Z"),
            raw: if n > 690 {
                "a\nb".to_owned()
            } else {
                format!("{{\"id\":{n}}}")
            },
        })
        .collect();
    let wire = Wire {
        op: "search".to_owned(),
        id: Some("a1".to_owned()),
        ..Wire::default()
    };
    let asked = Request::from_wire(&wire).unwrap();
    let mut table = Table::new(rows);
    let pages = all_pages(&mut table, asked, WIDE);
    assert_eq!(pages.concat(), (1..=690).rev().collect::<Vec<_>>());
    assert!(table.reads.iter().all(|read| read.0.is_none()));
}

const SECOND_MICROS: i64 = 1_000_000;

#[test]
fn a_search_by_the_number_of_a_request_is_one_read_without_a_time() {
    let wire = Wire {
        op: "search".to_owned(),
        id: Some("a1".to_owned()),
        ..Wire::default()
    };
    let asked = Request::from_wire(&wire).unwrap();
    assert_eq!(asked.range, None);
    let rows: Vec<Found> = (0..501)
        .map(|n| row(n + 1, "2026-12-30T10:00:00Z"))
        .collect();
    let mut table = Table::new(rows);
    let page = run(&mut table, &asked, WIDE).unwrap();
    assert_eq!(table.reads, [(None, None, None, 501)]);
    assert_eq!(page.lines.len(), ROWS);
    // It has more than an answer holds, so it says where to go on: after the last record that it gave.
    assert_eq!(
        page.next,
        Some(Position {
            ts: micros("2026-12-30T10:00:00Z"),
            id: 2
        })
    );
    let mut asked = asked;
    asked.after = page.next;
    let rest = run(&mut table, &asked, WIDE).unwrap();
    assert_eq!((ids(&rest), rest.next), (vec![1], None));
}

#[test]
fn a_slice_that_fails_fails_the_search_with_what_the_database_said() {
    let mut table = Table::new(vec![row(1, "2026-12-30T01:00:00Z")]);
    table.failing = Some(2);
    let asked = request("2026-12-30T00:00:00Z", "2026-12-31T00:00:00Z", None);
    let error = run(&mut table, &asked, WIDE).unwrap_err();
    assert_eq!(error.what, crate::store::TIMEOUT);
    assert_eq!(table.reads.len(), 2);
}
