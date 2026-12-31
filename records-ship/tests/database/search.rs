//! The tests of the search that are the same for every database: the records of a fixed table of 1300 lines over
//! three days are shipped into the database with the shipper's own store, and the search is asked for them. What each
//! filter means is told by a model that reads the lines as the search of the record files reads them.

use std::time::{Duration, Instant};

use tukuyomi_proxy::log::search::{BUDGET, Filter, Micros, Position, ROWS, Request, Wire};
use tukuyomi_records_ship::row::Row;
use tukuyomi_records_ship::search::slices::search;
use tukuyomi_records_ship::search::sql::Slice;
use tukuyomi_records_ship::search::{Backend, Source};
use tukuyomi_records_ship::store::Store;

use crate::support::at;

/// The first record is at this time, and a group of four records comes every 800 s.
const START: &str = "2026-12-29T00:00:00Z";
const COUNT: usize = 1300;

/// One line of the fixture, with the fields that the model reads.
pub struct Line {
    pub n: usize,
    pub ts: String,
    pub text: String,
    pub kind: &'static str,
    pub class: &'static str,
    pub status: i64,
    pub rule: Option<i64>,
    pub rules: Vec<i64>,
    pub client: String,
    pub id: String,
    pub generation: &'static str,
    pub engine: &'static str,
}

fn ts_of(n: usize) -> String {
    // The records of a group of four have the same time.
    let at = Micros::parse(START)
        .unwrap()
        .plus(i64::try_from(n / 4).unwrap() * 800 * 1_000_000)
        .unwrap();
    // The proxy writes milliseconds.
    format!("{}Z", &at.text()[..23])
}

pub fn fixture() -> Vec<Line> {
    (0..COUNT)
        .map(|n| {
            let kind = if n % 50 == 0 {
                "line"
            } else if n % 97 == 0 {
                "connection"
            } else {
                "request"
            };
            let blocked = kind == "request" && n % 100 == 1;
            let class = match (kind, n % 30) {
                ("request", _) if blocked => "blocked",
                ("request", 2) => "rejected",
                _ => "forwarded",
            };
            let status = match class {
                "blocked" => 403,
                "rejected" => 429,
                _ if n % 1000 == 3 => 500,
                _ => 200,
            };
            let (rule, rules) = if blocked {
                let first = [941_100, 942_100, 930_120, 932_160][n / 100 % 4];
                (Some(949_110), vec![first, 949_110])
            } else if kind == "request" && n % 29 == 0 {
                // Matched but not decided, as a request in the detection mode has.
                (Some(-5), vec![920_350])
            } else {
                (None, Vec::new())
            };
            let client = if n % 211 == 0 {
                "::ffff:10.0.0.1".to_owned()
            } else if n % 5 == 0 {
                format!("2001:db8::{:x}", n % 9)
            } else {
                format!("10.0.{}.{}", n % 7, n % 251)
            };
            let id = format!("0186af5443bddbd9-{n}");
            let generation = if n % 2 == 0 {
                "a3f0c2d1e4b59687"
            } else {
                "0123456789abcdef"
            };
            let engine = ["coraza", "modsecurity", "coraza"][n % 3];
            let ts = ts_of(n);
            let mut text = serde_json::json!({
                "ts": ts, "type": kind, "id": id, "client": client, "method": "GET", "host": "www.example.test",
                "path": format!("/item/{n}"), "class": class, "status": status, "generation": generation,
                "engine": engine,
            });
            if let Some(rule) = rule {
                text["rule"] = rule.into();
                text["rules"] = rules.clone().into();
            }
            Line {
                n,
                ts,
                text: text.to_string(),
                kind,
                class,
                status,
                rule,
                rules,
                client,
                id,
                generation,
                engine,
            }
        })
        .collect()
}

/// Ships the lines of the fixture into the database behind `store`, in batches.
pub async fn ship_all<S: Store>(store: &mut S, lines: &[Line]) {
    let mut from = None;
    for (turn, chunk) in lines.chunks(300).enumerate() {
        let rows: Vec<Row> = chunk
            .iter()
            .map(|line| Row::of(line.text.as_bytes()))
            .collect();
        let to = at(turn as u64 + 1);
        store.commit(from, to, &rows).await.unwrap();
        from = Some(to);
    }
}

fn micros(text: &str) -> Micros {
    Micros::parse(text).unwrap()
}

/// The request for the whole fixture with `change` made to its wire form.
pub fn request(change: impl FnOnce(&mut Wire)) -> Request {
    let mut wire = Wire {
        op: "search".to_owned(),
        from: Some("2026-12-28T00:00:00Z".to_owned()),
        to: Some("2027-01-01T00:00:00Z".to_owned()),
        ..Wire::default()
    };
    change(&mut wire);
    Request::from_wire(&wire).unwrap()
}

/// The numbers of the records that the pages of `request` give, going on from each `next`, and how many pages.
pub async fn ids_of<B: Backend>(
    backend: &mut B,
    mut request: Request,
    budget: Duration,
) -> (Vec<usize>, usize) {
    let (mut found, mut pages) = (Vec::new(), 0);
    loop {
        pages += 1;
        assert!(pages < 2000, "the pages do not end");
        let page = search(backend, &request, Instant::now(), budget)
            .await
            .unwrap();
        assert!(page.lines.len() <= ROWS);
        for line in &page.lines {
            let value: serde_json::Value = serde_json::from_str(line).unwrap();
            let id = value["id"].as_str().unwrap();
            found.push(id.rsplit('-').next().unwrap().parse().unwrap());
        }
        match page.next {
            None => return (found, pages),
            Some(next) => request.after = Some(next),
        }
    }
}

type Pick = fn(&Line) -> bool;
/// A filter: its name, the change that it makes to a request, and the lines that it must give.
type Case = (&'static str, fn(&mut Wire), Pick);

/// The address as the shipper stores it and the search looks for it.
fn canonical(text: &str) -> String {
    text.parse::<std::net::IpAddr>()
        .map(|address| address.to_canonical().to_string())
        .unwrap()
}

/// Every filter, as the wire form and as the model: the numbers of the lines that have it, newest first.
fn cases() -> Vec<Case> {
    vec![
        (
            "type",
            |w| w.kind = Some("request".to_owned()),
            |l| l.kind == "request",
        ),
        (
            "type line",
            |w| w.kind = Some("line".to_owned()),
            |l| l.kind == "line",
        ),
        (
            "class",
            |w| w.class = Some("blocked".to_owned()),
            |l| l.class == "blocked",
        ),
        (
            "status",
            |w| w.status = Some("403".to_owned()),
            |l| l.status == 403,
        ),
        (
            "status none",
            |w| w.status = Some("418".to_owned()),
            |l| l.status == 418,
        ),
        (
            "rule as the verdict",
            |w| w.rule = Some("949110".to_owned()),
            |l| l.rule == Some(949_110),
        ),
        (
            "rule among the matched",
            |w| w.rule = Some("942100".to_owned()),
            |l| l.rules.contains(&942_100),
        ),
        (
            "rule negative",
            |w| w.rule = Some("-5".to_owned()),
            |l| l.rule == Some(-5) || l.rules.contains(&-5),
        ),
        (
            "rule none",
            |w| w.rule = Some("999999".to_owned()),
            |_| false,
        ),
        (
            "ruled",
            |w| w.ruled = true,
            |l| l.kind == "request" && l.rule.is_some_and(|r| r > 0),
        ),
        (
            "id",
            |w| w.id = Some("0186af5443bddbd9-777".to_owned()),
            |l| l.n == 777,
        ),
        (
            "client v4",
            |w| w.client = Some("10.0.3.3".to_owned()),
            |l| canonical(&l.client) == "10.0.3.3",
        ),
        (
            "client v6",
            |w| w.client = Some("2001:db8::3".to_owned()),
            |l| canonical(&l.client) == "2001:db8::3",
        ),
        (
            "client mapped",
            |w| w.client = Some("::ffff:10.0.0.1".to_owned()),
            |l| canonical(&l.client) == "10.0.0.1",
        ),
        (
            "generation",
            |w| w.generation = Some("a3f0c2d1e4b59687".to_owned()),
            |l| l.generation == "a3f0c2d1e4b59687",
        ),
        (
            "generation in full",
            |w| w.generation = Some(format!("0123456789abcdef{}", "0".repeat(48))),
            |l| l.generation == "0123456789abcdef",
        ),
        (
            "engine",
            |w| w.engine = Some("modsecurity".to_owned()),
            |l| l.engine == "modsecurity",
        ),
        (
            "two together",
            |w| {
                w.engine = Some("coraza".to_owned());
                w.class = Some("blocked".to_owned());
            },
            |l| l.engine == "coraza" && l.class == "blocked",
        ),
    ]
}

/// What every filter means is what the search of the record files makes of it, and the pages go on without a gap or a
/// repeat, also when each slice is a page of its own.
pub async fn the_filters_mean_what_they_mean_in_the_files<S: Source>(source: &S, lines: &[Line]) {
    let mut backend = source.open().await.unwrap();
    // All of it, newest first, in pages of 500.
    let everything: Vec<usize> = (0..COUNT).rev().collect();
    let (found, pages) = ids_of(&mut backend, request(|_| {}), BUDGET).await;
    assert_eq!(found, everything);
    assert!(pages >= 3, "{pages}");
    // The same when no time is given for more than one slice.
    let (found, pages_by_slice) = ids_of(&mut backend, request(|_| {}), Duration::ZERO).await;
    assert_eq!(found, everything);
    assert!(pages_by_slice > pages);
    for (name, change, pick) in cases() {
        let expected: Vec<usize> = lines
            .iter()
            .rev()
            .filter(|line| pick(line))
            .map(|line| line.n)
            .collect();
        let (found, _) = ids_of(&mut backend, request(change), BUDGET).await;
        assert_eq!(found, expected, "{name}");
        let (found, _) = ids_of(&mut backend, request(change), Duration::ZERO).await;
        assert_eq!(found, expected, "{name}, a slice at a time");
    }
    // A range of a part of the fixture: the first and the last time of it are in it.
    let (from, to) = (&lines[400].ts, &lines[899].ts);
    let part = request(|w| {
        w.from = Some(from.clone());
        w.to = Some(to.clone());
    });
    let expected: Vec<usize> = lines
        .iter()
        .rev()
        .filter(|line| line.ts >= *from && line.ts <= *to)
        .map(|line| line.n)
        .collect();
    assert_eq!(ids_of(&mut backend, part, BUDGET).await.0, expected);
    // By the number of a request alone, with no range.
    let by_id = request(|w| {
        w.from = None;
        w.to = None;
        w.id = Some("0186af5443bddbd9-1234".to_owned());
    });
    assert_eq!(ids_of(&mut backend, by_id, BUDGET).await.0, [1234]);
}

/// The newest time of the table is told, and a position goes on from the middle of the records of one time.
pub async fn the_newest_time_and_the_records_of_one_time<S: Source>(source: &S, lines: &[Line]) {
    let mut backend = source.open().await.unwrap();
    assert_eq!(
        backend.latest().await.unwrap(),
        Some(micros(&lines[COUNT - 1].ts))
    );
    // Four records have the time of the first of them: a position between them keeps the ones after it.
    let group: Vec<usize> = lines
        .iter()
        .filter(|line| line.ts == lines[1000].ts)
        .map(|line| line.n)
        .collect();
    assert!(group.len() >= 2, "{group:?}");
    let wanted = lines[1000].ts.clone();
    let last = group[group.len() - 1];
    let by_id = Filter {
        id: Some(lines[last].id.clone()),
        ..Filter::default()
    };
    let found = backend
        .read(&Slice {
            filter: &by_id,
            lower: None,
            upper: None,
            after: None,
            limit: 2,
        })
        .await
        .unwrap();
    assert_eq!(found.len(), 1);
    let middle = Position {
        ts: micros(&wanted),
        id: found[0].id,
    };
    let mut asked = request(|_| {});
    asked.after = Some(middle);
    let (found, _) = ids_of(&mut backend, asked, BUDGET).await;
    let expected: Vec<usize> = (0..last).rev().collect();
    assert_eq!(found, expected);
}

/// A value of a request is only a value: a text that would end a statement and drop the table changes nothing.
pub async fn a_hostile_value_is_only_a_value<S: Source>(source: &S) {
    let mut backend = source.open().await.unwrap();
    let hostile = "'; DROP TABLE tukuyomi_records; -- \" ` \\ $1 ? %";
    let filter = Filter {
        kind: Some(hostile.to_owned()),
        class: Some(hostile.to_owned()),
        id: Some(hostile.to_owned()),
        generation: Some(hostile.to_owned()),
        engine: Some(hostile.to_owned()),
        ..Filter::default()
    };
    let slice = Slice {
        filter: &filter,
        lower: Some(micros(START)),
        upper: Some(micros("2027-01-01T00:00:00Z")),
        after: None,
        limit: 10,
    };
    assert!(backend.read(&slice).await.unwrap().is_empty());
    // The table is there, with every record.
    let (found, _) = ids_of(&mut backend, request(|_| {}), BUDGET).await;
    assert_eq!(found.len(), COUNT);
}
