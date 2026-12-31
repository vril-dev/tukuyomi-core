use std::cell::RefCell;
use std::future::pending;

use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
use tukuyomi_proxy::log::search::answer::parse;
use tukuyomi_proxy::log::search::{Micros, Page, Reply};

use super::*;
use crate::search::sql::Slice;
use crate::search::{Backend, Found, MISSING};
use crate::store::{LOGIN, TIMEOUT};
use tokio::time::timeout;

const REQUEST: &str = r#"{"op":"search","from":"2026-12-30T00:00:00Z","to":"2026-12-31T00:00:00Z","type":null,"class":null,"status":null,"rule":null,"id":null,"client":null,"generation":null,"engine":null,"ruled":false,"after_ts":null,"after_id":null}"#;

/// What the source gives: some records, a failure at the connection, a failure at the first read, or no end.
enum Behaviour {
    Records(Vec<Found>),
    Refuse(Error),
    Hang,
}

struct Fake(Behaviour);

struct Connection(Vec<Found>);

impl Source for Fake {
    type Backend = Connection;

    async fn open(&self) -> Result<Connection, Error> {
        match &self.0 {
            Behaviour::Records(rows) => Ok(Connection(rows.clone())),
            Behaviour::Refuse(error) => Err(error.clone()),
            Behaviour::Hang => pending().await,
        }
    }
}

impl Backend for Connection {
    async fn latest(&mut self) -> Result<Option<Micros>, Error> {
        Ok(self.0.first().map(|row| row.ts))
    }

    async fn read(&mut self, slice: &Slice<'_>) -> Result<Vec<Found>, Error> {
        Ok(self
            .0
            .iter()
            .filter(|row| slice.lower.is_none_or(|lower| row.ts >= lower))
            .filter(|row| slice.upper.is_none_or(|upper| row.ts <= upper))
            .take(slice.limit)
            .cloned()
            .collect())
    }
}

fn record(id: i64, ts: &str) -> Found {
    Found {
        id,
        ts: Micros::parse(ts).unwrap(),
        raw: format!("{{\"ts\":\"{ts}\",\"id\":\"{id}\"}}"),
    }
}

/// Sends `bytes` to a connection served against `behaviour`, and gives what the client reads and the notes.
fn ask(behaviour: Behaviour, bytes: &[u8]) -> (Vec<u8>, Vec<String>) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (mut client, mut server) = duplex(1 << 16);
        client.write_all(bytes).await.unwrap();
        let notes = RefCell::new(Vec::new());
        let note = |text: &str| notes.borrow_mut().push(text.to_owned());
        answer(&mut server, &Fake(behaviour), &note).await;
        drop(server);
        let mut heard = Vec::new();
        client.read_to_end(&mut heard).await.unwrap();
        (heard, notes.into_inner())
    })
}

fn reply(heard: &[u8]) -> Reply {
    parse(heard).unwrap_or_else(|| panic!("{}", String::from_utf8_lossy(heard)))
}

#[test]
fn a_good_request_gets_the_records_and_the_newest_time_of_the_table() {
    let rows = vec![
        record(2, "2026-12-30T12:00:01Z"),
        record(1, "2026-12-30T12:00:00Z"),
    ];
    let (heard, notes) = ask(Behaviour::Records(rows), format!("{REQUEST}\n").as_bytes());
    assert_eq!(notes, ["records-search: search by from,to: 2 records"]);
    let Reply::Page(Page {
        lines,
        next,
        latest,
    }) = reply(&heard)
    else {
        panic!("a page");
    };
    assert_eq!(lines.len(), 2);
    assert_eq!(next, None);
    assert_eq!(latest, Micros::parse("2026-12-30T12:00:01Z"));
}

#[test]
fn a_request_that_is_not_one_is_answered_bad_request_and_nothing_is_searched() {
    let long = "x".repeat(REQUEST_MAX);
    let cases: Vec<Vec<u8>> = vec![
        b"{}\n".to_vec(),
        b"not json\n".to_vec(),
        // No range, and no number of a request.
        REQUEST
            .replace("\"from\":\"2026-12-30T00:00:00Z\"", "\"from\":null")
            .into_bytes()
            .into_iter()
            .chain(*b"\n")
            .collect(),
        // A line of more than a request can be, with or without its line feed in the limit.
        long.as_bytes().to_vec(),
        format!("{long}\n").into_bytes(),
        // Something after the line.
        format!("{REQUEST}\n{{}}\n").into_bytes(),
        format!("{REQUEST}\nx").into_bytes(),
    ];
    for bytes in cases {
        let (heard, notes) = ask(Behaviour::Hang, &bytes);
        assert_eq!(
            reply(&heard),
            Reply::Failed(Failure::BadRequest),
            "{}",
            String::from_utf8_lossy(&bytes)
        );
        assert!(notes.is_empty());
    }
    // A request of exactly the longest length with its line feed is read (it is refused by its content here).
    let mut at_limit = vec![b' '; REQUEST_MAX - 3];
    at_limit.extend_from_slice(b"{}\n");
    assert_eq!(at_limit.len(), REQUEST_MAX);
    let (heard, _) = ask(Behaviour::Hang, &at_limit);
    assert_eq!(reply(&heard), Reply::Failed(Failure::BadRequest));
}

#[test]
fn what_the_database_says_is_a_word_for_the_client_and_a_fixed_sentence_with_the_state_for_the_log()
{
    let refused = Error {
        what: LOGIN,
        code: Some("28P01".to_owned()),
    };
    let (heard, notes) = ask(
        Behaviour::Refuse(refused),
        format!("{REQUEST}\n").as_bytes(),
    );
    assert_eq!(reply(&heard), Reply::Failed(Failure::Login));
    assert_eq!(
        notes,
        [
            "records-search: the database refused the login of the connection string (SQLSTATE 28P01)",
            "records-search: search by from,to: login"
        ]
    );
    for (what, word) in [
        (MISSING, Failure::Missing),
        (TIMEOUT, Failure::Timeout),
        (crate::store::NEWER, Failure::Newer),
        (crate::store::CONNECT, Failure::Connect),
        (crate::store::FAILED, Failure::Failed),
    ] {
        let (heard, _) = ask(
            Behaviour::Refuse(Error::new(what)),
            format!("{REQUEST}\n").as_bytes(),
        );
        assert_eq!(reply(&heard), Reply::Failed(word), "{what}");
    }
}

#[test]
fn a_client_that_goes_away_ends_the_search_and_gets_no_answer() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (mut client, mut server) = duplex(1 << 16);
        client
            .write_all(format!("{REQUEST}\n").as_bytes())
            .await
            .unwrap();
        // The source never answers; the client closes its end while it is asked.
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            drop(client);
        });
        let notes = RefCell::new(Vec::new());
        let note = |text: &str| notes.borrow_mut().push(text.to_owned());
        answer(&mut server, &Fake(Behaviour::Hang), &note).await;
        assert_eq!(
            notes.into_inner(),
            ["records-search: the client went away, the search is dropped"]
        );
    });
}

#[test]
fn something_more_from_the_client_after_its_line_ends_the_search_too() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (mut client, mut server) = duplex(1 << 16);
        client
            .write_all(format!("{REQUEST}\n").as_bytes())
            .await
            .unwrap();
        let more = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            client.write_all(b"x").await.unwrap();
            client
        });
        let note = |_: &str| {};
        answer(&mut server, &Fake(Behaviour::Hang), &note).await;
        let mut client = more.await.unwrap();
        // Nothing was written back to it.
        drop(server);
        let mut heard = Vec::new();
        client.read_to_end(&mut heard).await.unwrap();
        assert!(heard.is_empty());
    });
}

/// Times that a test can wait for.
const SHORT: Waits = Waits {
    line: Duration::from_millis(200),
    total: Duration::from_millis(200),
    write: Duration::from_millis(200),
};

#[test]
fn a_search_that_does_not_end_in_its_total_time_is_answered_timeout() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (mut client, mut server) = duplex(1 << 16);
        client
            .write_all(format!("{REQUEST}\n").as_bytes())
            .await
            .unwrap();
        let notes = RefCell::new(Vec::new());
        let note = |text: &str| notes.borrow_mut().push(text.to_owned());
        // The source never answers, and the client stays: only the time ends the search.
        let began = Instant::now();
        answer_within(&mut server, &Fake(Behaviour::Hang), &note, SHORT).await;
        assert!(began.elapsed() < Duration::from_secs(5));
        drop(server);
        let mut heard = Vec::new();
        client.read_to_end(&mut heard).await.unwrap();
        assert_eq!(reply(&heard), Reply::Failed(Failure::Timeout));
        assert_eq!(
            notes.into_inner(),
            [
                "records-search: a search did not end in time",
                "records-search: search by from,to: timeout"
            ]
        );
    });
}

#[test]
fn a_client_that_does_not_read_the_answer_does_not_hold_the_process() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        // The pipe holds 16 bytes, and the request and the answer are longer; nobody reads the answer. The write gives up
        // after its time. The request is written by a task of its own, for it does not fit the pipe either.
        let (mut client, mut server) = duplex(16);
        let writing = tokio::spawn(async move {
            client
                .write_all(format!("{REQUEST}\n").as_bytes())
                .await
                .unwrap();
            client
        });
        let rows = (0..50)
            .map(|n| record(n, "2026-12-30T12:00:00Z"))
            .collect::<Vec<_>>();
        let note = |_: &str| {};
        let ended = timeout(
            Duration::from_secs(5),
            answer_within(&mut server, &Fake(Behaviour::Records(rows)), &note, SHORT),
        )
        .await;
        assert!(
            ended.is_ok(),
            "the process waited for a client that does not read"
        );
        drop(writing.await.unwrap());
    });
}
