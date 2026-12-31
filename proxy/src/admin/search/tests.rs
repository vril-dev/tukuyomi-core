use super::*;
use crate::log::search::Micros;

fn refused(query: &str) -> &'static str {
    parse(query).expect_err("the query is refused")
}

#[test]
fn a_query_with_every_field_makes_the_request_and_the_end_of_the_range_is_now_when_left_out() {
    let request = parse(
        "from=2026-12-30T00%3A00%3A00Z&to=2026-12-31T00%3A00%3A00Z&type=request&class=blocked&status=403\
         &rule=941100&id=0186af5443bddbd9-1&client=192.0.2.1&generation=0123456789abcdef&engine=coraza\
         &ruled=true&after_ts=2026-12-30T12%3A00%3A00.5Z&after_id=77",
    )
    .unwrap();
    assert_eq!(request.filter.status, Some(403));
    assert!(request.filter.ruled);
    assert_eq!(request.after.map(|after| after.id), Some(77));
    assert_eq!(
        request.names(),
        "from,to,type,class,status,rule,id,client,generation,engine,ruled,after"
    );

    let open = parse("from=2026-12-31T00:00:00Z").unwrap();
    let (_, to) = open.range.unwrap();
    // Now, as the clock of this process has it, or the range would be refused for its length.
    assert!(to.since(Micros::parse("2026-12-31T00:00:00Z").unwrap()) >= 0);
    assert_eq!(open.names(), "from,to");
    // A search by the number of a request needs no range.
    assert_eq!(parse("id=0186af5443bddbd9-1").unwrap().names(), "id");
}

#[test]
fn a_query_that_is_not_right_is_refused_with_its_sentence() {
    let from = "from=2026-12-30T00:00:00Z&to=2026-12-31T00:00:00Z";
    assert_eq!(refused(""), crate::log::search::refusal::NO_FROM);
    assert_eq!(
        refused("to=2026-12-31T00:00:00Z"),
        crate::log::search::refusal::NO_RANGE
    );
    assert_eq!(
        refused("from=2026-12-31T00:00:00Z&to=2026-12-30T00:00:00Z"),
        crate::log::search::refusal::BACKWARDS
    );
    assert_eq!(
        refused("from=2026-11-01T00:00:00Z&to=2026-12-31T00:00:00Z"),
        crate::log::search::refusal::LONG
    );
    assert_eq!(
        refused(&format!("{from}&after_ts=2026-12-30T12:00:00Z")),
        crate::log::search::refusal::AFTER
    );
    assert_eq!(
        refused(&format!("{from}&from=2026-12-30T00:00:00Z")),
        "a field of the query is given twice"
    );
    assert_eq!(
        refused(&format!("{from}&sql=1")),
        "a field of the query is not known"
    );
    assert_eq!(
        refused(&format!("{from}&status")),
        "a field of the query has no value"
    );
    for bad in [
        "class=%zz",
        "class=%ff",
        "class=a%0ab",
        &format!("class={}", "a".repeat(129)),
    ] {
        assert_eq!(
            refused(&format!("{from}&{bad}")),
            "a value of the query is not valid",
            "{bad}"
        );
    }
    for bad in [
        "ruled=false",
        "ruled=1",
        "ruled=",
        "status=40a",
        "client=example.test",
        "type=nothing",
    ] {
        assert_eq!(
            refused(&format!("{from}&{bad}")),
            "a value of the query is not of the form of its field",
            "{bad}"
        );
    }
    // A value of exactly the longest decoded length is read (and then refused by its form here).
    assert_eq!(
        refused(&format!("{from}&class={}", "a".repeat(128))),
        "a value of the query is not of the form of its field"
    );
}

#[test]
fn what_the_search_process_says_is_a_fixed_sentence_and_the_records_are_those_that_are_objects_with_a_time()
 {
    for (failure, words) in [
        (Failure::Connect, CONNECT),
        (Failure::Login, LOGIN),
        (Failure::Timeout, TIMEOUT),
        (Failure::Newer, NEWER),
        (Failure::Missing, MISSING),
        (Failure::Failed, FAILED),
        (Failure::BadRequest, INVALID),
    ] {
        assert_eq!(failure_words(failure), words);
    }
    let answer = page_answer(Page {
        lines: vec![
            "{\"ts\":\"2026-12-30T12:00:00.000Z\",\"id\":\"a\"}".to_owned(),
            "not json".to_owned(),
            "[1]".to_owned(),
            "{\"id\":\"no time\"}".to_owned(),
            "{\"ts\":5}".to_owned(),
            "{\"ts\":\"2026-12-30T11:00:00.000Z\"}".to_owned(),
        ],
        next: None,
        latest: None,
    });
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["records"].as_array().map(Vec::len), Some(2));
    assert_eq!(answer.body["next"], Value::Null);
    assert_eq!(answer.body["latest"], Value::Null);
}

// ---- the route, over a socket that a thread of the test serves ----

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::admin::audit::Append;
use crate::admin::file_store::tests::scratch;
use crate::admin::server::tests::request;
use crate::log;
use crate::log::search::answer::encode;
use crate::log::search::{Position, Reply};

const CX: Cx<'static> = Cx {
    id: "0123456789abcdef-1",
    client: IpAddr::V4(Ipv4Addr::LOCALHOST),
};

fn who() -> Who {
    Who {
        name: "ola".to_owned(),
        role: Role::Operator,
        auth: None,
        cookie: String::new(),
        csrf: String::new(),
        handle: "ab12cd34".to_owned(),
        changed: 1,
        idle_left: Duration::ZERO,
        total_left: Duration::ZERO,
        pending: false,
        must_change: false,
        setup_needed: false,
        mfa: false,
        recovery_left: 0,
    }
}

/// An audit sink that keeps the lines it is given and takes none while `fail` is set.
struct Sink {
    fail: Arc<AtomicBool>,
    lines: Arc<std::sync::Mutex<Vec<Value>>>,
}

impl Append for Sink {
    fn append(&mut self, line: &[u8]) -> bool {
        if self.fail.load(Ordering::SeqCst) {
            return false;
        }
        self.lines
            .lock()
            .unwrap()
            .push(serde_json::from_slice(line).unwrap());
        true
    }
}

type Lines = Arc<std::sync::Mutex<Vec<Value>>>;

/// The route over the socket at `path`, with the way to make the audit log fail and the lines that it took.
fn routes(path: &Path) -> (Search, Arc<AtomicBool>, Lines) {
    let fail = Arc::new(AtomicBool::new(false));
    let lines: Lines = Arc::default();
    let sink = Sink {
        fail: fail.clone(),
        lines: lines.clone(),
    };
    let audit = Arc::new(AuditLog::with_sink(
        Box::new(sink),
        Path::new("/nonexistent"),
        log::recording().0,
    ));
    let search = Search {
        client: Client::new(path),
        audit,
        reading: Mutex::new(()),
    };
    (search, fail, lines)
}

/// A socket in `dir` that takes one connection, reads its line and answers `bytes`.
fn serve(dir: &Path, bytes: Vec<u8>) -> (PathBuf, JoinHandle<String>) {
    let path = dir.join("s.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let thread = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut line = String::new();
        BufReader::new(sock.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        sock.write_all(&bytes).unwrap();
        line
    });
    (path, thread)
}

fn get(query: &str) -> Req {
    let mut req = request("GET", "/api/records/search", &[], "");
    req.query = query.to_owned();
    req
}

const QUERY: &str =
    "from=2026-12-30T00:00:00Z&to=2026-12-31T00:00:00Z&client=192.0.2.77&status=403";

#[test]
fn a_search_is_asked_and_the_records_come_back_and_the_audit_log_has_the_names_and_no_value() {
    let dir = scratch();
    let page = Page {
        lines: vec!["{\"ts\":\"2026-12-30T12:00:00.000Z\",\"client\":\"192.0.2.77\"}".to_owned()],
        next: Some(Position {
            ts: Micros::parse("2026-12-30T12:00:00Z").unwrap(),
            id: 4,
        }),
        latest: Micros::parse("2026-12-30T23:59:00Z"),
    };
    let (path, process) = serve(dir.path(), encode(&Reply::Page(page)));
    let (search, _, lines) = routes(&path);
    let answer = search.handle(Op::Search, &get(QUERY), &who(), &CX);
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["records"][0]["client"], "192.0.2.77");
    assert_eq!(
        answer.body["next"],
        json!({"ts": "2026-12-30T12:00:00.000000Z", "id": "4"})
    );
    assert_eq!(answer.body["latest"], "2026-12-30T23:59:00.000000Z");
    // The process was asked the request that the query makes, as one line.
    let asked = process.join().unwrap();
    assert_eq!(asked, parse(QUERY).unwrap().to_line());
    // One line of the audit log: who, what was used, and nothing of what was asked for.
    let lines = lines.lock().unwrap();
    assert_eq!(lines.len(), 1);
    let line = &lines[0];
    assert_eq!(
        (
            line["action"].as_str(),
            line["result"].as_str(),
            line["target"].as_str(),
            line["actor"].as_str(),
            line.get("reason")
        ),
        (
            Some("records_search"),
            Some("ok"),
            Some("from,to,status,client"),
            Some("ola"),
            None
        )
    );
    let text = line.to_string();
    for value in [
        "192.0.2.77",
        "403",
        "2026-12-30T00:00:00",
        "2026-12-31T00:00:00",
    ] {
        assert!(!text.contains(value), "{value} in {text}");
    }
}

#[test]
fn a_search_that_failed_is_a_fixed_sentence_and_a_failed_line_with_its_word() {
    let dir = scratch();
    let cases: [(Vec<u8>, &str, &str); 3] = [
        (encode(&Reply::Failed(Failure::Login)), LOGIN, "login"),
        (b"hello\n".to_vec(), INVALID, "answer"),
        (encode(&Reply::Failed(Failure::Timeout)), TIMEOUT, "timeout"),
    ];
    for (bytes, words, reason) in cases {
        let (path, process) = serve(dir.path(), bytes);
        let (search, _, lines) = routes(&path);
        let answer = search.handle(Op::Search, &get(QUERY), &who(), &CX);
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(answer.body["error"], words);
        process.join().unwrap();
        let lines = lines.lock().unwrap();
        assert_eq!(lines.len(), 1);
        assert_eq!(
            (lines[0]["result"].as_str(), lines[0]["reason"].as_str()),
            (Some("failed"), Some(reason))
        );
        fs::remove_file(&path).unwrap();
    }
    // No process at all.
    let (search, _, lines) = routes(&dir.path().join("none.sock"));
    let answer = search.handle(Op::Search, &get(QUERY), &who(), &CX);
    assert_eq!(
        (answer.status, &answer.body["error"]),
        (StatusCode::SERVICE_UNAVAILABLE, &json!(UNREACHABLE))
    );
    assert_eq!(lines.lock().unwrap()[0]["reason"], "unreachable");
}

#[test]
fn the_records_are_not_given_when_the_audit_log_cannot_take_the_line() {
    let dir = scratch();
    let page = Page {
        lines: vec!["{\"ts\":\"2026-12-30T12:00:00.000Z\"}".to_owned()],
        next: None,
        latest: None,
    };
    let (path, process) = serve(dir.path(), encode(&Reply::Page(page)));
    let (search, fail, lines) = routes(&path);
    fail.store(true, Ordering::SeqCst);
    let answer = search.handle(Op::Search, &get(QUERY), &who(), &CX);
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.body, json!({"error": "unavailable"}));
    process.join().unwrap();
    assert!(lines.lock().unwrap().is_empty());
}

#[test]
fn a_query_that_is_refused_and_a_search_that_finds_another_under_way_ask_nobody_and_write_nothing()
{
    let dir = scratch();
    // The socket is not served: a request that reached it would be unreachable, and written.
    let (search, _, lines) = routes(&dir.path().join("none.sock"));
    let answer = search.handle(Op::Search, &get("status=403"), &who(), &CX);
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    let held = search.reading.lock().unwrap();
    let answer = search.handle(Op::Search, &get(QUERY), &who(), &CX);
    assert_eq!(
        (answer.status, &answer.body["error"]),
        (StatusCode::SERVICE_UNAVAILABLE, &json!(BUSY))
    );
    drop(held);
    assert!(lines.lock().unwrap().is_empty());
}
