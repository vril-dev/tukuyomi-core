use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};

use super::*;
use crate::admin::audit::Append;
use crate::admin::file_store::tests::scratch;
use crate::admin::server::tests::{JSON_TYPE, request};
use crate::log;

/// A socket in `dir` that takes `connections` connections, reads the line of each and answers `reply` if there is one
/// (else closes at once). The thread gives back the lines it read.
fn serve(
    dir: &Path,
    connections: usize,
    reply: Option<String>,
) -> (PathBuf, JoinHandle<Vec<String>>) {
    let path = dir.join("c.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let thread = thread::spawn(move || {
        let mut lines = Vec::new();
        for _ in 0..connections {
            let (mut sock, _) = listener.accept().unwrap();
            let Some(text) = &reply else {
                continue;
            };
            let mut line = String::new();
            BufReader::new(sock.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            lines.push(line);
            sock.write_all(text.as_bytes()).unwrap();
        }
        lines
    });
    (path, thread)
}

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
    lines: Arc<Mutex<Vec<Value>>>,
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

/// The routes over the socket at `path`, with the way to make the audit log fail and the lines that it took.
fn audited(path: &Path) -> (Upstreams, Arc<AtomicBool>, Arc<Mutex<Vec<Value>>>) {
    let fail = Arc::new(AtomicBool::new(false));
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = Sink {
        fail: fail.clone(),
        lines: lines.clone(),
    };
    let audit = Arc::new(AuditLog::with_sink(
        Box::new(sink),
        Path::new("/nonexistent"),
        log::recording().0,
    ));
    (
        Upstreams::new(path, Duration::from_secs(1), audit),
        fail,
        lines,
    )
}

fn routes(path: &Path) -> Upstreams {
    audited(path).0
}

impl Upstreams {
    /// Answers a request of the route `op` of the operator `ola`.
    fn read(&self, op: Op, req: &Req) -> Answer {
        self.handle(op, req, &who(), &CX)
    }
}

/// A request for `path` with the query `query`.
fn get(path: &str, query: &str) -> Req {
    let mut req = request("GET", path, &[], "");
    req.query = query.to_owned();
    req
}

fn mark_fields(page: u32) -> String {
    format!(
        "\"page\":{page},\"config\":\"{}\",\"managed\":null,\"replaced\":5,\"uptime_ms\":1234",
        "ab".repeat(32)
    )
}

/// The answer of a proxy with one group, `main`, at `page`.
fn groups_line(page: u32) -> String {
    format!(
        "{{\"groups\":1,\"pages\":1,{},\"upstreams\":[{{\"name\":\"main\",\"balance\":\"round_robin\",\"servers\":1,\"usable\":1,\"in_progress\":0}}]}}\n",
        mark_fields(page)
    )
}

fn servers_line() -> String {
    format!(
        "{{\"group\":\"main\",\"balance\":\"round_robin\",\"servers\":1,\"pages\":1,{},\"entries\":[{{\"index\":0,\"address\":\"127.0.0.1:9000\",\"weight\":1,\"weight_override\":null,\"backup\":false,\"max_fails\":1,\"fail_timeout_ms\":10000,\"drain\":false,\"usable\":true,\"excluded_ms\":0,\"fails\":0,\"in_progress\":0,\"health\":{{\"down\":false,\"streak\":0,\"status\":200,\"reason\":\"ok\",\"checked_ms\":1250}}}}]}}\n",
        mark_fields(0)
    )
}

#[test]
fn the_page_is_a_whole_number_from_0_to_63_alone_in_the_query_and_0_without_one() {
    assert_eq!(page_of("").ok(), Some(0));
    assert_eq!(page_of("page=0").ok(), Some(0));
    assert_eq!(page_of("page=63").ok(), Some(63));
    // One past the greatest page, a value that is no number, and a field that is not `page` next to one that is.
    for query in ["page=64", "page=a", "page=1&x=2"] {
        let Err(answer) = page_of(query) else {
            panic!("{query:?} is taken");
        };
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{query:?}");
        assert_eq!(answer.body["error"], BAD_PAGE);
    }
}

#[test]
fn the_groups_and_the_servers_are_what_the_proxy_says_and_whether_it_could_be_asked_and_knows_the_question()
 {
    let dir = scratch();
    // The proxy is asked once for the page of the query.
    let (path, thread) = serve(dir.path(), 1, Some(groups_line(2)));
    let answer = routes(&path).read(Op::Groups, &get("/api/upstreams", "page=2"));
    assert_eq!(
        thread.join().unwrap(),
        ["{\"op\":\"upstreams\",\"page\":2}\n"]
    );
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["reachable"], true);
    assert_eq!(answer.body["older"], false);
    assert_eq!(
        answer.body["proxy"],
        serde_json::from_str::<Value>(&groups_line(2)).unwrap()
    );
    fs::remove_file(&path).unwrap();

    let (path, thread) = serve(dir.path(), 1, Some(servers_line()));
    let answer = routes(&path).read(Op::Group, &get("/api/upstreams/main", ""));
    assert_eq!(
        thread.join().unwrap(),
        ["{\"group\":\"main\",\"op\":\"servers\",\"page\":0}\n"]
    );
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer.body["proxy"],
        serde_json::from_str::<Value>(&servers_line()).unwrap()
    );
    fs::remove_file(&path).unwrap();

    // A proxy of an older version: it is reached, and it has nothing to say.
    let older = "{\"result\":\"error\",\"reason\":\"malformed request\"}\n".to_owned();
    let (path, thread) = serve(dir.path(), 1, Some(older));
    let answer = routes(&path).read(Op::Groups, &get("/api/upstreams", ""));
    thread.join().unwrap();
    assert_eq!(
        answer.body,
        json!({"reachable": true, "older": true, "proxy": null})
    );
    fs::remove_file(&path).unwrap();

    // A proxy with no place for the question, twice: reached, and nothing to say.
    let (path, thread) = serve(dir.path(), 2, None);
    let answer = routes(&path).read(Op::Group, &get("/api/upstreams/main", ""));
    thread.join().unwrap();
    assert_eq!(
        answer.body,
        json!({"reachable": true, "older": false, "proxy": null})
    );
    fs::remove_file(&path).unwrap();

    // No proxy, or a line that is not the proxy's: not reached.
    let none = routes(&dir.path().join("none.sock"));
    for (op, path) in [
        (Op::Groups, "/api/upstreams"),
        (Op::Group, "/api/upstreams/main"),
    ] {
        let answer = none.read(op, &get(path, ""));
        assert_eq!(answer.status, StatusCode::OK);
        assert_eq!(
            answer.body,
            json!({"reachable": false, "older": false, "proxy": null})
        );
    }
    let (path, thread) = serve(dir.path(), 1, Some("not json\n".to_owned()));
    let answer = routes(&path).read(Op::Groups, &get("/api/upstreams", ""));
    thread.join().unwrap();
    assert_eq!(answer.body["reachable"], false);
    fs::remove_file(&path).unwrap();

    // A group that the proxy has not is 404.
    let unknown = "{\"result\":\"error\",\"reason\":\"unknown group\"}\n".to_owned();
    let (path, thread) = serve(dir.path(), 1, Some(unknown));
    let answer = routes(&path).read(Op::Group, &get("/api/upstreams/other", ""));
    thread.join().unwrap();
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

#[test]
fn a_name_that_is_not_the_form_of_a_group_is_404_and_a_page_out_of_range_is_400_and_the_proxy_is_not_asked()
 {
    // No socket is there: a question that was asked would be an answer with `reachable` false.
    let dir = scratch();
    let routes = routes(&dir.path().join("none.sock"));
    for path in [
        "/api/upstreams/",
        "/api/upstreams/a.b",
        "/api/upstreams/a%41",
        "/api/upstreams/a/b",
        "/api/upstreams/admin route",
    ] {
        let answer = routes.read(Op::Group, &get(path, ""));
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
    }
    let longest = format!("/api/upstreams/{}", "g".repeat(64));
    assert_eq!(
        routes.read(Op::Group, &get(&longest, "page=64")).status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        routes
            .read(Op::Group, &get(&format!("{longest}x"), ""))
            .status,
        StatusCode::NOT_FOUND
    );
    for (op, path) in [
        (Op::Groups, "/api/upstreams"),
        (Op::Group, "/api/upstreams/main"),
    ] {
        let answer = routes.read(op, &get(path, "page=64"));
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{path}");
    }
}

/// The body of a request with this `drain`, `weight` or nothing besides the server of the 5th reading of the
/// configuration: the first of the group `main`, at `127.0.0.1:9000`.
fn body(more: &str) -> String {
    format!("{{\"index\":0,\"address\":\"127.0.0.1:9000\",\"replaced\":5{more}}}")
}

/// A request to `path` with `text` as its body.
fn post(path: &str, text: &str) -> Req {
    request("POST", path, &[JSON_TYPE], text)
}

/// A line of the audit log, as far as these tests look at it.
#[derive(Debug, PartialEq, Eq)]
struct Logged {
    action: String,
    result: String,
    target: String,
    reason: Option<String>,
    after: Option<String>,
    /// Whether the line has a `before`, which no line of these routes has.
    before: bool,
}

/// The lines of the audit log so far.
fn audit_of(lines: &Mutex<Vec<Value>>) -> Vec<Logged> {
    let text = |line: &Value, key: &str| line[key].as_str().map(str::to_owned);
    lines
        .lock()
        .unwrap()
        .iter()
        .map(|line| Logged {
            action: text(line, "action").unwrap(),
            result: text(line, "result").unwrap(),
            target: text(line, "target").unwrap(),
            reason: text(line, "reason"),
            after: text(line, "after"),
            before: line.get("before").is_some(),
        })
        .collect()
}

#[test]
fn an_order_on_a_server_is_audited_before_it_is_sent_with_the_target_and_the_value_asked_for_only()
{
    let dir = scratch();
    let done = "{\"result\":\"done\",\"replaced\":5}\n";
    let target = "main/0 127.0.0.1:9000";
    // Each route sends its line once and answers 200 with the answer of the proxy; the audit log has one line.
    for (path, op, text, sent, action, after) in [
        (
            "/api/upstreams/main/drain",
            Op::Drain,
            body(",\"drain\":true"),
            "{\"address\":\"127.0.0.1:9000\",\"drain\":true,\"group\":\"main\",\"index\":0,\"op\":\"drain\",\"replaced\":5}\n",
            "upstream_drain",
            Some("on"),
        ),
        (
            "/api/upstreams/main/weight",
            Op::Weight,
            body(",\"weight\":5"),
            "{\"address\":\"127.0.0.1:9000\",\"group\":\"main\",\"index\":0,\"op\":\"weight\",\"replaced\":5,\"weight\":5}\n",
            "upstream_weight",
            Some("5"),
        ),
        (
            "/api/upstreams/main/weight",
            Op::Weight,
            body(",\"weight\":null"),
            "{\"address\":\"127.0.0.1:9000\",\"group\":\"main\",\"index\":0,\"op\":\"weight\",\"replaced\":5,\"weight\":null}\n",
            "upstream_weight",
            Some("none"),
        ),
        (
            "/api/upstreams/main/clear",
            Op::Clear,
            body(""),
            "{\"address\":\"127.0.0.1:9000\",\"group\":\"main\",\"index\":0,\"op\":\"clear\",\"replaced\":5}\n",
            "upstream_clear",
            None,
        ),
    ] {
        let (socket, thread) = serve(dir.path(), 1, Some(done.to_owned()));
        let (routes, _, lines) = audited(&socket);
        let answer = routes.read(op, &post(path, &text));
        assert_eq!(thread.join().unwrap(), [sent], "{path}");
        assert_eq!(
            (answer.status, answer.body),
            (StatusCode::OK, json!({"result": "done", "replaced": 5}))
        );
        // The value that was asked for, and none that the server had; the user is the one who asked.
        assert_eq!(
            audit_of(&lines),
            [Logged {
                action: action.to_owned(),
                result: "ok".to_owned(),
                target: target.to_owned(),
                reason: None,
                after: after.map(str::to_owned),
                before: false,
            }],
            "{path}"
        );
        assert_eq!(lines.lock().unwrap()[0]["actor"], "ola");
        fs::remove_file(&socket).unwrap();
    }
}

#[test]
fn what_the_proxy_does_not_do_is_a_status_and_a_second_line_of_the_audit_log_and_an_order_is_sent_once()
 {
    let dir = scratch();
    let refused = |reason: &str| format!("{{\"result\":\"refused\",\"reason\":\"{reason}\"}}\n");
    let error = |reason: &str| format!("{{\"result\":\"error\",\"reason\":\"{reason}\"}}\n");
    let busy = "{\"result\":\"busy\",\"reason\":\"no answer\"}\n".to_owned();
    for (reply, status, words, reason) in [
        (
            refused("configuration changed"),
            409,
            "configuration changed",
            "configuration changed",
        ),
        (
            refused("server changed"),
            409,
            "server changed",
            "server changed",
        ),
        (refused("unknown group"), 404, "not found", "unknown group"),
        // A proxy of an older version, which does not know the keys of the order, or the op.
        (
            error("malformed request"),
            409,
            "the proxy does not know this operation",
            "version",
        ),
        (
            error("unknown op"),
            409,
            "the proxy does not know this operation",
            "version",
        ),
        // The order may have been done: the answer says that the result is not known, and it is not sent again.
        (busy, 503, "the result is not known", "unconfirmed"),
        (
            "not json\n".to_owned(),
            503,
            "the result is not known",
            "unconfirmed",
        ),
    ] {
        let (socket, thread) = serve(dir.path(), 1, Some(reply.clone()));
        let (routes, _, lines) = audited(&socket);
        let answer = routes.read(
            Op::Drain,
            &post("/api/upstreams/main/drain", &body(",\"drain\":false")),
        );
        // One connection only: a second one would have no one to accept it, and the thread would not end.
        assert_eq!(thread.join().unwrap().len(), 1);
        assert_eq!(answer.status.as_u16(), status, "{reply}");
        assert_eq!(answer.body, json!({"error": words}), "{reply}");
        // The line written before the order says `ok`; the one after says `failed` with the reason, and no value.
        let audit = audit_of(&lines);
        assert_eq!(audit.len(), 2, "{reply}");
        assert_eq!(
            (audit[0].result.as_str(), audit[0].after.as_deref()),
            ("ok", Some("off"))
        );
        assert_eq!(
            audit[1],
            Logged {
                action: "upstream_drain".to_owned(),
                result: "failed".to_owned(),
                target: "main/0 127.0.0.1:9000".to_owned(),
                reason: Some(reason.to_owned()),
                after: None,
                before: false,
            }
        );
        fs::remove_file(&socket).unwrap();
    }
    // A proxy that has no place for the order twice did not read it.
    let (socket, thread) = serve(dir.path(), 2, None);
    let (routes, _, lines) = audited(&socket);
    let answer = routes.read(Op::Clear, &post("/api/upstreams/main/clear", &body("")));
    thread.join().unwrap();
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.body, json!({"error": "the proxy is busy"}));
    assert_eq!(audit_of(&lines)[1].reason.as_deref(), Some("busy"));
}

#[test]
fn an_order_that_the_audit_log_cannot_take_is_503_and_is_not_sent_and_a_body_that_is_not_read_is_400()
 {
    // No socket is there: an order that was sent would be told, by the proxy that is not there, `the result is not
    // known`.
    let dir = scratch();
    let (routes, fail, lines) = audited(&dir.path().join("none.sock"));
    fail.store(true, Ordering::SeqCst);
    let answer = routes.read(Op::Clear, &post("/api/upstreams/main/clear", &body("")));
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.body, json!({"error": "unavailable"}));
    assert!(lines.lock().unwrap().is_empty());
    fail.store(false, Ordering::SeqCst);

    // A body with a value out of its range, a key that is missing or not known, or a value of another kind is 400,
    // and nothing is written or sent. A weight that is left out is not one that takes the weight away.
    let bad = |op: Op, path: &str, text: String| {
        let answer = routes.read(op, &post(path, &text));
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{path} {text}");
        assert!(lines.lock().unwrap().is_empty(), "{text}");
    };
    let weight = "/api/upstreams/main/weight";
    for text in [
        body(""),
        body(",\"weight\":1.5"),
        body(",\"weight\":5,\"drain\":true"),
        body(",\"weight\":5").replace("\"index\":0", "\"index\":64"),
        body(",\"weight\":5").replace("127.0.0.1:9000", "localhost:9000"),
        body(",\"weight\":5").replace(",\"replaced\":5", ""),
        "not json".to_owned(),
    ] {
        bad(Op::Weight, weight, text);
    }
    // A weight is 1 to 100: the least and the greatest are read, and the first past each is not.
    for (number, read) in [(0, false), (1, true), (100, true), (101, false)] {
        let text = body(&format!(",\"weight\":{number}"));
        assert_eq!(weight_of(&post(weight, &text)).is_ok(), read, "{number}");
    }
    let drain = "/api/upstreams/main/drain";
    for text in [
        body(""),
        body(",\"drain\":1"),
        body(",\"drain\":true,\"x\":1"),
    ] {
        bad(Op::Drain, drain, text);
    }
    let clear = "/api/upstreams/main/clear";
    bad(Op::Clear, clear, body(",\"weight\":null"));
    // The index 63 is the last place; 64 is the first that is not one.
    let last = body(",\"weight\":5").replace("\"index\":0", "\"index\":63");
    let answer = routes.read(Op::Weight, &post(weight, &last));
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "no proxy is there"
    );
    assert_eq!(
        lines.lock().unwrap().len(),
        2,
        "the line before the order and the failure"
    );

    // The name of the group has the form of the name of a group, else 404 and nothing is written or sent.
    for path in [
        "/api/upstreams//drain",
        "/api/upstreams/a b/drain",
        "/api/upstreams/a.b/drain",
        "/api/upstreams/admin route/drain",
    ] {
        let answer = routes.read(Op::Drain, &post(path, &body(",\"drain\":true")));
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(
        lines.lock().unwrap().len(),
        2,
        "no line for a name that is refused"
    );
}
