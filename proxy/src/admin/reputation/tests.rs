use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use bytes::Bytes;
use http::HeaderMap;
use http::header::{CONTENT_TYPE, HeaderValue};
use serde_json::Value;

use super::*;
use crate::admin::audit::Append;
use crate::log;

static NEXT: AtomicU32 = AtomicU32::new(0);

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

/// A unit that answers each connection with `answer`, and keeps what it was sent.
struct Unit {
    path: PathBuf,
    heard: Arc<Mutex<Vec<String>>>,
    count: Arc<AtomicUsize>,
}

fn unit(answer: &'static str) -> Unit {
    let path = std::env::temp_dir().join(format!(
        "tukuyomi-reputation-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let listener = UnixListener::bind(&path).unwrap();
    let (heard, count) = (
        Arc::new(Mutex::new(Vec::new())),
        Arc::new(AtomicUsize::new(0)),
    );
    let (kept, counted) = (heard.clone(), count.clone());
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            counted.fetch_add(1, Ordering::SeqCst);
            let mut said = String::new();
            let _ = stream.read_to_string(&mut said);
            kept.lock().unwrap().push(said);
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    Unit { path, heard, count }
}

impl Drop for Unit {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

struct Rig {
    routes: Reputation,
    fail: Arc<AtomicBool>,
    lines: Arc<Mutex<Vec<Value>>>,
}

/// The routes with the unit at `socket`, for a configuration that has the store (`Some`, and whether it has a feed).
fn rig(socket: Option<&Path>, store: Option<bool>) -> Rig {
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
    Rig {
        routes: Reputation {
            remote: Remote::new(socket, Duration::from_secs(5), log::recording().0),
            store,
            audit,
        },
        fail,
        lines,
    }
}

impl Rig {
    fn call(&self, op: Op, method: &str, body: &str) -> Answer {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let req = Req {
            method: Method::from_bytes(method.as_bytes()).unwrap(),
            path: String::new(),
            query: String::new(),
            headers,
            peer: "127.0.0.1:5".parse().unwrap(),
            body: Bytes::copy_from_slice(body.as_bytes()),
        };
        self.routes.handle(op, &req, &who(), &CX)
    }

    fn import(&self, body: &Value) -> Answer {
        self.call(Op::Import, "POST", &body.to_string())
    }

    /// The last run once it has ended, waited for at most 10 s.
    fn ended(&self) -> Value {
        let by = Instant::now() + Duration::from_secs(10);
        loop {
            let run = self.call(Op::Run, "GET", "").body["run"].clone();
            if run["state"] == "ended" {
                return run;
            }
            assert!(Instant::now() < by, "the run did not end: {run}");
            thread::sleep(Duration::from_millis(20));
        }
    }

    /// The lines of the audit log as `(action, result, target, reason)`.
    fn audit(&self) -> Vec<(Value, Value, Value, Value)> {
        self.lines
            .lock()
            .unwrap()
            .iter()
            .map(|line| {
                (
                    line["action"].clone(),
                    line["result"].clone(),
                    line["target"].clone(),
                    line["reason"].clone(),
                )
            })
            .collect()
    }
}

#[test]
fn what_the_configuration_lacks_is_409_and_the_state_says_what_can_be_asked() {
    let here = std::env::temp_dir().join("tukuyomi-reputation-here.sock");
    // No socket, no store, a store without a feed: each turns away what needs what it lacks, and the unit is not asked.
    for (socket, store, fetch, import, said) in [
        (
            None,
            Some(true),
            false,
            false,
            "the configuration names no reputation_socket",
        ),
        (
            Some(&here),
            None,
            false,
            false,
            "the configuration has no reputation_store object",
        ),
        (
            Some(&here),
            Some(false),
            false,
            true,
            "the configuration has no reputation_store feed object",
        ),
        (Some(&here), Some(true), true, true, ""),
    ] {
        let rig = rig(socket.map(|path| path.as_path()), store);
        let state = rig.call(Op::Run, "GET", "");
        assert_eq!(
            (
                &state.body["fetch"],
                &state.body["import"],
                &state.body["run"]
            ),
            (&json!(fetch), &json!(import), &Value::Null)
        );
        if !fetch {
            let answer = rig.call(Op::Fetch, "POST", "");
            assert_eq!(
                (answer.status, &answer.body["error"]),
                (StatusCode::CONFLICT, &json!(said))
            );
        }
        if !import {
            let answer = rig.import(&json!({"list": "192.0.2.0/24\n"}));
            assert_eq!(answer.status, StatusCode::CONFLICT);
        }
        assert!(rig.audit().is_empty());
    }
}

#[test]
fn a_fetch_is_asked_for_after_the_audit_with_no_body_and_not_again_within_a_minute() {
    let unit = unit("abcd created\nentries 1\nexit 0\n");
    let rig = rig(Some(&unit.path), Some(true));
    assert_eq!(
        rig.call(Op::Fetch, "POST", "{}").status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(unit.count.load(Ordering::SeqCst), 0);
    let answer = rig.call(Op::Fetch, "POST", "");
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    let run = rig.ended();
    assert_eq!(
        (&run["kind"], &run["target"], &run["result"], &run["lines"]),
        (
            &json!("fetch"),
            &Value::Null,
            &json!("done"),
            &json!(["abcd created", "entries 1"])
        )
    );
    assert_eq!(*unit.heard.lock().unwrap(), ["fetch\n"]);
    // The next one is held, whatever the first one found.
    assert_eq!(
        rig.call(Op::Fetch, "POST", "").status,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(unit.count.load(Ordering::SeqCst), 1);
    assert_eq!(
        rig.audit(),
        vec![(
            json!("reputation-fetch"),
            json!("ok"),
            Value::Null,
            Value::Null
        ),]
    );
}

#[test]
fn a_list_is_sent_with_its_length_and_force_and_the_audit_line_has_its_digest_and_never_the_list() {
    let unit = unit("exit 1\n");
    let rig = rig(Some(&unit.path), Some(true));
    let list = "192.0.2.0/24\n198.51.100.0/24\n";
    let target = hex(&sha256(list.as_bytes()));
    let answer = rig.import(&json!({"list": list, "force": true}));
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    let run = rig.ended();
    assert_eq!(
        (&run["kind"], &run["target"], &run["result"], &run["reason"]),
        (
            &json!("import"),
            &json!(target),
            &json!("failed"),
            &Value::Null
        )
    );
    assert_eq!(
        *unit.heard.lock().unwrap(),
        [format!("import {} force\n{list}", list.len())]
    );
    // `force` left out is a list that is held against the list in use.
    assert_eq!(
        rig.import(&json!({"list": list})).status,
        StatusCode::ACCEPTED
    );
    rig.ended();
    assert_eq!(
        unit.heard.lock().unwrap()[1],
        format!("import {}\n{list}", list.len())
    );
    let lines = rig.audit();
    assert_eq!(
        lines[..2],
        [
            (
                json!("reputation-import"),
                json!("ok"),
                json!(target),
                Value::Null
            ),
            (
                json!("reputation-import"),
                json!("failed"),
                json!(target),
                json!("failed")
            ),
        ]
    );
    assert!(
        lines
            .iter()
            .all(|line| !format!("{line:?}").contains("192.0.2"))
    );
}

#[test]
fn a_list_that_is_empty_too_large_or_not_in_a_body_of_the_route_asks_nothing() {
    let unit = unit("exit 0\n");
    let rig = rig(Some(&unit.path), Some(true));
    for (body, status) in [
        (json!({"list": ""}), StatusCode::BAD_REQUEST),
        (
            json!({"list": "x".repeat(MAX_BYTES + 1)}),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (json!({"list": "x", "extra": 1}), StatusCode::BAD_REQUEST),
        (json!({"force": true}), StatusCode::BAD_REQUEST),
        (json!({"list": 1}), StatusCode::BAD_REQUEST),
    ] {
        assert_eq!(rig.import(&body).status, status, "{:.60}", body.to_string());
    }
    assert_eq!(
        rig.call(Op::Import, "POST", "not json").status,
        StatusCode::BAD_REQUEST
    );
    // The limit itself is taken.
    assert_eq!(
        rig.import(&json!({"list": "x".repeat(MAX_BYTES)})).status,
        StatusCode::ACCEPTED
    );
    rig.ended();
    assert_eq!(unit.count.load(Ordering::SeqCst), 1);
    // An audit log that does not take the line is 503 and asks nothing; the right to run is given back.
    rig.fail.store(true, Ordering::SeqCst);
    assert_eq!(
        rig.import(&json!({"list": "x"})).status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    rig.fail.store(false, Ordering::SeqCst);
    assert_eq!(
        rig.import(&json!({"list": "x"})).status,
        StatusCode::ACCEPTED
    );
    rig.ended();
    assert_eq!(unit.count.load(Ordering::SeqCst), 2);
}
