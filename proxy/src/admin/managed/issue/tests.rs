use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::*;
use crate::admin::managed::Op;
use crate::admin::managed::routes::tests::{Rig, rig, rig_with};
use crate::admin::remote::Remote;
use crate::log;
use crate::rules::bundle::hex;

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A unit that answers each connection with `answer`, and keeps the requests that it was sent.
struct Unit {
    path: PathBuf,
    heard: Arc<Mutex<Vec<String>>>,
    count: Arc<AtomicUsize>,
}

fn unit(answer: &'static str) -> Unit {
    let path = std::env::temp_dir().join(format!(
        "tukuyomi-issue-{}-{}.sock",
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

/// The rig, with the unit of the issue at `socket`.
fn with_unit(mut rig: Rig, socket: Option<&std::path::Path>) -> Rig {
    let (logger, _) = log::recording();
    rig.managed.issue = Remote::new(socket, Duration::from_secs(5), logger);
    rig
}

fn issue(rig: &Rig, version: &str) -> Answer {
    rig.call(
        Op::Issue,
        "POST",
        "/api/managed/issue",
        &json!({"version": version}).to_string(),
    )
}

/// The last run once it has ended, waited for at most 10 s.
fn ended(rig: &Rig) -> Value {
    let by = Instant::now() + Duration::from_secs(10);
    loop {
        let run = rig.get(Op::IssueState, "/api/managed/issue").body["run"].clone();
        if run["state"] == "ended" {
            return run;
        }
        assert!(Instant::now() < by, "the run did not end: {run}");
        thread::sleep(Duration::from_millis(20));
    }
}

fn lines(rig: &Rig) -> Vec<(Value, Value, Value, Value)> {
    rig.audit()
        .into_iter()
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

#[test]
fn without_a_socket_there_is_nothing_to_ask_and_the_state_says_so() {
    let rig = rig(true);
    let state = rig.get(Op::IssueState, "/api/managed/issue");
    assert_eq!(state.body, json!({"configured": false, "run": null}));
    let answer = issue(&rig, &hex(&rig.first));
    assert_eq!(answer.status, StatusCode::CONFLICT);
    assert_eq!(
        answer.body["error"],
        json!("the configuration names no acme_socket")
    );
    assert!(rig.audit().is_empty());
    // A configuration without managed has no state of it either.
    let rig = rig_with(true, false);
    assert_eq!(
        rig.get(Op::IssueState, "/api/managed/issue").status,
        StatusCode::CONFLICT
    );
}

#[test]
fn the_unit_is_asked_for_a_version_of_the_store_after_the_audit_and_its_answer_is_the_run() {
    let unit = unit("site a renewed\nexit 0\n");
    let rig = with_unit(rig(true), Some(&unit.path));
    let name = hex(&rig.first);
    assert_eq!(
        rig.get(Op::IssueState, "/api/managed/issue").body["configured"],
        json!(true)
    );
    let answer = issue(&rig, &name);
    assert_eq!(answer.status, StatusCode::ACCEPTED, "{}", answer.body);
    assert_eq!(answer.body["version"], json!(name));
    assert_eq!(answer.body["run"]["state"], json!("running"));
    let run = ended(&rig);
    assert_eq!(
        (
            &run["kind"],
            &run["target"],
            &run["result"],
            &run["reason"],
            &run["lines"]
        ),
        (
            &json!("issue"),
            &json!(name),
            &json!("done"),
            &Value::Null,
            &json!(["site a renewed"])
        )
    );
    assert_eq!(*unit.heard.lock().unwrap(), [format!("issue {name}\n")]);
    // One line, before the work; nothing of a host or a certificate.
    assert_eq!(
        lines(&rig),
        vec![(
            json!("managed-issue"),
            json!("ok"),
            json!(name),
            Value::Null
        )]
    );
    // Another version of the store is not the one that was asked for, and a name that is not a version is not either.
    assert_eq!(issue(&rig, &"ab".repeat(32)).status, StatusCode::NOT_FOUND);
    assert_eq!(issue(&rig, "ABC").status, StatusCode::BAD_REQUEST);
    let extra = rig.call(
        Op::Issue,
        "POST",
        "/api/managed/issue",
        &json!({"version": name, "x": 1}).to_string(),
    );
    assert_eq!(extra.status, StatusCode::BAD_REQUEST);
    assert_eq!(unit.count.load(Ordering::SeqCst), 1);
}

#[test]
fn a_run_that_fails_has_its_line_and_the_same_request_is_asked_again_at_once() {
    let unit = unit("site a failed\nacme renew: site a: the CA cannot be reached\nexit 1\n");
    let rig = with_unit(rig(true), Some(&unit.path));
    let name = hex(&rig.first);
    assert_eq!(issue(&rig, &name).status, StatusCode::ACCEPTED);
    let run = ended(&rig);
    assert_eq!(
        (&run["result"], &run["reason"]),
        (&json!("failed"), &Value::Null)
    );
    assert_eq!(
        run["lines"][1],
        json!("acme renew: site a: the CA cannot be reached")
    );
    // Nothing is held here: the command keeps what the CA counts (for each host), and says so in its answer.
    assert_eq!(issue(&rig, &name).status, StatusCode::ACCEPTED);
    ended(&rig);
    assert_eq!(unit.count.load(Ordering::SeqCst), 2);
    assert_eq!(
        lines(&rig),
        vec![
            (
                json!("managed-issue"),
                json!("ok"),
                json!(name),
                Value::Null
            ),
            (
                json!("managed-issue"),
                json!("failed"),
                json!(name),
                json!("failed")
            ),
            (
                json!("managed-issue"),
                json!("ok"),
                json!(name),
                Value::Null
            ),
            (
                json!("managed-issue"),
                json!("failed"),
                json!(name),
                json!("failed")
            ),
        ]
    );
}

#[test]
fn a_unit_that_is_not_there_is_told_by_its_kind_and_an_audit_log_that_does_not_take_the_line_asks_nothing()
 {
    let missing = std::env::temp_dir().join("tukuyomi-issue-none.sock");
    let rig = with_unit(rig(true), Some(&missing));
    let name = hex(&rig.first);
    assert_eq!(issue(&rig, &name).status, StatusCode::ACCEPTED);
    let run = ended(&rig);
    assert_eq!(
        (&run["result"], &run["reason"], &run["lines"]),
        (&json!("unreachable"), &json!("missing"), &json!([]))
    );
    assert_eq!(lines(&rig)[1].3, json!("missing"));

    let unit = unit("exit 0\n");
    let rig = with_unit(rig_with(true, true), Some(&unit.path));
    rig.audit_fails.store(true, Ordering::SeqCst);
    assert_eq!(
        issue(&rig, &hex(&rig.first)).status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(unit.count.load(Ordering::SeqCst), 0);
    // The right to run was given back.
    rig.audit_fails.store(false, Ordering::SeqCst);
    assert_eq!(issue(&rig, &hex(&rig.first)).status, StatusCode::ACCEPTED);
    assert_eq!(ended(&rig)["result"], json!("done"));
}
