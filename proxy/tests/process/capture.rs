//! The copies of the requests that a rule blocked or detected, in a real process: the line of a blocked request has the
//! number of its record, shows the fields and the body as the rules saw them and never the value of a field that is not
//! kept, and is in the capture file and nowhere else; a rule that only detects gives a line of its own; and a request
//! that no rule judged, one under a route that does not copy, one that a route of the rules lets through without the
//! inspection and one on the way to the admin process have none.

use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Instant;

use serde_json::{Value, json};

use crate::managed::{finish as finish_managed, knobs, over_tls, tls_listener, with_admin};
use crate::modsecurity::browser_request;
use crate::rules::rules;
use crate::support::*;
use crate::tls::Pki;

/// The directory of the capture of a test: made 0700 next to the test roots, for it may not be inside the working
/// directory of the kernel, which is the test root, and removed with what it holds when dropped.
struct CaptureDir(PathBuf);

impl CaptureDir {
    fn new(test: &str) -> CaptureDir {
        let tmp = std::env::var("TUKUYOMI_TEST_TMP").expect(
            "TUKUYOMI_TEST_TMP is set: this real-process test needs it and is never skipped",
        );
        let dir = PathBuf::from(tmp).join(format!("{test}-cap-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("make the directory of the capture");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("set the mode");
        CaptureDir(dir)
    }

    /// The capture file.
    fn file(&self) -> PathBuf {
        self.0.join("capture.log")
    }

    /// Adds to the configuration in `root` the `capture` object, with `requests` if it is given.
    fn add_to(&self, root: &Path, requests: Option<&str>) {
        let mut object = json!({
            "dir": self.0,
            "file_bytes": 4 << 20,
            "files": 2,
            "queue_bytes": 8 << 20,
            "body_bytes": 16 << 10,
        });
        if let Some(requests) = requests {
            object["requests"] = json!(requests);
        }
        add_object(root, "capture", object);
    }

    /// The lines of the capture file, parsed. A line that is being written is not one yet.
    fn lines(&self) -> Vec<Value> {
        let text = fs::read_to_string(self.file()).expect("read the capture file");
        let whole = text.rfind('\n').map_or("", |at| &text[..at]);
        whole
            .lines()
            .map(|line| serde_json::from_str(line).expect("a line of the capture file is JSON"))
            .collect()
    }

    /// Waits for the line of the request that has the number `id`, and returns it.
    fn line_of(&self, id: &str) -> Value {
        let deadline = Instant::now() + 30 * SEC;
        loop {
            if let Some(line) = self.lines().into_iter().find(|line| line["id"] == id) {
                return line;
            }
            assert!(Instant::now() < deadline, "no line for {id}");
            std::thread::sleep(20 * MS);
        }
    }
}

impl Drop for CaptureDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Replaces the `routes` of the configuration in the test root `root`.
fn set_routes(root: &Path, routes: Value) {
    let path = root.join("config.json");
    let text = fs::read_to_string(&path).expect("read the configuration");
    let mut config: Value = serde_json::from_str(&text).expect("parse the configuration");
    config["forward"]["routes"] = routes;
    fs::write(&path, config.to_string()).expect("write the configuration");
}

/// The number that a response carries.
fn number(reply: &Message) -> String {
    let ids = reply.values("x-request-id");
    assert_eq!(ids.len(), 1, "answer: {:?}", reply.start);
    ids[0].to_string()
}

/// The bytes that the standard base64 text `text` stands for.
fn unbase64(text: &str) -> Vec<u8> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => panic!("not base64: {c}"),
    };
    let mut out = Vec::new();
    for group in text.as_bytes().chunks(4) {
        let pad = group.iter().filter(|&&c| c == b'=').count();
        let mut bits = 0u32;
        for &c in &group[..4 - pad] {
            bits = bits << 6 | u32::from(value(c));
        }
        bits <<= 6 * pad;
        out.extend_from_slice(&bits.to_be_bytes()[1..4 - pad]);
    }
    out
}

/// Nothing that the standard error shows is a line of the capture.
fn assert_none_on_stderr(proxy: &Proxy) {
    assert!(
        proxy.records.all().iter().all(|r| r["type"] != "capture"),
        "{:#?}",
        proxy.records.lines()
    );
}

#[test]
#[ignore = "needs a built inspector"]
fn a_blocked_request_has_a_line_with_the_number_of_its_record_and_no_value_of_a_field_that_is_not_kept()
 {
    let dir = CaptureDir::new("capture_blocked");
    let proxy = Proxy::start_with("capture_blocked", Knobs::quick(), |root| {
        dir.add_to(root, None);
        // The file leaves `requests` out, so a route that says `judged` is what copies.
        set_routes(root, json!([{ "upstream": "main", "capture": "judged" }]));
    });
    let request =
        b"GET /block-probe/x?q=1 HTTP/1.1\r\nHost: example.test\r\nCookie: session=hidden\r\n\
        Authorization: Bearer hidden-token\r\nX-Trace: a b\r\n\r\n";
    let reply = exchange(proxy.port, request);
    assert_empty_answer(&reply, 403);
    let id = number(&reply.message());
    let record = proxy
        .records
        .conn("the blocked record", |l| blocked_by(l, 9201));
    assert_eq!(record["id"], id.as_str());
    let line = dir.line_of(&id);
    assert_eq!(line["type"], "capture");
    assert_eq!(
        (
            &line["verdict"],
            &line["rule"],
            &line["mode"],
            &line["engine"]
        ),
        (
            &json!("block"),
            &json!(9201),
            &json!("block"),
            &json!("coraza")
        )
    );
    assert_eq!(line["generation"], generation()[..16]);
    for key in ["conn", "listener", "proto", "tls", "client"] {
        assert_eq!(line[key], record[key], "{key}");
    }
    assert_eq!(
        (&line["method"], &line["target"]),
        (&json!("GET"), &json!("/block-probe/x?q=1"))
    );
    // The fields as the rules saw them, in order; the two that are not kept show no value, and a space is `%20`.
    assert_eq!(
        line["headers"],
        json!([
            ["Host", "example.test"],
            ["Cookie", "[REDACTED]"],
            ["Authorization", "[REDACTED]"],
            ["X-Trace", "a%20b"]
        ])
    );
    assert!(no(&line, "body_base64"), "{line}");
    let text = fs::read_to_string(dir.file()).unwrap();
    assert!(!text.contains("hidden"), "{text}");
    // The file is private, and the line is nowhere else.
    let mode = fs::metadata(dir.file()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert_none_on_stderr(&proxy);
    assert!(
        !proxy.records.lines().iter().any(|l| l.contains("hidden")),
        "{:#?}",
        proxy.records.lines()
    );

    // A body that a rule blocked is shown as it was received, in the standard base64.
    let body = b"a=1&probe=block";
    let reply = exchange(proxy.port, &post_form("/x", body));
    assert_empty_answer(&reply, 403);
    let line = dir.line_of(&number(&reply.message()));
    assert_eq!(line["rule"], 9202);
    assert_eq!(unbase64(line["body_base64"].as_str().unwrap()), body);
    assert!(no(&line, "body_truncated"), "{line}");
    assert_none_on_stderr(&proxy);
    assert_eq!(proxy.upstream.connections(), 0);
    proxy.finish(0);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_rule_that_only_detects_gives_a_line_of_its_own_and_the_request_goes_on() {
    let dir = CaptureDir::new("capture_detect");
    let proxy = Proxy::start_with("capture_detect", Knobs::quick(), |root| {
        dir.add_to(root, Some("judged"));
        let conf = rules_file();
        let imported = rules(
            root,
            "import",
            &[
                OsStr::new("--rules"),
                conf.as_os_str(),
                OsStr::new("--detect-only"),
            ],
        );
        assert_eq!(imported.code, Some(0), "{}", imported.err);
        let detect = imported
            .out
            .strip_suffix(" created\n")
            .unwrap_or_else(|| panic!("unexpected output {:?}", imported.out))
            .to_owned();
        let chosen = rules(root, "activate", &[OsStr::new(&detect)]);
        assert_eq!(chosen.code, Some(0), "{}", chosen.err);
    });
    let reply = exchange(proxy.port, &get("/block-probe/x"));
    assert_eq!(reply.status(), 200, "answer: {:?}", reply.text());
    let id = number(&reply.message());
    let line = dir.line_of(&id);
    assert_eq!(
        (&line["verdict"], &line["rule"], &line["mode"]),
        (&json!("detect"), &json!(9201), &json!("detect"))
    );
    assert_none_on_stderr(&proxy);
    assert_eq!(proxy.upstream.connections(), 1);
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_request_that_no_rule_judged_that_a_route_does_not_copy_or_that_is_not_inspected_has_no_line() {
    let dir = CaptureDir::new("capture_none");
    let mut routed = String::new();
    let proxy = Proxy::start_with("capture_none", Knobs::quick(), |root| {
        dir.add_to(root, Some("judged"));
        set_routes(
            root,
            json!([{ "host": "off.test", "upstream": "main", "capture": "off" }]),
        );
        // A generation of the rules with a route that skips the inspection under `/block-probe/pass/`.
        let table = root.join("routes.json");
        fs::write(
            &table,
            r#"[{"path":"/block-probe/pass/","action":"bypass"}]"#,
        )
        .expect("write the routes file");
        let conf = rules_file();
        let imported = rules(
            root,
            "import",
            &[
                OsStr::new("--rules"),
                conf.as_os_str(),
                OsStr::new("--routes"),
                table.as_os_str(),
            ],
        );
        fs::remove_file(&table).expect("remove the routes file");
        assert_eq!(imported.code, Some(0), "{}", imported.err);
        routed = imported
            .out
            .strip_suffix(" created\n")
            .unwrap_or_else(|| panic!("unexpected output {:?}", imported.out))
            .to_owned();
        let chosen = rules(root, "activate", &[OsStr::new(&routed)]);
        assert_eq!(chosen.code, Some(0), "{}", chosen.err);
    });
    // Allowed, and let through without the inspection.
    assert_eq!(exchange(proxy.port, &get("/ok")).status(), 200);
    assert_eq!(
        exchange(proxy.port, &get("/block-probe/pass/x")).status(),
        200
    );
    // Blocked, under the route that does not copy.
    let off = b"GET /block-probe/x HTTP/1.1\r\nHost: off.test\r\n\r\n";
    assert_empty_answer(&exchange(proxy.port, off), 403);
    // Blocked, under the file's `judged`: the one line, which comes after the requests above were judged, so that
    // none of them has one.
    let reply = exchange(proxy.port, &get("/block-probe/x"));
    assert_empty_answer(&reply, 403);
    let id = number(&reply.message());
    dir.line_of(&id);
    let kept = dir.lines();
    assert_eq!(kept.len(), 1, "{kept:#?}");
    assert_eq!(kept[0]["generation"], routed[..16]);
    assert_none_on_stderr(&proxy);
    proxy.finish(2);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_request_on_the_way_to_the_admin_process_has_no_line_and_one_to_a_site_has() {
    let dir = CaptureDir::new("capture_admin");
    let mut pki = Pki::new("capture_admin");
    let site = pki.issue("a", &["a.example", "*.a.example"]);
    let admin = pki.issue("admin", &["admin.a.example"]);
    let tls_port = free_port();
    let proxy = Proxy::start_with("capture_admin", knobs(), |root| {
        dir.add_to(root, Some("judged"));
        manage(root, |main, document| {
            main["proxy"]["listeners"]
                .as_array_mut()
                .unwrap()
                .push(tls_listener(tls_port, false));
            document["sites"] = json!([
                {"name": "a", "hosts": ["a.example", "*.a.example"], "certificate": {"chain_file": site.0, "key_file": site.1}},
            ]);
            with_admin(root, main, document, &admin);
        });
    });
    let probe = |host: &str| format!("GET /block-probe/x HTTP/1.1\r\nHost: {host}\r\n\r\n");
    // Both are blocked by the same rule; the way to the admin process is asked first.
    let (answer, _) = over_tls(&pki, tls_port, "admin.a.example", &probe("admin.a.example"));
    assert_eq!(answer.status(), 403, "{:?}", answer.start);
    let (answer, _) = over_tls(&pki, tls_port, "www.a.example", &probe("www.a.example"));
    assert_eq!(answer.status(), 403, "{:?}", answer.start);
    let id = number(&answer);
    let line = dir.line_of(&id);
    assert_eq!(line["tls"], true);
    let kept = dir.lines();
    assert_eq!(kept.len(), 1, "{kept:#?}");
    assert_none_on_stderr(&proxy);
    finish_managed(proxy, 0);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_capture_directory_that_others_can_reach_ends_the_start_before_the_inspector_runs() {
    let dir = CaptureDir::new("capture_open");
    let mut proxy = Proxy::spawn_with("capture_open", Knobs::quick(), |root| {
        dir.add_to(root, Some("judged"));
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o755))
            .expect("open the directory to others");
    });
    let started = proxy.started;
    let (status, _) = proxy.wait_exit(started, MARGIN);
    let lines = proxy.records.lines();
    assert_eq!(
        status.code(),
        Some(1),
        "exit status {status}; records: {lines:#?}"
    );
    assert_eq!(
        lines.last().map(String::as_str),
        Some("start: capture file refused: the directory has group or other permission bits"),
        "records: {lines:#?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("kernel") || l.starts_with("stop")),
        "records: {lines:#?}"
    );
    // No inspector was started, and no file was made in the directory.
    assert_turned_away(proxy.port);
    assert_eq!(fs::read_dir(&dir.0).expect("list the directory").count(), 0);
    proxy.clear_root(&["config.json", STORE]);
    proxy.upstream.stop();
    assert_eq!(proxy.upstream.connections(), 0);
}

#[test]
#[ignore = "needs a built inspector and the Core Rule Set"]
fn an_attack_in_a_body_that_the_core_rule_set_blocks_is_in_the_capture_as_it_was_sent() {
    let dir = CaptureDir::new("capture_crs");
    let proxy = Proxy::start_with("capture_crs", Knobs::quick(), |root| {
        dir.add_to(root, Some("judged"));
        let crs = crs_dir();
        let imported = rules(
            root,
            "import",
            &[
                OsStr::new("--engine"),
                OsStr::new("coraza"),
                OsStr::new("--crs"),
                crs.as_os_str(),
            ],
        );
        assert_eq!(imported.code, Some(0), "{}", imported.err);
        let created = imported
            .out
            .strip_suffix(" created\n")
            .unwrap_or_else(|| panic!("unexpected output {:?}", imported.out))
            .to_owned();
        let chosen = rules(root, "activate", &[OsStr::new(&created)]);
        assert_eq!(chosen.code, Some(0), "{}", chosen.err);
    });
    // An SQL injection in an argument of a urlencoded body, over HTTP/1.1.
    let body = b"a=1&q=1%27%20or%20%271%27%3D%271";
    let request = browser_request("POST /", Some((URLENCODED, body.as_slice())));
    let reply = exchange(proxy.port, &request);
    assert_empty_answer(&reply, 403);
    let id = number(&reply.message());
    let record = proxy
        .records
        .conn("the blocked record", |l| blocked_by(l, 949110));
    assert_eq!(record["id"], id.as_str());
    let line = dir.line_of(&id);
    assert_eq!(
        (&line["verdict"], &line["rule"]),
        (&json!("block"), &json!(949110))
    );
    assert_eq!(line["rules"], record["rules"]);
    assert_eq!(unbase64(line["body_base64"].as_str().unwrap()), body);
    assert_none_on_stderr(&proxy);
    proxy.finish(0);
}
