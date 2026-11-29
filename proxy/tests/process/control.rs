//! The control socket in a real process: the `admin` object is added to the configuration of the test with the socket
//! in a directory of its own in the root of the test (the directory of the socket may hold no other place of the
//! configuration), and the `status` object, so that `/metrics` can be read.

use std::ffi::OsStr;
use std::fs;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

use serde_json::{Value, json};

use crate::reload::rewrite;
use crate::rules::rules;
use crate::support::*;
use crate::upstreams::two_servers;

/// The control socket of the proxy in `root`.
fn socket(root: &Path) -> PathBuf {
    root.join("ctl").join("c.sock")
}

/// Adds the `status` object at `status_port`, if there is one, and the `admin` object to the configuration in `root`.
/// The directory of the socket is made.
fn add_admin(root: &Path, status_port: Option<u16>) {
    if let Some(port) = status_port {
        add_object(
            root,
            "status",
            json!({ "listen": format!("127.0.0.1:{port}") }),
        );
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create(root.join("ctl"))
        .expect("make the directory of the socket");
    add_object(
        root,
        "admin",
        json!({
            "listen": format!("127.0.0.1:{}", free_port()),
            "control": socket(root).to_string_lossy(),
            "store": {"kind": "file", "dir": root.join("admin").to_string_lossy()},
            "origin": "https://admin.example.test",
            "trusted_proxies": [],
            "mfa": "optional",
            "session_idle_ms": 1_800_000,
            "session_total_ms": 43_200_000,
        }),
    );
}

/// Sends `request` to the control socket in `root` and reads the one line of the answer, until the proxy closes.
fn ask(root: &Path, request: &str) -> Value {
    let mut sock = UnixStream::connect(socket(root)).expect("connect to the control socket");
    sock.set_read_timeout(Some(MARGIN * 6))
        .expect("set the read time");
    sock.write_all(request.as_bytes())
        .expect("send the request");
    let mut out = String::new();
    sock.read_to_string(&mut out).expect("read the answer");
    assert_eq!(out.matches('\n').count(), 1, "answer: {out:?}");
    serde_json::from_str(&out).expect("the answer is a line of JSON")
}

/// The answer to a status question, which is what the proxy is doing and its figures.
fn status(root: &Path) -> Value {
    ask(root, "{\"op\":\"status\"}\n")
}

/// What a status answer says of what the proxy is doing: the answer without its figures, which are looked at here. No
/// test here sends SIGHUP, so no reading of the configuration file again has ended or is under way: both counts are 0.
fn state(mut answer: Value) -> Value {
    let fields = answer.as_object_mut().expect("the answer is an object");
    for key in [
        "uptime_ms",
        "requests",
        "blocked",
        "policy_refused",
        "upstream_failures",
    ] {
        let figure = fields
            .remove(key)
            .unwrap_or_else(|| panic!("{key} is missing"));
        assert!(figure.is_u64(), "{key}: {figure}");
    }
    let config = fields.remove("config").expect("config is missing");
    let digits = config.as_str().expect("config is text");
    assert!(
        digits.len() == 64
            && digits
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "config: {digits}"
    );
    // A configuration without `managed` has no managed version.
    assert_eq!(fields.remove("managed"), Some(Value::Null));
    assert_eq!(fields.remove("reloading"), Some(Value::Bool(false)));
    assert_eq!(
        fields.remove("resolve_timeout_ms"),
        Some(json!(RESOLVE_TIMEOUT_MS))
    );
    let reloads = fields
        .remove("config_reloads")
        .expect("config_reloads is missing");
    assert_eq!(reloads, json!({"replaced": 0, "refused": 0}));
    answer
}

fn switch(root: &Path, expect: &str) -> Value {
    ask(
        root,
        &format!("{{\"op\":\"switch\",\"expect\":\"{expect}\"}}\n"),
    )
}

/// The page of `/metrics`.
fn metrics(port: u16) -> String {
    let reply = exchange(port, &get("/metrics"));
    String::from_utf8(reply.message().body.clone()).expect("the page is text")
}

fn has_line(text: &str, line: &str) -> bool {
    text.lines().any(|have| have == line)
}

/// Imports a second generation (the test rules and one more, which blocks `/reload-probe`) and chooses it. Returns
/// its fingerprint.
fn choose_second(root: &Path) -> String {
    let extra = root.join("extra.conf");
    fs::write(
        &extra,
        "SecRule REQUEST_URI \"@beginsWith /reload-probe\" \"id:9204,phase:1,deny,status:403,log,msg:'reload probe'\"\n",
    )
    .expect("write the rule file");
    let basic = rules_file();
    let imported = rules(
        root,
        "import",
        &[
            OsStr::new("--rules"),
            basic.as_os_str(),
            OsStr::new("--rules"),
            extra.as_os_str(),
        ],
    );
    assert_eq!(imported.code, Some(0), "{}", imported.err);
    let second = imported
        .out
        .strip_suffix(" created\n")
        .unwrap_or_else(|| panic!("unexpected output {:?}", imported.out))
        .to_owned();
    assert_ne!(second, generation());
    fs::remove_file(&extra).expect("remove the rule file");
    let chosen = rules(root, "activate", &[OsStr::new(&second)]);
    assert_eq!(chosen.code, Some(0), "{}", chosen.err);
    second
}

/// Ends the test of a proxy that has a control socket: SIGTERM, and the file of the socket is gone before the proxy has
/// exited. The directory of the socket is empty then and is removed, so that the root holds what `finish` wants.
fn finish(proxy: Proxy, upstream_connections: usize) {
    let root = proxy.root().to_path_buf();
    let since = proxy.term();
    let deadline = Instant::now() + MARGIN;
    while fs::symlink_metadata(socket(&root)).is_ok() {
        assert!(Instant::now() < deadline, "the socket is still there");
        std::thread::sleep(10 * MS);
    }
    fs::remove_dir(root.join("ctl")).expect("the directory of the socket is empty");
    let counts = proxy.finish_after_term(since, upstream_connections);
    assert_eq!(counts, [0, 0, 0], "the kernel held something at the stop");
}

#[test]
#[ignore = "needs a built inspector"]
fn the_control_socket_has_mode_0600_and_switches_only_to_the_generation_that_is_expected() {
    let status_port = free_port();
    let mut proxy = Proxy::start_with("ctl_switch", Knobs::quick(), |root| {
        add_admin(root, Some(status_port));
    });
    let root = proxy.root().to_path_buf();
    let meta = fs::symlink_metadata(socket(&root)).expect("the socket is there");
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    let first = generation();
    let running = |generation: &str| {
        json!({
            "generation": generation, "mode": "block", "engine": "coraza", "phase": "ready", "switching": false,
            "ready": true,
            "engines": [{"engine": "coraza", "generation": generation, "mode": "block", "phase": "ready"}],
        })
    };
    assert_eq!(state(status(&root)), running(&first));
    assert_eq!(exchange(proxy.port, &get("/reload-probe")).status(), 200);

    // The store chooses the second generation; the one that runs does not change by that.
    let second = choose_second(&root);
    assert_eq!(state(status(&root)), running(&first));

    // An order that expects another generation than the one the store chooses changes nothing.
    let changed = |serving: &str| json!({"result": "refused", "reason": "current changed", "generation": serving});
    assert_eq!(switch(&root, &first), changed(&first));
    let page = metrics(status_port);
    for result in ["switched", "refused", "failed"] {
        let line = format!("tukuyomi_rules_switches_total{{result=\"{result}\"}} 0");
        assert!(has_line(&page, &line), "{line} in {page}");
    }
    assert_eq!(exchange(proxy.port, &get("/reload-probe")).status(), 200);

    // The order that expects it switches, and is answered when the switch has ended.
    let before = proxy.inspector();
    assert_eq!(
        switch(&root, &second),
        json!({"result": "switched", "generation": second})
    );
    proxy.wait_inspector(Some(before));
    assert_eq!(state(status(&root)), running(&second));
    let page = metrics(status_port);
    for line in [
        "tukuyomi_rules_switches_total{result=\"switched\"} 1".to_string(),
        "tukuyomi_rules_switches_total{result=\"refused\"} 0".to_string(),
        format!(
            "tukuyomi_rules_generation_info{{generation=\"{}\",mode=\"block\",engine=\"coraza\"}} 1",
            &second[..16]
        ),
        "tukuyomi_record_file_errors_total 0".to_string(),
    ] {
        assert!(has_line(&page, &line), "{line} in {page}");
    }
    assert_eq!(exchange(proxy.port, &get("/reload-probe")).status(), 403);
    assert_eq!(exchange(proxy.port, &get("/ok")).status(), 200);
    let line = format!("control: switch expect {second}: switched, serving {second}");
    proxy
        .records
        .wait_lines("the record of the switch", 1, |l| l == line);

    // The store chooses what runs: nothing is switched. Another expectation is not met.
    assert_eq!(
        switch(&root, &second),
        json!({"result": "unchanged", "reason": "already serving", "generation": second})
    );
    assert_eq!(switch(&root, &first), changed(&second));
    // A configuration without `managed` refuses a reload order before it reads anything: nothing is counted.
    let name = "a".repeat(64);
    assert_eq!(
        ask(
            &root,
            &format!("{{\"op\":\"reload\",\"managed\":\"{name}\"}}\n")
        ),
        json!({"result": "refused", "reason": "unmanaged", "detail": "the configuration in force has no managed object", "managed": null})
    );
    assert_eq!(state(status(&root)), running(&second));
    let line = format!("control: reload {name}: refused (unmanaged)");
    proxy
        .records
        .wait_lines("the record of the reload order", 1, |l| l == line);
    // The figures count what the proxy has answered: four requests, one of them blocked by a rule.
    let deadline = Instant::now() + MARGIN;
    loop {
        let answer = status(&root);
        if answer["blocked"] == 1 && answer["requests"].as_u64() >= Some(4) {
            break;
        }
        assert!(Instant::now() < deadline, "the figures: {answer}");
        std::thread::sleep(10 * MS);
    }
    assert_eq!(
        ask(&root, "{\"op\":\"nothing\"}\n"),
        json!({"result": "error", "reason": "unknown op"})
    );
    // The socket goes with the proxy, and nothing but the configuration and the store is left in the root.
    finish(proxy, 3);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_server_that_was_stopped_is_left_out_for_the_questions_about_the_groups_and_for_metrics() {
    let status_port = free_port();
    let knobs = Knobs {
        upstreams: 2,
        forward: two_servers,
        ..Knobs::quick()
    };
    let mut proxy = Proxy::start_with("ctl_servers", knobs, |root| {
        add_admin(root, Some(status_port));
    });
    let root = proxy.root().to_path_buf();
    let servers = |root: &Path| ask(root, "{\"op\":\"servers\",\"group\":\"main\",\"page\":0}\n");
    // Two servers that can be chosen: the first of the group is the one that the test stops.
    let before = servers(&root);
    assert_eq!(before["group"], "main");
    assert_eq!(before["servers"], 2);
    assert_eq!(
        before["entries"][0]["address"],
        proxy.others[0].addr().to_string()
    );
    assert_eq!(
        before["entries"][1]["address"],
        proxy.upstream.addr().to_string()
    );
    for entry in before["entries"].as_array().unwrap() {
        assert_eq!(
            (&entry["usable"], &entry["excluded_ms"], &entry["fails"]),
            (&json!(true), &json!(0), &json!(0))
        );
    }
    proxy.others[0].stop();
    // The first request finds the stopped server first, and the failure leaves it out for 30 s.
    for path in ["/one", "/two", "/three", "/four"] {
        assert_eq!(exchange(proxy.port, &get(path)).status(), 200, "{path}");
    }
    let after = servers(&root);
    let (stopped, running) = (&after["entries"][0], &after["entries"][1]);
    assert_eq!(
        (&stopped["usable"], &stopped["fails"]),
        (&json!(false), &json!(1))
    );
    let rest = stopped["excluded_ms"].as_u64().unwrap();
    assert!((1..=30_000).contains(&rest), "{stopped}");
    assert_eq!(
        (
            &running["usable"],
            &running["excluded_ms"],
            &running["fails"]
        ),
        (&json!(true), &json!(0), &json!(0))
    );
    assert_eq!(after["config"], before["config"]);
    assert_eq!(after["replaced"], 0);
    // The groups: one, with one of its two servers that can be chosen.
    let groups = ask(&root, "{\"op\":\"upstreams\",\"page\":0}\n");
    assert_eq!(
        (&groups["groups"], &groups["pages"]),
        (&json!(1), &json!(1))
    );
    assert_eq!(groups["upstreams"][0]["name"], "main");
    assert_eq!(
        (
            &groups["upstreams"][0]["servers"],
            &groups["upstreams"][0]["usable"]
        ),
        (&json!(2), &json!(1))
    );
    // Metrics tell the same by the group and the place of the server.
    let page = metrics(status_port);
    for line in [
        "tukuyomi_upstream_server_usable{group=\"main\",server=\"0\"} 0",
        "tukuyomi_upstream_server_usable{group=\"main\",server=\"1\"} 1",
        "tukuyomi_upstream_server_excluded{group=\"main\",server=\"0\"} 1",
        "tukuyomi_upstream_server_excluded{group=\"main\",server=\"1\"} 0",
    ] {
        assert!(has_line(&page, line), "{line} in {page}");
    }
    // A group that the configuration has not, and a page that is not one.
    assert_eq!(
        ask(
            &root,
            "{\"op\":\"servers\",\"group\":\"other\",\"page\":0}\n"
        ),
        json!({"result": "error", "reason": "unknown group"})
    );
    assert_eq!(
        ask(&root, "{\"op\":\"upstreams\",\"page\":64}\n"),
        json!({"result": "error", "reason": "bad page"})
    );
    finish(proxy, 4);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_drained_server_gets_no_new_request_and_gets_them_again_when_the_drain_is_taken_away() {
    let status_port = free_port();
    let knobs = Knobs {
        upstreams: 2,
        forward: two_servers,
        ..Knobs::quick()
    };
    let proxy = Proxy::start_with("ctl_drain", knobs, |root| {
        add_admin(root, Some(status_port));
    });
    let root = proxy.root().to_path_buf();
    let servers = |root: &Path| ask(root, "{\"op\":\"servers\",\"group\":\"main\",\"page\":0}\n");
    // The first server of the group is `others[0]`, the second the upstream of the proxy.
    let before = servers(&root);
    let drain = |index: usize, replaced: u64, drain: bool| {
        let line = json!({
            "op": "drain",
            "group": "main",
            "index": index,
            "address": before["entries"][index]["address"],
            "replaced": replaced,
            "drain": drain,
        });
        ask(&root, &format!("{line}\n"))
    };
    // An order that has seen another number of readings of the configuration is refused, and changes nothing.
    assert_eq!(
        drain(0, 1, true),
        json!({"result": "refused", "reason": "configuration changed"})
    );
    assert_eq!(drain(0, 0, true), json!({"result": "done", "replaced": 0}));
    // Every new request goes to the second server.
    for path in ["/one", "/two", "/three", "/four"] {
        assert_eq!(exchange(proxy.port, &get(path)).status(), 200, "{path}");
    }
    assert_eq!(
        (
            proxy.others[0].requests().len(),
            proxy.upstream.requests().len()
        ),
        (0, 4)
    );
    // The state and the metrics tell it: drained, so it cannot be chosen, and it is not left out for that.
    let drained = servers(&root);
    let first = &drained["entries"][0];
    assert_eq!(
        (
            &first["drain"],
            &first["usable"],
            &first["excluded_ms"],
            &first["weight_override"]
        ),
        (&json!(true), &json!(false), &json!(0), &Value::Null)
    );
    let page = metrics(status_port);
    for line in [
        "tukuyomi_upstream_server_draining{group=\"main\",server=\"0\"} 1",
        "tukuyomi_upstream_server_draining{group=\"main\",server=\"1\"} 0",
        "tukuyomi_upstream_server_usable{group=\"main\",server=\"0\"} 0",
        "tukuyomi_upstream_server_usable{group=\"main\",server=\"1\"} 1",
        "tukuyomi_upstream_server_excluded{group=\"main\",server=\"0\"} 0",
    ] {
        assert!(has_line(&page, line), "{line} in {page}");
    }
    // With the drain taken away both get requests again.
    assert_eq!(drain(0, 0, false), json!({"result": "done", "replaced": 0}));
    for path in ["/five", "/six", "/seven", "/eight"] {
        assert_eq!(exchange(proxy.port, &get(path)).status(), 200, "{path}");
    }
    assert_eq!(
        (
            proxy.others[0].requests().len(),
            proxy.upstream.requests().len()
        ),
        (2, 6)
    );
    let page = metrics(status_port);
    assert!(has_line(
        &page,
        "tukuyomi_upstream_server_draining{group=\"main\",server=\"0\"} 0"
    ));
    // A drain is dropped with its server when the file is read again without it, and a line says so.
    assert_eq!(drain(0, 0, true), json!({"result": "done", "replaced": 0}));
    rewrite(&root, |config| {
        let servers = &mut config["forward"]["upstreams"]["main"]["servers"];
        servers.as_array_mut().expect("the servers").remove(0);
    });
    proxy.signal("HUP");
    proxy.records.wait_lines("the dropped drain", 1, |l| {
        l == "reload: upstream main: drain and weight overrides dropped, servers 1"
    });
    proxy.records.wait_lines("the replacement", 1, |l| {
        l.starts_with("reload: configuration replaced ")
    });
    finish(proxy, 6);
}

/// One group of two servers that are checked, the first two of `others`: the first upstream of the proxy has no part
/// in it, so the checks do not count among its connections. Three failed checks in a row find a server unhealthy, so
/// that a check of the server that answers well, which a busy host delays beyond its second once, does not.
fn checked_servers(addresses: &[SocketAddr]) -> Value {
    json!({
        "resolve_timeout_ms": RESOLVE_TIMEOUT_MS,
        "upstreams": {"main": {
            "servers": [server(addresses[1]), server(addresses[2])],
            "health": {"path": "/healthz", "interval_ms": 1000, "timeout_ms": 1000, "fails": 3},
        }},
        "routes": [],
        "default_upstream": "main",
    })
}

/// The requests that an upstream has been sent, but for the checks.
fn requests_but_checks(upstream: &Upstream) -> usize {
    upstream
        .requests()
        .iter()
        .filter(|request| !Message::parse(request).start.contains("/healthz"))
        .count()
}

#[test]
#[ignore = "needs a built inspector"]
fn a_server_that_fails_its_checks_gets_no_request_and_gets_them_again_when_its_checks_pass() {
    let status_port = free_port();
    let knobs = Knobs {
        upstreams: 3,
        forward: checked_servers,
        ..Knobs::quick()
    };
    let proxy = Proxy::start_with("ctl_health", knobs, |root| {
        add_admin(root, Some(status_port));
    });
    let root = proxy.root().to_path_buf();
    // The state of the servers, asked for until `done` says it is what is wanted: a check is made every second, and
    // the first of each is at a time within that.
    let until = |what: &str, done: &dyn Fn(&Value) -> bool| -> Value {
        let deadline = Instant::now() + MARGIN;
        loop {
            let state = ask(
                &root,
                "{\"op\":\"servers\",\"group\":\"main\",\"page\":0}\n",
            );
            if done(&state) {
                return state;
            }
            assert!(Instant::now() < deadline, "no {what}: {state}");
            std::thread::sleep(50 * MS);
        }
    };
    let health = |state: &Value, index: usize| state["entries"][index]["health"].clone();
    // Both servers pass: they are healthy, and checked.
    until("both servers checked", &|state| {
        (0..2).all(|index| health(state, index)["reason"] == "ok")
    });
    // The first server answers 500 from now on. It is found unhealthy by its third check, and cannot be chosen.
    proxy.others[0].answer_with(500);
    let state = until("unhealthy server", &|state| {
        health(state, 0)["down"] == true
    });
    assert_eq!(
        (
            &state["entries"][0]["usable"],
            &health(&state, 0)["reason"],
            &health(&state, 0)["status"],
            &health(&state, 1)["down"]
        ),
        (&json!(false), &json!("status"), &json!(500), &json!(false))
    );
    let page = metrics(status_port);
    for line in [
        "tukuyomi_upstream_server_unhealthy{group=\"main\",server=\"0\"} 1",
        "tukuyomi_upstream_server_unhealthy{group=\"main\",server=\"1\"} 0",
        "tukuyomi_upstream_server_usable{group=\"main\",server=\"0\"} 0",
        "tukuyomi_upstream_server_excluded{group=\"main\",server=\"0\"} 0",
    ] {
        assert!(has_line(&page, line), "{line} in {page}");
    }
    // Every new request goes to the second server, and none to the first.
    for path in ["/one", "/two", "/three", "/four"] {
        assert_eq!(exchange(proxy.port, &get(path)).status(), 200, "{path}");
    }
    assert_eq!(
        (
            requests_but_checks(&proxy.others[0]),
            requests_but_checks(&proxy.others[1])
        ),
        (0, 4)
    );
    // It answers well again: it is healthy at its next check, and both get requests.
    proxy.others[0].answer_with(0);
    until("healthy server", &|state| health(state, 0)["down"] == false);
    for path in ["/five", "/six", "/seven", "/eight"] {
        assert_eq!(exchange(proxy.port, &get(path)).status(), 200, "{path}");
    }
    assert_eq!(
        (
            requests_but_checks(&proxy.others[0]),
            requests_but_checks(&proxy.others[1])
        ),
        (2, 6)
    );
    let page = metrics(status_port);
    assert!(has_line(
        &page,
        "tukuyomi_upstream_server_unhealthy{group=\"main\",server=\"0\"} 0"
    ));

    // A reading of the file again with another `health`, while no server is found unhealthy, has nothing to say of
    // the state of the checks.
    let timeout = |ms: u64| {
        rewrite(&root, |config| {
            config["forward"]["upstreams"]["main"]["health"]["timeout_ms"] = json!(ms);
        });
        proxy.signal("HUP");
    };
    timeout(900);
    proxy.records.wait_lines("the first replacement", 1, |l| {
        l.starts_with("reload: configuration replaced ")
    });
    let lines = proxy.records.lines();
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("health state started anew")),
        "{lines:#?}"
    );
    // The first server is found unhealthy again, and a reading with another `health` again does not go on with that:
    // the server begins as healthy and not checked, and one line says that one server was found unhealthy.
    proxy.others[0].answer_with(500);
    until("unhealthy server again", &|state| {
        health(state, 0)["down"] == true
    });
    timeout(1000);
    proxy.records.wait_lines("the second replacement", 2, |l| {
        l.starts_with("reload: configuration replaced ")
    });
    let lines = proxy.records.lines();
    let anew = "reload: upstream main: health state started anew, servers 1";
    assert_eq!(
        lines.iter().filter(|l| l.as_str() == anew).count(),
        1,
        "{lines:#?}"
    );
    finish(proxy, 0);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_second_proxy_on_the_same_configuration_does_not_take_the_socket_of_a_running_one() {
    // No `status` object: the second proxy would end at its address before it came to the socket.
    let proxy = Proxy::start_with("ctl_second", Knobs::quick(), |root| {
        add_admin(root, None);
    });
    let root = proxy.root().to_path_buf();
    let before = fs::symlink_metadata(socket(&root)).expect("the socket is there");
    let second = Command::new(env!("CARGO_BIN_EXE_tukuyomi-proxy"))
        .arg(root.join("config.json"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .env_remove("NOTIFY_SOCKET")
        .output()
        .expect("run the second proxy");
    let text = String::from_utf8_lossy(&second.stderr).into_owned();
    assert_eq!(second.status.code(), Some(1), "its records: {text}");
    assert!(
        text.contains(
            "start: control socket refused: the control socket is in use by another process"
        ),
        "its records: {text}"
    );
    assert!(!text.contains("kernel"), "its records: {text}");
    // The running proxy has its socket still, the same file, and answers on it.
    let after = fs::symlink_metadata(socket(&root)).expect("the socket is still there");
    assert_eq!(
        (after.dev(), after.ino()),
        (before.dev(), before.ino()),
        "the socket was replaced"
    );
    assert_eq!(
        state(status(&root)),
        json!({
            "generation": generation(), "mode": "block", "engine": "coraza", "phase": "ready", "switching": false,
            "ready": true,
            "engines": [{"engine": "coraza", "generation": generation(), "mode": "block", "phase": "ready"}],
        })
    );
    finish(proxy, 0);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_control_socket_path_that_holds_a_file_ends_the_start_before_the_inspector_runs() {
    let mut proxy = Proxy::spawn_with("ctl_taken", Knobs::quick(), |root| {
        add_admin(root, Some(free_port()));
        fs::write(socket(root), b"not a socket").expect("put a file in the place of the socket");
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
        Some(
            "start: control socket refused: something other than a socket of this user is at the path"
        ),
        "records: {lines:#?}"
    );
    assert!(
        !lines
            .iter()
            .any(|l| l.contains("kernel") || l.starts_with("stop")),
        "records: {lines:#?}"
    );
    // No inspector was started, and the file was not touched.
    assert_turned_away(proxy.port);
    assert_eq!(
        fs::read(socket(proxy.root())).expect("the file is still there"),
        b"not a socket"
    );
    proxy.clear_root(&["config.json", STORE, "ctl"]);
    proxy.upstream.stop();
    assert_eq!(proxy.upstream.connections(), 0);
}
