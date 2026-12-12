//! SIGHUP in a real process: the proxy reads the configuration file again.
//!
//! The configuration file of a test is written again before the signal: the second upstream of the test stands for the
//! new target of the route, the first for the old one. The status listener is added so that `/readyz` and `/metrics`
//! can be asked. The connections that wait are kept (`keepalive_timeout_ms`), and a request that is under way is a slow
//! inspection (see `main`). The tests of the listeners change the listeners of the file instead.

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::path::Path;
use std::sync::mpsc::TryRecvError;
use std::thread;
use std::time::Instant;

use bytes::Bytes;
use http::Request;
use http_body_util::{BodyExt, Full};
use serde_json::{Value, json};
use tokio::time::{sleep, timeout};
use tukuyomi_proxy::rules::bundle::{hex, sha256};

use crate::engines::add_generation;
use crate::http2::{Client, add_listener};
use crate::keepalive::read_response;
use crate::rules::{assert_no_waf_fields, import_detail_rules, rules};
use crate::support::*;
use crate::tls::Pki;
use crate::upstreams::two_servers;

/// Knobs for a proxy with a second upstream, whose connections are kept after a response.
fn kept() -> Knobs {
    Knobs {
        upstreams: 2,
        keepalive_timeout_ms: 60_000,
        ..Knobs::quick()
    }
}

/// Changes the configuration file in `root` as `change` says.
pub(crate) fn rewrite(root: &Path, change: impl FnOnce(&mut Value)) {
    let path = root.join("config.json");
    let mut config: Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("read the configuration"))
            .expect("parse the configuration");
    change(&mut config);
    fs::write(&path, config.to_string()).expect("write the configuration");
}

/// Makes the one server of the group `main` the one at `address`.
fn point_at(config: &mut Value, address: SocketAddr) {
    config["forward"]["upstreams"]["main"]["servers"] = json!([server(address)]);
}

/// The status and the body of a GET of `target` from the status listener at `port`.
fn page(port: u16, target: &str) -> (u16, String) {
    let message = exchange(port, &get(target)).message();
    (
        message.status(),
        String::from_utf8_lossy(&message.body).into_owned(),
    )
}

/// The readings of the configuration file that ended with `result`, from `/metrics`.
fn reloads(port: u16, result: &str) -> String {
    let line = format!("tukuyomi_config_reloads_total{{result=\"{result}\"}} ");
    page(port, "/metrics")
        .1
        .lines()
        .find_map(|have| have.strip_prefix(&line))
        .unwrap_or_else(|| panic!("no {line} in the page"))
        .to_string()
}

/// The failures of the servers of the group `main` since the last reading of the file, from `/metrics`.
fn failures(port: u16) -> String {
    let line = "tukuyomi_upstream_failures_total{group=\"main\"} ";
    page(port, "/metrics")
        .1
        .lines()
        .find_map(|have| have.strip_prefix(line))
        .unwrap_or_else(|| panic!("no {line} in the page"))
        .to_string()
}

/// Waits until `reloads` says `count`. A refusal by the thread that reads the file is counted when the main loop has
/// its answer, which is just after the line that says why.
fn wait_reloads(port: u16, result: &str, count: &str) {
    for _ in 0..200 {
        if reloads(port, result) == count {
            return;
        }
        thread::sleep(50 * MS);
    }
    assert_eq!(reloads(port, result), count);
}

/// The process has not ended.
fn alive(proxy: &Proxy) -> bool {
    matches!(proxy.exit.try_recv(), Err(TryRecvError::Empty))
}

/// A proxy with the status listener, and the port of that listener.
fn start(test: &str, knobs: Knobs) -> (Proxy, u16) {
    let status = free_port();
    let proxy = Proxy::start_with(test, knobs, |root| {
        add_object(
            root,
            "status",
            json!({ "listen": format!("127.0.0.1:{status}") }),
        );
    });
    (proxy, status)
}

/// Adds a plain listener at `port` to the listeners of the configuration.
fn add_plain(config: &mut Value, port: u16) {
    config["proxy"]["listeners"]
        .as_array_mut()
        .expect("the listeners")
        .push(json!({ "address": format!("127.0.0.1:{port}") }));
}

/// A proxy with the status listener and a second plain listener, and the ports of the two.
fn start_two(test: &str, knobs: Knobs) -> (Proxy, u16, u16) {
    let (status, second) = (free_port(), free_port());
    let proxy = Proxy::start_with(test, knobs, |root| {
        add_object(
            root,
            "status",
            json!({ "listen": format!("127.0.0.1:{status}") }),
        );
        rewrite(root, |config| add_plain(config, second));
    });
    (proxy, status, second)
}

#[test]
#[ignore = "needs a built inspector"]
fn sighup_replaces_the_configuration_for_the_connections_that_begin_and_closes_the_one_that_waits()
{
    let (proxy, status) = start("reload_replace", kept());
    // A connection that has had its answer from the first upstream and waits for the next request.
    let mut waiting = connect(proxy.port);
    waiting.write_all(&get("/one")).expect("send a request");
    assert_eq!(read_response(&mut waiting).status(), 200);
    assert_eq!(proxy.upstream.requests().len(), 1);

    let other = proxy.others[0].addr();
    rewrite(proxy.root(), |config| point_at(config, other));
    let file = fs::read(proxy.root().join("config.json")).expect("read the configuration");
    proxy.signal("HUP");
    let digest = hex(&sha256(&file));
    proxy.records.wait_lines("the replacement", 1, |l| {
        l == format!("reload: configuration replaced {digest}")
    });
    let lines = proxy.records.lines();
    for line in ["reload: SIGHUP", "reload: configuration accepted"] {
        assert!(lines.iter().any(|l| l == line), "{line} in {lines:#?}");
    }

    // The process goes on and says it is ready.
    assert!(alive(&proxy));
    assert_eq!(page(status, "/readyz"), (200, "ready".to_string()));
    // The connection that waited is closed, long before its wait for the next request would end.
    let closing = Instant::now();
    assert!(read_to_close(&mut waiting).is_empty());
    assert!(closing.elapsed() < 30 * SEC);
    // A new connection reaches the new target.
    let mut fresh = connect(proxy.port);
    fresh.write_all(&get("/two")).expect("send a request");
    let answer = read_response(&mut fresh);
    assert_eq!(answer.status(), 200);
    assert_eq!(answer.body, UPSTREAM_BODY.as_bytes());
    assert_eq!(proxy.upstream.requests().len(), 1);
    assert_eq!(proxy.others[0].requests().len(), 1);
    assert_eq!(reloads(status, "replaced"), "1");
    assert_eq!(reloads(status, "refused"), "0");
    drop(fresh);
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_file_that_is_not_valid_is_refused_and_the_old_configuration_goes_on() {
    let (proxy, status) = start("reload_broken", kept());
    fs::write(proxy.root().join("config.json"), b"{\"proxy\": ").expect("write the configuration");
    proxy.signal("HUP");
    proxy.records.wait_lines("the refusal", 1, |l| {
        l == "reload: configuration refused: configuration is not valid JSON"
    });

    assert!(alive(&proxy));
    wait_reloads(status, "refused", "1");
    assert_eq!(reloads(status, "replaced"), "0");
    // The old target answers, and the connection stays open for a second request.
    let mut sock = connect(proxy.port);
    sock.write_all(&get("/still")).expect("send a request");
    assert_eq!(read_response(&mut sock).status(), 200);
    sock.write_all(&get("/again")).expect("send a request");
    assert_eq!(read_response(&mut sock).status(), 200);
    assert_eq!(proxy.upstream.requests().len(), 2);
    assert!(proxy.others[0].requests().is_empty());
    drop(sock);
    proxy.finish(2);
}

#[test]
#[ignore = "needs a built inspector"]
fn sighup_turns_the_x_waf_fields_on_and_off_for_the_connections_that_begin() {
    let proxy = Proxy::start_with("reload_waf_fields", Knobs::quick(), |root| {
        import_detail_rules(root, false);
    });
    // The upstream writes the two fields of its own to every answer, which the proxy never passes on.
    proxy.upstream.answer_with_waf_fields();
    let pass_probe = || exchange(proxy.port, &get("/pass-probe")).message();
    // The key is left out: a request that a rule matched and that is let through has none of the two fields.
    let answer = pass_probe();
    assert_eq!(answer.status(), 200);
    assert_no_waf_fields(&answer);
    // The file is written with the key on and read again: the next connection has them, with the number of the rule;
    // then off and read again: it has none.
    for on in [true, false] {
        rewrite(proxy.root(), |config| {
            config["expose_waf_debug_headers"] = json!(on);
        });
        let file = fs::read(proxy.root().join("config.json")).expect("read the configuration");
        proxy.signal("HUP");
        let digest = hex(&sha256(&file));
        proxy.records.wait_lines("the replacement", 1, |l| {
            l == format!("reload: configuration replaced {digest}")
        });
        let answer = pass_probe();
        assert_eq!(answer.status(), 200);
        if on {
            assert_eq!(answer.values("x-waf-hit"), ["1"]);
            assert_eq!(answer.values("x-waf-ruleids"), ["9305"]);
        } else {
            assert_no_waf_fields(&answer);
        }
    }
    proxy.finish(3);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_file_with_another_value_that_cannot_change_is_refused_by_its_key_and_the_old_target_answers() {
    let (proxy, status) = start("reload_fixed", kept());
    let other = proxy.others[0].addr();
    // The file names the second upstream, but also another number of connections.
    rewrite(proxy.root(), |config| {
        point_at(config, other);
        config["proxy"]["max_conns"] = json!(65);
    });
    proxy.signal("HUP");
    proxy.records.wait_lines("the refusal", 1, |l| {
        l == "reload: configuration refused: proxy.max_conns cannot change while running"
    });

    assert!(alive(&proxy));
    assert_eq!(reloads(status, "refused"), "1");
    assert_eq!(reloads(status, "replaced"), "0");
    let mut sock = connect(proxy.port);
    sock.write_all(&get("/still")).expect("send a request");
    assert_eq!(read_response(&mut sock).status(), 200);
    assert_eq!(proxy.upstream.requests().len(), 1);
    assert!(proxy.others[0].requests().is_empty());
    drop(sock);
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_server_that_is_left_out_stays_left_out_when_the_file_is_read_again_until_its_fail_timeout_changes()
 {
    let knobs = Knobs {
        upstreams: 2,
        forward: two_servers,
        ..Knobs::quick()
    };
    let (mut proxy, status) = start("reload_left_out", knobs);
    // The first server of the group refuses connections: the first request finds it, leaves it out and goes on to the
    // other, and so does each request after that.
    proxy.others[0].stop();
    for path in ["/one", "/two"] {
        assert_eq!(exchange(proxy.port, &get(path)).status(), 200, "{path}");
    }
    assert_eq!(failures(status), "1");

    // The file is read again as it is. A group that began now would try the first server first, so a request that
    // finds no failure shows that the server is still left out.
    let file = fs::read(proxy.root().join("config.json")).expect("read the configuration");
    proxy.signal("HUP");
    let digest = hex(&sha256(&file));
    proxy.records.wait_lines("the replacement", 1, |l| {
        l == format!("reload: configuration replaced {digest}")
    });
    for path in ["/three", "/four"] {
        assert_eq!(exchange(proxy.port, &get(path)).status(), 200, "{path}");
    }
    assert_eq!(failures(status), "0");
    let lines = proxy.records.lines();
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with("reload: upstream main:")),
        "{lines:#?}"
    );

    // Another fail timeout for that server: it counts from nothing, a line says so, and it is tried again.
    rewrite(proxy.root(), |config| {
        config["forward"]["upstreams"]["main"]["servers"][0]["fail_timeout_ms"] = json!(60_000);
    });
    let file = fs::read(proxy.root().join("config.json")).expect("read the configuration");
    proxy.signal("HUP");
    let digest = hex(&sha256(&file));
    proxy.records.wait_lines("the second replacement", 1, |l| {
        l == format!("reload: configuration replaced {digest}")
    });
    let lines = proxy.records.lines();
    let anew = "reload: upstream main: failure counts started anew, servers 1";
    assert!(lines.iter().any(|l| l == anew), "{lines:#?}");
    assert_eq!(exchange(proxy.port, &get("/five")).status(), 200);
    assert_eq!(failures(status), "1");
    proxy.finish(5);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_request_under_way_is_answered_by_the_old_target_and_then_the_connection_is_closed() {
    let knobs = Knobs {
        upstreams: 2,
        keepalive_timeout_ms: 60_000,
        ..Knobs::slow()
    };
    let (proxy, status) = start("reload_busy", knobs);
    // The request is being inspected, which takes seconds; the route is looked up after that.
    let mut sock = proxy.start_slow(&post_form("/submit", &padded_form("ok", MAX_BODY)));
    let other = proxy.others[0].addr();
    rewrite(proxy.root(), |config| point_at(config, other));
    proxy.signal("HUP");
    proxy.records.wait_lines("the replacement", 1, |l| {
        l.starts_with("reload: configuration replaced ")
    });
    assert_eq!(reloads(status, "replaced"), "1");

    let answer = read_response(&mut sock);
    assert_eq!(answer.status(), 200, "answer: {:?}", answer.start);
    assert_eq!(answer.body, UPSTREAM_BODY.as_bytes());
    assert_eq!(answer.values("connection"), ["close"]);
    assert!(read_to_close(&mut sock).is_empty());
    assert_eq!(proxy.upstream.requests().len(), 1);
    assert!(proxy.others[0].requests().is_empty());
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn an_h2_connection_gets_a_goaway_at_sighup_and_a_stream_that_is_open_still_gets_its_answer() {
    let mut pki = Pki::new("reload_h2");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let port = free_port();
    let knobs = Knobs {
        upstreams: 2,
        keepalive_timeout_ms: 60_000,
        ..Knobs::slow()
    };
    let proxy = Proxy::start_with("reload_h2", knobs, |root| add_listener(root, port, &files));
    let mut client = Client::connect(&pki, port);
    let other = proxy.others[0].addr();
    rewrite(proxy.root(), |config| point_at(config, other));

    let request = Request::post("https://www.a.example/submit")
        .header("content-type", URLENCODED)
        .body(Full::new(Bytes::from(padded_form("ok", MAX_BODY))))
        .unwrap();
    let inspector = proxy.inspector();
    let Client { runtime, send } = &mut client;
    let (status, body) = runtime.block_on(async {
        // The stream is open once the inspector has read the first frame of its body.
        let base = read_chars(inspector).expect("read the inspector's counter");
        let stream = tokio::spawn({
            let mut send = send.clone();
            async move {
                send.ready().await.expect("the connection takes a request");
                let response = send.send_request(request).await.expect("a response");
                let status = response.status().as_u16();
                let body = response.into_body().collect().await.expect("the body");
                (status, body.to_bytes().to_vec())
            }
        });
        timeout(MARGIN, async {
            while read_chars(inspector).is_none_or(|now| now < base + FRAME) {
                sleep(5 * MS).await;
            }
        })
        .await
        .expect("the inspector to read the body");
        proxy.signal("HUP");
        proxy.records.wait_lines("the replacement", 1, |l| {
            l.starts_with("reload: configuration replaced ")
        });
        // The connection takes no new stream from now on.
        timeout(MARGIN, async {
            while send.ready().await.is_ok() {
                sleep(20 * MS).await;
            }
        })
        .await
        .expect("the GOAWAY");
        stream.await.expect("the stream was not cut")
    });
    assert_eq!((status, body.as_slice()), (200, UPSTREAM_BODY.as_bytes()));
    assert_eq!(proxy.upstream.requests().len(), 1);
    assert!(proxy.others[0].requests().is_empty());

    // A new connection takes the new configuration.
    let mut fresh = Client::connect(&pki, port);
    assert_eq!(fresh.get_fields("/two").0, 200);
    assert_eq!(proxy.others[0].requests().len(), 1);
    drop(fresh);
    drop(client);
    assert!(alive(&proxy));
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_listener_that_is_added_answers_and_the_one_before_it_goes_on_answering() {
    let (proxy, status) = start("reload_add_listener", Knobs::quick());
    let added = free_port();
    rewrite(proxy.root(), |config| add_plain(config, added));
    proxy.signal("HUP");
    proxy.records.wait_lines("the replacement", 1, |l| {
        l.starts_with("reload: configuration replaced ")
    });

    assert_eq!(exchange(added, &get("/added")).status(), 200);
    assert_eq!(exchange(proxy.port, &get("/before")).status(), 200);
    assert_eq!(proxy.upstream.requests().len(), 2);
    assert_eq!(reloads(status, "replaced"), "1");
    assert_eq!(reloads(status, "refused"), "0");
    proxy.finish(2);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_listener_that_is_removed_turns_new_connections_away_and_answers_the_request_begun_on_it() {
    let (proxy, status, second) = start_two("reload_remove_listener", Knobs::slow());
    // The request is being inspected, which takes seconds, on the first listener, which the file leaves out.
    let mut sock = proxy.start_slow(&post_form("/submit", &padded_form("ok", MAX_BODY)));
    rewrite(proxy.root(), |config| {
        config["proxy"]["listeners"] = json!([{ "address": format!("127.0.0.1:{second}") }]);
    });
    proxy.signal("HUP");
    proxy.records.wait_lines("the replacement", 1, |l| {
        l.starts_with("reload: configuration replaced ")
    });
    assert_eq!(reloads(status, "replaced"), "1");

    // The address that is gone turns new connections away, and the one that stays answers, now as the first.
    assert_turned_away(proxy.port);
    assert_eq!(exchange(second, &get("/still")).status(), 200);
    // The request that began before gets its answer on its connection, which is closed after it.
    let answer = read_response(&mut sock);
    assert_eq!(answer.status(), 200, "answer: {:?}", answer.start);
    assert_eq!(answer.body, UPSTREAM_BODY.as_bytes());
    assert!(read_to_close(&mut sock).is_empty());
    proxy.finish(2);
}

#[test]
#[ignore = "needs a built inspector"]
fn an_address_that_cannot_be_bound_refuses_the_whole_file_and_nothing_is_replaced() {
    let knobs = Knobs {
        upstreams: 2,
        ..Knobs::quick()
    };
    let (proxy, status, second) = start_two("reload_unbindable", knobs);
    // Something else holds the last address of the file; the address before it can be bound.
    let held = TcpListener::bind("127.0.0.1:0").expect("bind the address to hold");
    let held_port = held.local_addr().expect("the held address").port();
    let (free, other) = (free_port(), proxy.others[0].addr());
    rewrite(proxy.root(), |config| {
        point_at(config, other);
        add_plain(config, free);
        add_plain(config, held_port);
    });
    proxy.signal("HUP");
    proxy.records.wait_lines("the refusal", 1, |l| {
        l == "reload: configuration refused: listener 4 cannot be bound"
    });

    assert!(alive(&proxy));
    assert_eq!(reloads(status, "refused"), "1");
    assert_eq!(reloads(status, "replaced"), "0");
    // The address that was bound before the one that failed is closed again.
    TcpListener::bind(("127.0.0.1", free)).expect("the address is free again");
    // The addresses of the file that runs answer, and the old target serves.
    assert_eq!(exchange(proxy.port, &get("/first")).status(), 200);
    assert_eq!(exchange(second, &get("/second")).status(), 200);
    assert_eq!(proxy.upstream.requests().len(), 2);
    assert!(proxy.others[0].requests().is_empty());
    drop(held);
    proxy.finish(2);
}

#[test]
#[ignore = "needs a built inspector"]
fn listeners_in_another_order_answer_each_as_its_own_plain_or_tls_listener() {
    let mut pki = Pki::new("reload_swap_listeners");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let (tls, status) = (free_port(), free_port());
    let proxy = Proxy::start_with("reload_swap_listeners", Knobs::quick(), |root| {
        add_object(
            root,
            "status",
            json!({ "listen": format!("127.0.0.1:{status}") }),
        );
        add_listener(root, tls, &files);
    });
    // The plain listener is the first of the file and the one that ends TLS the second; the file turns them round.
    rewrite(proxy.root(), |config| {
        config["proxy"]["listeners"]
            .as_array_mut()
            .expect("the listeners")
            .reverse();
    });
    proxy.signal("HUP");
    proxy.records.wait_lines("the replacement", 1, |l| {
        l.starts_with("reload: configuration replaced ")
    });

    assert_eq!(exchange(proxy.port, &get("/plain")).status(), 200);
    let mut client = Client::connect(&pki, tls);
    assert_eq!(client.get_fields("/tls").0, 200);
    drop(client);
    assert_eq!(reloads(status, "replaced"), "1");
    assert_eq!(reloads(status, "refused"), "0");
    proxy.finish(2);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_file_that_names_an_engine_that_does_not_run_is_refused_until_sigusr1_starts_the_engine() {
    let status = free_port();
    let mut other = String::new();
    let proxy = Proxy::start_with("reload_engine", Knobs::quick(), |root| {
        add_object(
            root,
            "status",
            json!({ "listen": format!("127.0.0.1:{status}") }),
        );
        name_modsecurity_inspector(root);
        other = add_generation(root);
    });
    let root = proxy.root().to_path_buf();
    // The store chooses the generation of ModSecurity, but no inspector of that engine runs yet.
    let chosen = rules(&root, "activate", &[OsStr::new(&other)]);
    assert_eq!(chosen.code, Some(0), "{}", chosen.err);
    rewrite(&root, |config| {
        config["forward"]["upstreams"]["main"]["engine"] = json!("modsecurity");
    });
    proxy.signal("HUP");
    proxy.records.wait_lines("the refusal", 1, |l| {
        l == "reload: configuration refused: the engine of an upstream is not ready (upstream main)"
    });
    assert!(alive(&proxy));
    wait_reloads(status, "refused", "1");
    assert_eq!(reloads(status, "replaced"), "0");
    // The request is still inspected by the engine it had.
    assert_empty_answer(&exchange(proxy.port, &get("/block-probe/x")), 403);
    proxy.records.conn("the record of Coraza", |l| {
        blocked_by(l, 9201) && l["engine"] == "coraza"
    });

    // SIGUSR1 starts the inspector of the engine whose generation is chosen, and then the file is read.
    proxy.signal("USR1");
    let switched = format!("reload: generation {other} is ready, switched");
    proxy
        .records
        .wait_lines("the start of the engine", 1, |l| l == switched.as_str());
    proxy.signal("HUP");
    wait_reloads(status, "replaced", "1");
    assert_eq!(reloads(status, "refused"), "1");
    assert_empty_answer(&exchange(proxy.port, &get("/block-probe/x")), 403);
    proxy.records.conn("the record of ModSecurity", |l| {
        blocked_by(l, 9201) && l["engine"] == "modsecurity"
    });
    proxy.finish(0);
}

/// One group of two servers, the first upstream and the second, with `sticky`.
fn sticky_servers(addresses: &[SocketAddr]) -> Value {
    json!({
        "resolve_timeout_ms": RESOLVE_TIMEOUT_MS,
        "upstreams": {"main": {
            "servers": [server(addresses[0]), server(addresses[1])],
            "sticky": {},
        }},
        "routes": [],
        "default_upstream": "main",
    })
}

/// A GET of `path` with this `Cookie` line.
fn get_with(port: u16, path: &str, cookie: &str) -> Reply {
    let request = format!("GET {path} HTTP/1.1\r\nHost: example.test\r\nCookie: {cookie}\r\n\r\n");
    exchange(port, request.as_bytes())
}

#[test]
#[ignore = "needs a built inspector"]
fn a_cookie_of_a_group_with_sticky_names_its_server_also_after_the_file_is_read_again() {
    let knobs = Knobs {
        upstreams: 2,
        forward: sticky_servers,
        ..Knobs::quick()
    };
    let (proxy, _) = start("reload_sticky", knobs);
    let counts = |proxy: &Proxy| {
        (
            proxy.upstream.requests().len(),
            proxy.others[0].requests().len(),
        )
    };
    // The servers take turns: the first request goes to the first upstream and the second to the other, which sets the
    // cookie that names the other.
    let (first, second) = (
        exchange(proxy.port, &get("/one")),
        exchange(proxy.port, &get("/two")),
    );
    assert_eq!((first.status(), second.status()), (200, 200));
    assert_eq!(counts(&proxy), (1, 1));
    let sets = second.message().values("set-cookie").len();
    assert_eq!(sets, 1, "answer: {:?}", second.text());
    let line = second.message().values("set-cookie")[0].to_owned();
    assert!(line.starts_with("tky_lb_main=v1."), "{line}");
    let cookie = line.split(';').next().unwrap().to_owned();
    // The cookie is followed, and nothing new is set while it has its time.
    for path in ["/a", "/b", "/c"] {
        let reply = get_with(proxy.port, path, &cookie);
        assert_eq!(reply.status(), 200, "{path}");
        assert!(reply.message().values("set-cookie").is_empty(), "{path}");
    }
    assert_eq!(counts(&proxy), (1, 4));

    // The file is read again. The group begins its turns again, which go to the first upstream first, so a cookie that
    // was no longer good would go there; this one is, because the key is the one of the start of the process.
    let file = fs::read(proxy.root().join("config.json")).expect("read the configuration");
    proxy.signal("HUP");
    let digest = hex(&sha256(&file));
    proxy.records.wait_lines("the replacement", 1, |l| {
        l == format!("reload: configuration replaced {digest}")
    });
    let reply = get_with(proxy.port, "/after", &cookie);
    assert_eq!(reply.status(), 200);
    assert!(reply.message().values("set-cookie").is_empty());
    assert_eq!(counts(&proxy), (1, 5));
    // A cookie that was changed is no cookie: the request goes by turn and the answer sets a cookie.
    let swapped = if cookie.ends_with('A') { 'B' } else { 'A' };
    let changed = format!("{}{swapped}", &cookie[..cookie.len() - 1]);
    let reply = get_with(proxy.port, "/changed", &changed);
    assert_eq!(reply.status(), 200);
    assert_eq!(reply.message().values("set-cookie").len(), 1);
    assert_eq!(counts(&proxy), (2, 5));
    proxy.finish(2);
}
