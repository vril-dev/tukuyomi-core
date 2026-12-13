//! The list of the reputation store in a real process: `reputation import`, the start and `config check` with a store,
//! a request of a client that the list turns away on the listeners that forward and on the one that redirects to
//! https, the list that replaces the one in use while the proxy runs, and `reputation fetch`.
//!
//! The URL of the fetch is at `https://localhost/...`. The name leads to the loopback address of the host, which the
//! command does not send to, so every fetch of these tests ends with the kind `address` before any connection is made:
//! what they see is the exit code, that the choice is as it was, and that no word of the URL is said. (A fetch that
//! reaches a server is tried in the unit tests of `run::delivery::https`, which is given the address of a server of its
//! own, and the whole way, from the command to a server on a public address, in a network namespace of the host that
//! is made for it.)
//!
//! The clients are not on the loopback address (the addresses that are not reachable from the Internet are never
//! turned away): the test is a trusted proxy, and the client of a request is the address that its `X-Forwarded-For`
//! names. The store is a directory of its own next to the test root, for the root is the directory of the kernel and
//! the store may not be in it. The lists are written here, in the forms that the public lists have, and are not taken
//! from any real list.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::json;
use tukuyomi_proxy::rules::bundle::{hex, sha256};

use crate::config_check::config_check;
use crate::http3::Client;
use crate::keepalive::read_response;
use crate::quic::{NAME, add_listener as add_quic_listener};
use crate::support::*;
use crate::tls::{Pki, over_tls};

/// A list in the form of the file that a public list gives: a header of comments, a line with a network and a comment
/// after it, one that has the network alone, and one that is partly in an address range that is not reachable from the
/// Internet (`203.0.112.0/23` holds `203.0.113.0/24`, which is reserved for documents).
const LIST: &str =
    "; a list of networks\n; 2026/12/12\n20.0.0.0/8 ; SBL1\n203.0.112.0/23 ; SBL2\n10.0.0.0/8\n";
/// A list with another network.
const OTHER: &str = "21.0.0.0/8\n";

/// A directory of the store, made 0700 next to the test roots and removed with what it holds when dropped.
struct StoreDir(PathBuf);

impl StoreDir {
    fn new(test: &str) -> StoreDir {
        let tmp = std::env::var("TUKUYOMI_TEST_TMP").expect(
            "TUKUYOMI_TEST_TMP is set: this real-process test needs it and is never skipped",
        );
        let dir = PathBuf::from(tmp).join(format!("{test}-rep-{}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&dir)
            .expect("make the store");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("set the mode");
        StoreDir(dir)
    }

    /// Adds to the configuration in `root` the store, `reputation` on for every host but `off.test`, and the status
    /// listener at `status`.
    fn add_to(&self, root: &Path, status: u16) {
        add_object(
            root,
            "status",
            json!({ "listen": format!("127.0.0.1:{status}") }),
        );
        self.add_without_status(root);
    }

    /// Adds the store, which the main file has with `managed` as well.
    fn add_store(&self, root: &Path) {
        add_object(
            root,
            "reputation_store",
            json!({"dir": self.0, "exempt_cidrs": ["20.9.0.0/16"]}),
        );
    }

    fn add_without_status(&self, root: &Path) {
        self.add_store(root);
        add_object(root, "reputation", json!(true));
        add_object(
            root,
            "host_policies",
            json!([{"name": "off", "hosts": ["off.test"], "reputation": false}]),
        );
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for StoreDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// What a command wrote and how it ended.
struct Done {
    code: Option<i32>,
    out: String,
    err: String,
}

/// `reputation import` of `text` into the store of the configuration at `config`, with the list written to a file next
/// to it.
fn import(config: &Path, text: &str) -> Done {
    let list = config.with_file_name("list.txt");
    fs::write(&list, text).expect("write the list");
    let output = Command::new(env!("CARGO_BIN_EXE_tukuyomi-proxy"))
        .args(["reputation", "import"])
        .arg(config)
        .arg(&list)
        .stdin(Stdio::null())
        .output()
        .expect("run the command");
    fs::remove_file(&list).expect("remove the list");
    Done {
        code: output.status.code(),
        out: String::from_utf8_lossy(&output.stdout).into_owned(),
        err: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// The SHA-256 of `text`, as the store names the list.
fn name_of(text: &str) -> String {
    hex(&sha256(text.as_bytes()))
}

/// `text` is put in, and the command says so with the name of the list.
fn put_in(config: &Path, text: &str) {
    let done = import(config, text);
    assert_eq!(done.code, Some(0), "{}", done.err);
    assert!(
        done.out.starts_with(&format!("{} ", name_of(text))),
        "{}",
        done.out
    );
}

fn via(host: &str, client: &str) -> Vec<u8> {
    format!("GET /ok HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-For: {client}\r\n\r\n").into_bytes()
}

fn from(client: &str) -> Vec<u8> {
    via("example.test", client)
}

fn knobs() -> Knobs {
    Knobs {
        trusted_proxies: vec!["127.0.0.0/8".to_owned()],
        ..Knobs::quick()
    }
}

fn config_of(proxy: &Proxy) -> PathBuf {
    proxy.root().join("config.json")
}

/// The proxy has put the list `text` in use.
fn wait_in_use(proxy: &Proxy, text: &str) {
    let line = format!("reputation: list {}", name_of(text));
    proxy
        .records
        .wait_lines("the list to be in use", 1, |l| l == line);
}

fn metrics(port: u16) -> String {
    let reply = exchange(port, &get("/metrics"));
    assert_eq!(reply.status(), 200, "answer: {:?}", reply.text());
    String::from_utf8(reply.message().body).expect("the page is text")
}

fn assert_line(page: &str, line: &str) {
    assert!(page.lines().any(|have| have == line), "{line} in {page}");
}

/// The answer is the upstream's.
fn assert_forwarded(reply: &Reply) {
    assert_eq!(reply.status(), 200, "answer: {:?}", reply.text());
    assert!(reply.message().body.starts_with(UPSTREAM_BODY.as_bytes()));
}

/// The answer is the 403 of the list: empty, and with none of the fields of the rules.
fn assert_turned_away_by_the_list(reply: &Reply) {
    assert_empty_answer(reply, 403);
    let message = reply.message();
    assert!(message.values("x-waf-hit").is_empty());
    assert!(message.values("x-waf-ruleids").is_empty());
    assert_eq!(message.values("x-request-id").len(), 1);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_client_in_the_chosen_list_gets_an_empty_403_and_the_exceptions_and_the_hosts_that_have_it_off_are_let_through()
 {
    let store = StoreDir::new("reputation_list");
    let status = free_port();
    let proxy = Proxy::start_with("reputation_list", knobs(), |root| {
        store.add_to(root, status)
    });
    // Started with no list chosen: a line, and nobody is turned away.
    proxy.records.wait_lines("the line of the store", 1, |l| {
        l == "start: reputation list is not chosen yet"
    });
    assert_forwarded(&exchange(proxy.port, &from("20.1.2.3")));
    assert_line(&metrics(status), "tukuyomi_reputation_loaded 0");

    // The list is put in with the command, and the proxy follows the choice with no signal.
    put_in(&config_of(&proxy), LIST);
    wait_in_use(&proxy, LIST);
    let refused = exchange(proxy.port, &from("20.1.2.3"));
    assert_turned_away_by_the_list(&refused);
    proxy.records.conn("the 403 of the list", |l| {
        is_answer(l, "rejected", 403, "denied by reputation") && l["client"] == "20.1.2.3"
    });
    // A network of the list that is partly an address range that is not reachable is turned away where it is
    // reachable, and not where it is not.
    assert_turned_away_by_the_list(&exchange(proxy.port, &from("203.0.112.5")));
    // Not turned away: an exception, a host that has `reputation` off, an address that is not reachable from the
    // Internet though the list has it, and a client that the list does not have.
    for (host, client) in [
        ("example.test", "20.9.0.1"),
        ("off.test", "20.1.2.3"),
        ("example.test", "203.0.113.5"),
        ("example.test", "10.1.1.1"),
        ("example.test", "21.1.1.1"),
    ] {
        assert_forwarded(&exchange(proxy.port, &via(host, client)));
    }

    let page = metrics(status);
    assert_line(
        &page,
        "tukuyomi_policy_refusals_total{policy=\"reputation\"} 2",
    );
    assert_line(&page, "tukuyomi_policy_refusals_total{policy=\"access\"} 0");
    assert_line(&page, "tukuyomi_reputation_loaded 1");
    assert_line(&page, "tukuyomi_reputation_stale 0");
    assert_line(&page, "tukuyomi_reputation_reload_errors_total 0");
    assert!(
        page.contains("\ntukuyomi_reputation_age_seconds "),
        "{page}"
    );
    // The one that was forwarded with no list, and the five above.
    proxy.finish(6);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_list_that_replaces_the_one_in_use_is_seen_by_the_next_request_of_a_kept_connection_and_a_lost_choice_takes_nothing_away()
 {
    let store = StoreDir::new("reputation_swap");
    let status = free_port();
    let knobs = Knobs {
        keepalive_timeout_ms: 60_000,
        ..knobs()
    };
    let proxy = Proxy::start_with("reputation_swap", knobs, |root| {
        store.add_to(root, status);
        put_in(&root.join("config.json"), "20.0.0.0/8\n");
    });
    // The start read the list that was chosen.
    proxy.records.wait_lines("the line of the list", 1, |l| {
        l == format!("start: reputation list {}", name_of("20.0.0.0/8\n"))
    });
    let mut kept = connect(proxy.port);
    kept.write_all(&from("21.1.1.1")).expect("send the request");
    let answer = read_response(&mut kept);
    assert_eq!(answer.status(), 200);

    // Another list is put in: the next request of the connection that is kept is asked about it.
    put_in(&config_of(&proxy), OTHER);
    wait_in_use(&proxy, OTHER);
    kept.write_all(&from("21.1.1.1")).expect("send the request");
    let answer = read_response(&mut kept);
    assert_eq!(answer.status(), 403);
    assert_eq!(answer.values("content-length"), ["0"]);
    drop(kept);
    let mut fresh = connect(proxy.port);
    fresh
        .write_all(&from("20.1.2.3"))
        .expect("send the request");
    assert_eq!(read_response(&mut fresh).status(), 200);
    drop(fresh);

    // The record of the choice is lost: the failure is counted and told once, and the list goes on being used.
    fs::remove_file(store.path("current")).expect("remove the record");
    proxy.records.wait_lines("the failure", 1, |l| {
        l == "reputation: the reputation store has a list and no record of the one that was chosen"
    });
    let mut kept = connect(proxy.port);
    kept.write_all(&from("21.1.1.1")).expect("send the request");
    assert_eq!(read_response(&mut kept).status(), 403);
    drop(kept);
    assert_line(
        &metrics(status),
        "tukuyomi_reputation_reload_errors_total 1",
    );
    assert_line(&metrics(status), "tukuyomi_reputation_loaded 1");
    // The same list put in again mends it.
    put_in(&config_of(&proxy), OTHER);
    proxy
        .records
        .wait_lines("the store to be read again", 1, |l| {
            l == "reputation: the store is read again"
        });
    proxy.finish(2);
}

#[test]
#[ignore = "needs a built inspector"]
fn config_check_takes_a_store_with_no_list_and_refuses_a_broken_choice_and_a_missing_store() {
    let store = StoreDir::new("reputation_check");
    let idle = Idle::new("reputation_check", &Knobs::quick(), |root| {
        store.add_without_status(root);
    });
    let config = idle.root().join("config.json");
    // Nothing chosen: accepted, with a line.
    let ran = config_check(&idle);
    assert_eq!(ran.code, Some(0), "{}", ran.err);
    assert_eq!(ran.out, "accepted\n");
    assert!(
        ran.err
            .contains("config check: reputation list is not chosen yet\n"),
        "{}",
        ran.err
    );
    // A list is chosen and read whole.
    put_in(&config, LIST);
    let ran = config_check(&idle);
    assert_eq!(ran.code, Some(0), "{}", ran.err);
    assert!(
        ran.err.contains(&format!(
            "config check: reputation list {}\n",
            name_of(LIST)
        )),
        "{}",
        ran.err
    );
    // The chosen list is not the one that its name says: refused with 1, and no other list is taken in its place.
    let list = store.path(&format!("{}.list", name_of(LIST)));
    fs::write(&list, "21.0.0.0/8\n").expect("damage the list");
    let ran = config_check(&idle);
    assert_eq!(ran.code, Some(1), "{}", ran.err);
    assert!(
        ran.err.ends_with(
            "config check: reputation store refused: the chosen reputation list differs from its record\n"
        ),
        "{}",
        ran.err
    );
    // Put in again by the command, it is mended; and a list that is not a list is refused and changes nothing.
    put_in(&config, LIST);
    assert_eq!(config_check(&idle).code, Some(0));
    let done = import(&config, "not a network\n");
    assert_eq!(done.code, Some(1), "{}", done.err);
    assert_eq!(config_check(&idle).code, Some(0));
    // A store that is not there is refused.
    fs::remove_dir_all(&store.0).expect("remove the store");
    let ran = config_check(&idle);
    assert_eq!(ran.code, Some(1), "{}", ran.err);
    assert!(
        ran.err.ends_with(
            "config check: reputation store refused: the reputation store cannot be read\n"
        ),
        "{}",
        ran.err
    );
}

#[test]
#[ignore = "needs a built inspector"]
fn reputation_that_is_on_without_a_store_is_refused_with_exit_code_2() {
    let idle = Idle::new("reputation_no_store", &Knobs::quick(), |root| {
        add_object(root, "reputation", json!(true));
    });
    let ran = config_check(&idle);
    assert_eq!(ran.code, Some(2), "{}", ran.err);
    assert_eq!(ran.out, "");
    assert_eq!(
        ran.err,
        "config check: configuration refused: reputation is enabled while reputation_store is left out\n"
    );
}

#[test]
#[ignore = "needs a built inspector"]
fn the_reputation_of_a_version_follows_the_version_and_the_store_stays_as_it_was_started() {
    let store = StoreDir::new("reputation_managed");
    let proxy = Proxy::start_with("reputation_managed", knobs(), |root| {
        store.add_store(root);
        manage(root, |_, document| {
            document["reputation"] = json!(true);
            document["host_policies"] =
                json!([{"name": "off", "hosts": ["off.test"], "reputation": false}]);
        });
        put_in(&root.join("config.json"), LIST);
    });
    // The version has it on for every host but `off.test`.
    assert_turned_away_by_the_list(&exchange(proxy.port, &from("20.1.2.3")));
    assert_forwarded(&exchange(proxy.port, &via("off.test", "20.1.2.3")));

    // Another version has it written `false` at the top and on for one host: a host that the first version turned
    // away is let through and the other way round, with the same list and the same store, and nothing of them read
    // again.
    let root = proxy.root().to_path_buf();
    let mut second: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(root.join(DOCUMENT)).unwrap()).unwrap();
    second["reputation"] = json!(false);
    second["host_policies"] = json!([{"name": "on", "hosts": ["on.test"], "reputation": true}]);
    let name = import_and_activate(&root, &second);
    let digest = hex(&sha256(&fs::read(root.join("config.json")).unwrap()));
    proxy.signal("HUP");
    let line = format!("reload: configuration replaced {digest} managed {name}");
    proxy
        .records
        .wait_lines("the second version", 1, |l| l == line);
    assert_forwarded(&exchange(proxy.port, &from("20.1.2.3")));
    assert_turned_away_by_the_list(&exchange(proxy.port, &via("on.test", "20.1.2.3")));

    // The store cannot change while the proxy runs: a file that changes it is refused, and the proxy goes on.
    crate::reload::rewrite(&root, |config| {
        config["reputation_store"]["exempt_cidrs"] = json!([]);
    });
    proxy.signal("HUP");
    proxy.records.wait_lines("the refusal", 1, |l| {
        l == "reload: configuration refused: reputation_store cannot change while running"
    });
    assert_turned_away_by_the_list(&exchange(proxy.port, &via("on.test", "20.1.2.3")));
    assert_forwarded(&exchange(proxy.port, &via("on.test", "20.9.0.1")));
    // As the tests of `managed` stop the proxy: the store of the versions and the document go once it is told to stop.
    let since = proxy.term();
    fs::remove_dir_all(root.join(MANAGED)).expect("remove the managed store");
    fs::remove_file(root.join(DOCUMENT)).expect("remove the document");
    let counts = proxy.finish_after_term(since, 3);
    assert_eq!(counts, [0, 0, 0], "the kernel held something at the stop");
}

/// A configuration with a listener that ends TLS and one that redirects to it, besides the plain one: the certificate
/// `files` is for `a.example` and `*.a.example`.
fn add_redirecting(root: &Path, tls: u16, redirect: u16, files: &(PathBuf, PathBuf)) {
    let (cert, key) = files;
    crate::reload::rewrite(root, |config| {
        let listeners = config["proxy"]["listeners"].as_array_mut().unwrap();
        listeners.push(json!({
            "address": format!("127.0.0.1:{tls}"),
            "tls": {
                "min_version": "1.2",
                "certificates": [{
                    "cert_file": cert,
                    "key_file": key,
                    "hosts": ["a.example", "*.a.example"],
                }],
            },
        }));
        listeners.push(json!({
            "address": format!("127.0.0.1:{redirect}"),
            "redirect": {"https_port": tls},
        }));
    });
}

#[test]
#[ignore = "needs a built inspector"]
fn the_listener_that_redirects_and_the_listener_that_ends_tls_turn_the_client_of_the_list_away_before_the_redirect_and_the_route()
 {
    let mut pki = Pki::new("reputation_tls");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let store = StoreDir::new("reputation_tls");
    let (tls, redirect) = (free_port(), free_port());
    let proxy = Proxy::start_with("reputation_tls", knobs(), |root| {
        store.add_without_status(root);
        add_redirecting(root, tls, redirect, &files);
        put_in(&root.join("config.json"), LIST);
    });
    let ask = |client: &str| {
        let request =
            format!("GET /p HTTP/1.1\r\nHost: www.a.example\r\nX-Forwarded-For: {client}\r\n\r\n");
        exchange(redirect, request.as_bytes())
    };
    // The client of the list gets the 403, and the client that the list does not have is redirected.
    assert_turned_away_by_the_list(&ask("20.1.2.3"));
    assert_eq!(ask("21.1.1.1").message().status(), 308);
    assert_eq!(ask("20.9.0.1").message().status(), 308);
    proxy.records.conn("the 403 of the list", |l| {
        is_answer(l, "rejected", 403, "denied by reputation") && l["client"] == "20.1.2.3"
    });
    // Over TLS the same client is turned away before the route, and another one is forwarded.
    let over = |client: &str| {
        let request =
            format!("GET /ok HTTP/1.1\r\nHost: www.a.example\r\nX-Forwarded-For: {client}\r\n\r\n");
        over_tls(&pki, tls, "www.a.example", &request).0
    };
    let refused = over("20.1.2.3");
    assert_eq!(refused.status(), 403);
    assert!(refused.body.is_empty());
    assert_eq!(over("21.1.1.1").status(), 200);

    // Another list is chosen: the listener that redirects takes it at once, as the other does.
    put_in(&config_of(&proxy), OTHER);
    wait_in_use(&proxy, OTHER);
    assert_eq!(ask("20.1.2.3").message().status(), 308);
    assert_turned_away_by_the_list(&ask("21.1.1.1"));
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_request_of_h3_from_a_client_of_the_list_gets_the_same_403_as_one_of_h1() {
    let mut pki = Pki::new("reputation_h3");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let store = StoreDir::new("reputation_h3");
    let (port, status) = (free_port(), free_port());
    let proxy = Proxy::start_with("reputation_h3", crate::quic::lasting(knobs()), |root| {
        add_quic_listener(root, port, &files, 8, status);
        store.add_without_status(root);
        put_in(&root.join("config.json"), LIST);
    });
    let client = Client::connect(&pki, port);
    let ask = |client_address: &str| {
        client.request(
            &[
                (":method", "GET"),
                (":scheme", "https"),
                (":authority", NAME),
                (":path", "/ok"),
                ("x-forwarded-for", client_address),
            ],
            b"",
        )
    };
    let refused = ask("20.1.2.3");
    assert_eq!(refused.status, 403);
    assert!(refused.body.is_empty());
    assert!(refused.values("x-waf-hit").is_empty());
    assert_eq!(ask("21.1.1.1").status, 200);
    proxy.records.conn("the 403 of the list", |l| {
        is_answer(l, "rejected", 403, "denied by reputation") && l["client"] == "20.1.2.3"
    });
    client.close();
    proxy.finish(1);
}

/// The URL of the fetches of these tests, with a word in its path that no line of the command may hold.
const FEED_URL: &str = "https://localhost/secret-path-of-the-list";

/// The files of the feed in the directory of an authority that the test made (a directory of its own next to the test
/// root): the file of the URL, of the mode 0600, and the file of authorities.
fn feed_files(pki: &Pki) -> (PathBuf, PathBuf) {
    let url_file = pki.path("feed.url");
    fs::write(&url_file, format!("{FEED_URL}\n")).expect("write the URL");
    fs::set_permissions(&url_file, fs::Permissions::from_mode(0o600)).expect("set the mode");
    (url_file, pki.path("ca.pem"))
}

/// `reputation fetch` on the configuration at `config`.
fn fetch(config: &Path) -> Done {
    let output = Command::new(env!("CARGO_BIN_EXE_tukuyomi-proxy"))
        .args(["reputation", "fetch"])
        .arg(config)
        .stdin(Stdio::null())
        .output()
        .expect("run the command");
    Done {
        code: output.status.code(),
        out: String::from_utf8_lossy(&output.stdout).into_owned(),
        err: String::from_utf8_lossy(&output.stderr).into_owned(),
    }
}

/// What the store holds: each file with its bytes and its time, in the order of the names.
fn held(store: &StoreDir) -> Vec<(String, Vec<u8>, std::time::SystemTime)> {
    let mut files: Vec<_> = fs::read_dir(&store.0)
        .expect("read the store")
        .map(|entry| {
            let entry = entry.expect("an entry");
            let path = entry.path();
            (
                entry.file_name().to_string_lossy().into_owned(),
                fs::read(&path).expect("read a file of the store"),
                fs::metadata(&path)
                    .and_then(|m| m.modified())
                    .expect("the time"),
            )
        })
        .collect();
    files.sort();
    files
}

/// The command says nothing of the URL: not the name, not the path.
fn assert_no_url(done: &Done) {
    for said in [&done.out, &done.err] {
        assert!(
            !said.contains("localhost") && !said.contains("secret-path"),
            "{said}"
        );
    }
}

#[test]
#[ignore = "needs a built inspector"]
fn a_fetch_to_an_address_that_is_not_sent_to_ends_with_1_changes_nothing_and_says_nothing_of_the_url()
 {
    let store = StoreDir::new("reputation_fetch");
    let pki = Pki::new("reputation_fetch");
    let (url_file, ca_file) = feed_files(&pki);
    let idle = Idle::new("reputation_fetch", &Knobs::quick(), |root| {
        add_object(
            root,
            "reputation_store",
            json!({"dir": store.0, "feed": {"url_file": url_file, "ca_file": ca_file}}),
        );
    });
    let config = idle.root().join("config.json");
    // Nothing is chosen: the command ends with the kind of the failure, and chooses nothing.
    let done = fetch(&config);
    assert_eq!(done.code, Some(1), "{}", done.err);
    assert_eq!(done.out, "");
    assert_eq!(done.err, "reputation fetch: the fetch failed: address\n");
    assert_no_url(&done);
    assert!(!store.path("current").exists());
    // A list is put in by hand; a fetch that fails changes nothing of the store, the bytes and the time included.
    put_in(&config, LIST);
    let chosen = held(&store);
    let done = fetch(&config);
    assert_eq!(done.code, Some(1), "{}", done.err);
    assert_eq!(done.out, "");
    assert_eq!(done.err, "reputation fetch: the fetch failed: address\n");
    assert_no_url(&done);
    assert_eq!(held(&store), chosen);
    // The same for a file of the URL that is open to others: the command ends before it looks at the name.
    fs::set_permissions(&url_file, fs::Permissions::from_mode(0o644)).expect("open the file");
    let done = fetch(&config);
    assert_eq!(done.code, Some(1), "{}", done.err);
    assert_eq!(done.out, "");
    assert_eq!(
        done.err,
        "reputation fetch: the reputation url_file cannot be used\n"
    );
    assert_no_url(&done);
    assert_eq!(held(&store), chosen);
    // A file without the feed is a wrong configuration for the command: 2.
    add_object(idle.root(), "reputation_store", json!({"dir": store.0}));
    let done = fetch(&config);
    assert_eq!(done.code, Some(2), "{}", done.err);
    assert_eq!(done.out, "");
    assert_eq!(
        done.err,
        "reputation fetch: configuration refused: there is no reputation_store feed object\n"
    );
    assert_eq!(held(&store), chosen);
}

#[test]
#[ignore = "needs a built inspector"]
fn the_files_of_the_feed_are_opened_by_the_fetch_alone_and_not_by_config_check_or_import() {
    let store = StoreDir::new("reputation_feed_files");
    let idle = Idle::new("reputation_feed_files", &Knobs::quick(), |root| {
        add_object(
            root,
            "reputation_store",
            json!({"dir": store.0, "feed": {
                "url_file": "/nonexistent/feed.url",
                "ca_file": "/nonexistent/roots.pem",
            }}),
        );
    });
    let config = idle.root().join("config.json");
    // The files are not there: the configuration is accepted, and a list is put in by hand and read by the check.
    let ran = config_check(&idle);
    assert_eq!(ran.code, Some(0), "{}", ran.err);
    assert_eq!(ran.out, "accepted\n");
    put_in(&config, LIST);
    let ran = config_check(&idle);
    assert_eq!(ran.code, Some(0), "{}", ran.err);
    assert!(
        ran.err.contains(&format!(
            "config check: reputation list {}\n",
            name_of(LIST)
        )),
        "{}",
        ran.err
    );
    // Only the fetch wants them, and it ends with 1 and leaves the list that is chosen.
    let chosen = held(&store);
    let done = fetch(&config);
    assert_eq!(done.code, Some(1), "{}", done.err);
    assert_eq!(
        done.err,
        "reputation fetch: the reputation url_file cannot be used\n"
    );
    assert_eq!(held(&store), chosen);
}
