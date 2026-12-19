use std::fs::{self, OpenOptions};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

use serde_json::{Value, json};

use super::*;
use crate::admin::file_store::tests::scratch;
use crate::config::tests::BASE;
use crate::forward::tls::tests::Pki;

const KEY: &str = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";

/// The files of one webhook in a directory of the test, and the main file that names them.
struct Rig {
    dir: crate::admin::file_store::tests::TestDir,
    _pki: Pki,
}

impl Rig {
    fn new(url: &str) -> Rig {
        let pki = Pki::new();
        let dir = scratch();
        let rig = Rig { dir, _pki: pki };
        rig.private("url", format!("{url}\n").as_bytes());
        rig.private("key", format!("{KEY}\n").as_bytes());
        fs::copy(rig._pki.ca(), rig.path("roots.pem")).unwrap();
        rig.config("signed_json");
        rig
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// A file of the mode 0600 with these bytes, in place of one that is there.
    fn private(&self, name: &str, bytes: &[u8]) {
        let path = self.path(name);
        let _ = fs::remove_file(&path);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        file.write_all(bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// The main file, with `notifications` of the form `format`.
    fn config(&self, format: &str) -> PathBuf {
        let mut value: Value = serde_json::from_str(BASE).unwrap();
        value["status"] = json!({ "listen": "127.0.0.1:9180" });
        let mut webhook = json!({
            "format": format,
            "url_file": self.path("url"),
            "ca_file": self.path("roots.pem"),
        });
        if format == "signed_json" {
            webhook["secret_file"] = json!(self.path("key"));
        }
        value["notifications"] = json!({
            "dir": "/var/lib/tukuyomi-notifications",
            "active": 100,
            "escalated": 500,
            "webhook": webhook,
        });
        let path = self.path("config.json");
        fs::write(&path, value.to_string()).unwrap();
        path
    }

    fn open(&self) -> Result<Hook, &'static str> {
        let main = config::load_main(&self.path("config.json")).unwrap();
        Hook::open(main.notifications.as_ref().unwrap(), &main)
    }
}

fn args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

fn command(list: &[&str]) -> (Exit, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let (log, _) = crate::log::recording();
    let exit = run(&args(list), &mut out, &mut err, &log);
    (
        exit,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// The same for what the process that runs all the time says: its code, what it wrote to the two ends of a terminal,
/// and the lines of its log.
fn logged(list: &[&str]) -> (Exit, String, String, Vec<String>) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let (log, lines) = crate::log::recording();
    let exit = run(&args(list), &mut out, &mut err, &log);
    let lines = lines
        .take()
        .iter()
        .filter_map(|record| record["line"].as_str().map(str::to_owned))
        .collect();
    (
        exit,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
        lines,
    )
}

#[test]
fn the_command_takes_test_and_one_absolute_clean_path_and_says_the_usage_for_anything_else() {
    let usage = [
        "usage: tukuyomi-proxy notify <config>",
        "       tukuyomi-proxy notify test <config>",
    ];
    // The process that runs all the time says it in its log, with the head of its lines, and writes nothing else.
    for (list, why) in [
        (vec![], "the configuration file is missing"),
        (
            vec!["send", "/a"],
            "notify takes one argument, the configuration file",
        ),
        (
            vec!["n.json"],
            "the configuration file is not an absolute clean path",
        ),
    ] {
        let (exit, out, err, lines) = logged(&list);
        assert_eq!(exit, Exit::Usage, "{list:?}");
        assert!(out.is_empty() && err.is_empty(), "{list:?}");
        assert_eq!(
            lines,
            [&format!("notifications: {why}"), usage[0], usage[1]],
            "{list:?}"
        );
    }
    // The short command says it to the person, with its own head, and writes nothing to the log.
    for (list, why) in [
        (vec!["test"], "the configuration file is missing"),
        (
            vec!["test", "n.json"],
            "the configuration file is not an absolute clean path",
        ),
        (
            vec!["test", "/a/../n.json"],
            "the configuration file is not an absolute clean path",
        ),
        (
            vec!["test", "/a", "/b"],
            "notify test takes one argument, the configuration file",
        ),
    ] {
        let (exit, out, err, lines) = logged(&list);
        assert_eq!(exit, Exit::Usage, "{list:?}");
        assert!(out.is_empty() && lines.is_empty(), "{list:?}");
        assert_eq!(
            err,
            format!("notify test: {why}\n{}\n{}\n", usage[0], usage[1]),
            "{list:?}"
        );
    }
    assert_eq!(
        parse(&args(&["test", "/etc/n.json"])),
        Ok(Command::Test(PathBuf::from("/etc/n.json")))
    );
    assert_eq!(
        parse(&args(&["/etc/n.json"])),
        Ok(Command::Run(PathBuf::from("/etc/n.json")))
    );
}

#[test]
fn a_configuration_that_is_refused_or_has_no_notifications_ends_the_command_with_2() {
    let rig = Rig::new("https://hooks.example/x");
    let config = rig.path("config.json");
    let path = config.to_str().unwrap().to_owned();
    fs::write(&config, "{").unwrap();
    let (exit, out, err) = command(&["test", &path]);
    assert_eq!((exit, out.as_str()), (Exit::Usage, ""));
    assert_eq!(
        err,
        "notify test: configuration refused: configuration is not valid JSON\n"
    );
    fs::write(&config, BASE).unwrap();
    let (exit, _, err) = command(&["test", &path]);
    assert_eq!(exit, Exit::Usage);
    assert_eq!(err, "notify test: there is no notifications object\n");
    let missing = rig.path("none.json");
    let (exit, _, err) = command(&["test", missing.to_str().unwrap()]);
    assert_eq!(exit, Exit::Usage);
    assert_eq!(
        err,
        "notify test: configuration refused: configuration file cannot be read\n"
    );
}

#[test]
fn the_files_are_read_before_anything_is_sent_and_each_refusal_names_its_part_and_nothing_in_it() {
    let rig = Rig::new("https://hooks.example/x");
    assert!(rig.open().is_ok());
    // The file of the URL: its mode and its content.
    let url = rig.path("url");
    fs::set_permissions(&url, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(
        rig.open().err(),
        Some("the webhook url_file cannot be used")
    );
    fs::remove_file(&url).unwrap();
    assert_eq!(
        rig.open().err(),
        Some("the webhook url_file cannot be used")
    );
    for (text, why) in [
        ("http://hooks.example/x", "the webhook URL is invalid"),
        ("https://hooks.example:8443/x", "the webhook URL is invalid"),
        // An address that is not sent to is found at the start, before the first attempt.
        ("https://10.0.0.1/x", "the webhook URL is invalid"),
        ("https://[::1]/x", "the webhook URL is invalid"),
        ("https://203.0.113.5/x", "the webhook URL is invalid"),
        ("https://[fe80::1]/x", "the webhook URL is invalid"),
        // An address that is sent to is taken.
        ("https://8.8.8.8/x", ""),
    ] {
        rig.private("url", format!("{text}\n").as_bytes());
        match rig.open() {
            Ok(_) => assert!(why.is_empty(), "{text}"),
            Err(found) => assert_eq!(found, why, "{text}"),
        }
    }
    rig.private("url", b"https://hooks.example/x\n");
    // The address that the proxy listens on, at the port that is sent to, is the proxy and no webhook.
    let mut value: Value =
        serde_json::from_slice(&fs::read(rig.path("config.json")).unwrap()).unwrap();
    value["proxy"]["listeners"] = json!([{ "address": "8.8.8.8:443" }]);
    fs::write(rig.path("config.json"), value.to_string()).unwrap();
    rig.private("url", b"https://8.8.8.8/x\n");
    assert_eq!(rig.open().err(), Some("the webhook URL is invalid"));
    rig.private("url", b"https://8.8.4.4/x\n");
    assert!(rig.open().is_ok());
    rig.config("signed_json");
    rig.private("url", b"https://hooks.example/x\n");
    // The file of the key: a key of 64 digits, in a file of the mode 0600.
    rig.private("key", b"0102\n");
    assert_eq!(
        rig.open().err(),
        Some("the webhook secret_file cannot be used")
    );
    rig.private("key", format!("{}\n", KEY.to_uppercase()).as_bytes());
    assert_eq!(
        rig.open().err(),
        Some("the webhook secret_file cannot be used")
    );
    rig.private("key", format!("{KEY}\n").as_bytes());
    assert!(rig.open().is_ok());
    // The file of authorities.
    fs::write(rig.path("roots.pem"), b"junk").unwrap();
    assert_eq!(rig.open().err(), Some("the webhook ca_file cannot be used"));
    // The form `slack` has no file of the key, so none is read.
    rig.config("slack");
    fs::remove_file(rig.path("key")).unwrap();
    fs::copy(rig._pki.ca(), rig.path("roots.pem")).unwrap();
    assert!(rig.open().is_ok());
}

#[test]
fn a_notice_is_made_once_with_an_identifier_of_its_own_and_the_form_of_the_file() {
    let rig = Rig::new("https://hooks.example/x");
    let hook = rig.open().unwrap();
    let one = hook.prepare(&Notice::test()).unwrap();
    let two = hook.prepare(&Notice::test()).unwrap();
    assert_ne!(one, two);
    let object: Value = serde_json::from_slice(&one).unwrap();
    assert_eq!(object["kind"], "test");
    assert_eq!(object["event_id"].as_str().unwrap().len(), 32);
    rig.config("slack");
    let slack = rig.open().unwrap();
    let object: Value = serde_json::from_slice(&slack.prepare(&Notice::test()).unwrap()).unwrap();
    assert_eq!(
        object,
        json!({"text": "This is a Tukuyomi test notification."})
    );
}

fn mixed(_: &str) -> std::io::Result<Vec<SocketAddr>> {
    Ok(vec!["10.1.2.3:443".parse().unwrap()])
}

#[test]
fn an_attempt_to_a_name_that_leads_to_an_address_that_is_not_sent_to_is_over_before_it_connects() {
    let rig = Rig::new("https://hooks.example/x");
    let hook = rig.open().unwrap();
    let body = hook.prepare(&Notice::test()).unwrap();
    let lookup = Lookup::new(mixed);
    let sent = crate::run::signals::tests::runtime().block_on(hook.send(
        &lookup,
        body,
        Instant::now() + Duration::from_secs(5),
    ));
    assert_eq!(sent, Err(Fault::Address));
}

#[test]
fn the_test_ends_with_the_kind_of_the_fault_and_never_the_url_or_the_name() {
    let rig = Rig::new("https://localhost/secret-path");
    let config = rig.path("config.json");
    let (exit, out, err) = command(&["test", config.to_str().unwrap()]);
    // The name leads to the loopback address of the host: no connection is made.
    assert_eq!((exit, out.as_str()), (Exit::Failed, ""));
    assert_eq!(err, "notify test: the test notification failed: address\n");
    // An address that is written and is refused is stopped at the start, and says so.
    rig.private("url", b"https://127.0.0.1/secret-path\n");
    let (exit, _, err) = command(&["test", config.to_str().unwrap()]);
    assert_eq!(exit, Exit::Failed);
    assert_eq!(err, "notify test: the webhook URL is invalid\n");
}
