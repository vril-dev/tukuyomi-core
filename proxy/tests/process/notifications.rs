//! The notification process in a real process, next to a real proxy.
//!
//! The proxy has the `status` object at a free loopback port and the `notifications` object, with the webhook of the
//! form `slack` at `https://localhost/...`. The name leads to the loopback address of the host, which the process does
//! not send to, so every attempt ends with the kind `address` before any connection is made: what the test sees is the
//! observation, the change of state, the queue and the file of the state, and that no word of the URL leaves the
//! process. (A send that reaches a receiver is tried in the unit tests of `run::delivery::https`, which is given the
//! address of a receiver of its own, and the whole way, from the command to a receiver on a public address, in a
//! network namespace of the host that is made for it.)
//!
//! The window is 10 seconds and the observation is every 10 seconds, so the test takes about half a minute.

use std::fs::{self, DirBuilder};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::support::*;

const URL: &str = "https://localhost/secret-path-of-the-webhook";

/// Writes the file at `path` with the mode 0600.
fn private(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .expect("make a private file");
    file.write_all(bytes).expect("write a private file");
}

/// An authority for the webhook, made by the `openssl` command.
fn authority(path: &Path) {
    let dir = path.parent().expect("a directory");
    let made = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            "ca.key",
            "-out",
            "roots.pem",
            "-subj",
            "/CN=test-ca",
            "-days",
            "2",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign",
        ])
        .current_dir(dir)
        .output()
        .expect("run openssl");
    assert!(
        made.status.success(),
        "openssl: {}",
        String::from_utf8_lossy(&made.stderr)
    );
}

/// The places of the notifications, which are beside the root of the test (the root is the temporary directory of the
/// kernel, and a directory of the notifications may not be inside one): removed with everything in them when dropped.
struct Place(std::path::PathBuf);

impl Place {
    fn beside(root: &Path) -> Place {
        let name = root
            .file_name()
            .expect("a name")
            .to_string_lossy()
            .into_owned();
        let place = root.with_file_name(format!("{name}-notify"));
        DirBuilder::new()
            .mode(0o700)
            .create(&place)
            .expect("make the place of the notifications");
        Place(place)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Adds `status` and `notifications` to the configuration in `root`, with the files in `place`; returns the directory
/// of the state.
fn add_notifications(root: &Path, place: &Place, listen: &str) -> std::path::PathBuf {
    let files = place.0.join("webhook");
    DirBuilder::new()
        .mode(0o700)
        .create(&files)
        .expect("make the directory of the webhook");
    private(&files.join("url"), format!("{URL}\n").as_bytes());
    authority(&files.join("roots.pem"));
    let state = place.0.join("state");
    DirBuilder::new()
        .mode(0o700)
        .create(&state)
        .expect("make the directory of the state");
    let path = root.join("config.json");
    let mut config: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    config["status"] = json!({ "listen": listen });
    config["notifications"] = json!({
        "dir": state,
        "window_ms": 10_000,
        "active": 1,
        "escalated": 1000,
        "webhook": {
            "format": "slack",
            "url_file": files.join("url"),
            "ca_file": files.join("roots.pem"),
        },
    });
    fs::write(&path, config.to_string()).unwrap();
    state
}

/// The notification process: its lines of the log are read as they come.
struct Notifier {
    child: Child,
    lines: Arc<Mutex<Vec<String>>>,
    reader: Option<JoinHandle<()>>,
}

impl Notifier {
    fn start(config: &Path) -> Notifier {
        let mut child = Command::new(env!("CARGO_BIN_EXE_tukuyomi-proxy"))
            .arg("notify")
            .arg(config)
            .env_remove("NOTIFY_SOCKET")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start the notification process");
        let stderr = child.stderr.take().expect("piped");
        let lines = Arc::new(Mutex::new(Vec::new()));
        let sink = lines.clone();
        let reader = thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                sink.lock().unwrap().push(line);
            }
        });
        Notifier {
            child,
            lines,
            reader: Some(reader),
        }
    }

    fn lines(&self) -> Vec<String> {
        self.lines.lock().unwrap().clone()
    }

    /// Stops it with SIGTERM and gives the code that it ended with.
    fn stop(mut self) -> (Option<i32>, Vec<String>) {
        run_kill("TERM", self.child.id());
        let begun = Instant::now();
        let status = loop {
            if let Some(status) = self.child.try_wait().expect("wait") {
                break status;
            }
            assert!(
                begun.elapsed() < Duration::from_secs(20),
                "the process did not stop"
            );
            thread::sleep(20 * MS);
        };
        if let Some(reader) = self.reader.take() {
            let _ = reader.join();
        }
        (status.code(), self.lines())
    }
}

impl Drop for Notifier {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The state file, as a JSON value, when there is one that reads.
fn state(dir: &Path) -> Option<Value> {
    serde_json::from_slice(&fs::read(dir.join("notify.state")).ok()?).ok()
}

/// Waits until `ok` holds of the state, at most `within`, and gives the state; fails with the last one.
fn wait_state(dir: &Path, within: Duration, what: &str, ok: impl Fn(&Value) -> bool) -> Value {
    let begun = Instant::now();
    loop {
        let found = state(dir);
        if let Some(found) = found.clone().filter(&ok) {
            return found;
        }
        assert!(
            begun.elapsed() < within,
            "timed out waiting for {what}; the state: {found:?}"
        );
        thread::sleep(100 * MS);
    }
}

#[test]
#[ignore = "needs a built inspector"]
fn the_notification_process_sees_the_blocks_of_a_real_proxy_and_ends_each_notice_by_its_kind_in_its_state()
 {
    let port = free_port();
    let (mut dir, mut place) = (None, None);
    let proxy = Proxy::start_with("notify_blocks", Knobs::quick(), |root| {
        let made = Place::beside(root);
        dir = Some(add_notifications(root, &made, &format!("127.0.0.1:{port}")));
        place = Some(made);
    });
    let _place = place;
    let dir = dir.expect("the directory of the state");
    let config = proxy.root().join("config.json");
    let notifier = Notifier::start(&config);

    // The first state is there when the process is ready, and the first observation says that all is well.
    let first = wait_state(
        &dir,
        Duration::from_secs(20),
        "the first observation",
        |s| s["status"] == "normal",
    );
    assert_eq!(first["inspector"], "up");
    assert_eq!(first["phase"], "running");
    assert_eq!(
        (first["failed"].as_u64(), first["dropped"].as_u64()),
        (Some(0), Some(0))
    );
    // A first observation is the base: nothing is sent for the counters that are there.
    assert!(first.get("last_result").is_none());

    // The rule of the test blocks a path. The blocks go on until the state says `active` (an observation is every 10
    // seconds, and a window of 10 seconds may be quiet at the look that comes after the first blocks), and then stop.
    let begun = Instant::now();
    loop {
        assert_empty_answer(&exchange(proxy.port, &get("/block-probe/x")), 403);
        if state(&dir).is_some_and(|s| s["refusals"] == "active") {
            break;
        }
        assert!(
            begun.elapsed() < Duration::from_secs(60),
            "no alert; the state: {:?}",
            state(&dir)
        );
        thread::sleep(500 * MS);
    }
    let active = wait_state(
        &dir,
        Duration::from_secs(30),
        "the notice of the alert",
        |s| s["failed"].as_u64() >= Some(1),
    );
    // The notice ended for good, at the address that was refused, and it is the only thing that is said.
    assert_eq!(active["last_result"], "address");
    assert_eq!(active["waiting"], 0);
    // No more blocks: the window is quiet, and the recovery is a notice of its own.
    let quiet = wait_state(
        &dir,
        Duration::from_secs(30),
        "the recovery and its notice",
        |s| s["refusals"] == "quiet" && s["failed"] == 2,
    );
    assert_eq!(quiet["inspector"], "up");

    let (code, lines) = notifier.stop();
    assert_eq!(code, Some(0), "the log: {lines:#?}");
    let last = state(&dir).expect("the last state");
    assert_eq!(last["phase"], "stopped");
    assert_eq!(last["waiting"], 0);
    // What the process says of itself holds no word of the URL, the name or the text of a notice.
    for line in &lines {
        for hidden in ["localhost", "secret-path", "Tukuyomi"] {
            assert!(!line.contains(hidden), "{line}");
        }
    }
    assert!(
        lines
            .iter()
            .any(|line| line.contains("notifications: ready")),
        "{lines:#?}"
    );
    assert!(
        lines
            .iter()
            .any(|line| line.contains("notifications: a notice was not delivered: address")),
        "{lines:#?}"
    );
    proxy.finish(0);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_second_notification_process_is_refused_and_the_test_command_ends_by_the_kind_of_its_fault() {
    let port = free_port();
    let (mut dir, mut place) = (None, None);
    let proxy = Proxy::start_with("notify_lock", Knobs::quick(), |root| {
        let made = Place::beside(root);
        dir = Some(add_notifications(root, &made, &format!("127.0.0.1:{port}")));
        place = Some(made);
    });
    let _place = place;
    let dir = dir.expect("the directory of the state");
    let config = proxy.root().join("config.json");
    let first = Notifier::start(&config);
    wait_state(&dir, Duration::from_secs(20), "the first state", |s| {
        s["phase"] == "running"
    });

    // A second process on the directory of the first is refused: it ends with 1 at once, and a process that stays is
    // stopped and fails the test.
    let mut second = Command::new(env!("CARGO_BIN_EXE_tukuyomi-proxy"))
        .arg("notify")
        .arg(&config)
        .env_remove("NOTIFY_SOCKET")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start a second process");
    let waited = Instant::now();
    let ended = loop {
        if let Some(status) = second.try_wait().expect("wait") {
            break Some(status);
        }
        if waited.elapsed() > Duration::from_secs(10) {
            break None;
        }
        thread::sleep(20 * MS);
    };
    let Some(status) = ended else {
        let _ = second.kill();
        let _ = second.wait();
        panic!("the second process did not end: the lock is not held");
    };
    assert_eq!(status.code(), Some(1));
    let said =
        String::from_utf8_lossy(&second.wait_with_output().expect("collect").stderr).into_owned();
    assert!(
        said.contains("notifications: another notifications process holds the lock"),
        "{said}"
    );

    // The test command does not need the lock, the state or the proxy: it sends once, and the name that leads to
    // the host itself is refused with the kind of the fault, and the word of nothing else.
    let tried = Command::new(env!("CARGO_BIN_EXE_tukuyomi-proxy"))
        .args(["notify", "test"])
        .arg(&config)
        .env_remove("NOTIFY_SOCKET")
        .stdin(Stdio::null())
        .output()
        .expect("run the test command");
    assert_eq!(tried.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&tried.stderr),
        "notify test: the test notification failed: address\n"
    );
    assert!(tried.stdout.is_empty());

    let (code, _) = first.stop();
    assert_eq!(code, Some(0));
    // After the stop the lock is free again: the process starts again from nothing.
    let again = Notifier::start(&config);
    wait_state(
        &dir,
        Duration::from_secs(20),
        "the state of the new process",
        |s| s["phase"] == "running" && s["failed"] == 0,
    );
    assert_eq!(again.stop().0, Some(0));
    proxy.finish(0);
}
