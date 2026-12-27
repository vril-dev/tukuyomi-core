use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::unix::fs::{DirBuilderExt, symlink};
use std::os::unix::net::UnixListener as StdListener;
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tukuyomi_kernel::Failure;

use super::operate::Operation;
use super::*;
use crate::config::{self, CaptureMode, ForwardConfig, Keep, PolicyConfig};
use crate::forward::group::{Change, GroupState, HealthState, Secret, ServerState, Weight};
use crate::inbound::transport::tls::Tls;
use crate::inspect::driver::State;
use crate::log::recording;
use crate::managed::store::tests::Fixture;
use crate::rules::bundle::Mode;
use crate::run::signals::tests::runtime;
use crate::run::start::Reason;
use tukuyomi_kernel::Engine;

/// A fresh 0700 directory under the temp directory (`TMPDIR`), removed with everything in it when dropped. Its name is
/// short because the socket in it has to fit into 107 bytes together with the path of `TMPDIR`.
struct TestDir(PathBuf);

impl TestDir {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> TestDir {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tk-c-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    // A umask can only remove bits; make the mode exactly 0700.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    TestDir(dir)
}

/// A fingerprint of 64 times the digit `c`.
fn fingerprint(c: u8) -> Fingerprint {
    Fingerprint::from_hex(&[c; 64]).unwrap()
}

fn one(engine: Engine, generation: u8, mode: Mode, phase: Phase) -> State {
    State {
        phase,
        restarts: 0,
        generation: fingerprint(generation),
        engine,
        mode,
    }
}

/// The states of a proxy that runs the engine Coraza only.
fn state(phase: Phase) -> States {
    let mut states = States::none();
    states.set(
        Engine::Coraza,
        Some(one(Engine::Coraza, b'a', Mode::Block, phase)),
    );
    states
}

/// The states of a proxy that runs both engines.
fn both(coraza: Phase, modsecurity: Phase) -> States {
    let mut states = state(coraza);
    states.set(
        Engine::ModSecurity,
        Some(one(Engine::ModSecurity, b'd', Mode::Detect, modsecurity)),
    );
    states
}

/// The setup in force of a main file with `managed`, made with the version `managed`, whose names may take
/// `resolve_timeout` to be looked up. The SHA-256 of the file is 32 times `ab`.
fn setup(managed: Option<[u8; 32]>, resolve_timeout: Duration) -> Setup {
    let fixture = Fixture::new();
    let main = fs::read(fixture.main_file(|_| {})).unwrap();
    let proxy = config::main_file(&main).unwrap().main.proxy;
    let forward = ForwardConfig {
        resolve_timeout,
        ..ForwardConfig::of(&["127.0.0.1:2".parse().unwrap()])
    };
    Setup::new(
        proxy,
        [0xab; 32],
        &forward,
        Tls::none(),
        None,
        PolicyConfig::default(),
        Keep::BestEffort,
        CaptureMode::Off,
        &Secret::fixed(),
        None,
    )
    .with_managed(managed)
}

/// Binds and serves `path` with `setup` in force, and returns the handle with the way to change the state it reads.
fn serving(
    path: &Path,
    switch_wait: Duration,
    setup: Setup,
    log: &Log,
) -> (Control, watch::Sender<States>) {
    let bound = bind(path).unwrap();
    let (changes, state) = watch::channel(state(Phase::Ready));
    let readiness = Arc::new(Readiness::new());
    readiness.bound();
    (
        serve(
            bound,
            state,
            Engine::Coraza,
            readiness,
            switch_wait,
            SharedSetup::new(setup),
            log.clone(),
        ),
        changes,
    )
}

/// The setup of a socket whose tests send no reload order.
fn unused() -> Setup {
    setup(None, Duration::from_secs(30))
}

/// Sends `request` as it is and reads the answer until the socket closes. A reset ends the read as a close does.
async fn ask(path: PathBuf, request: Vec<u8>) -> String {
    let mut sock = UnixStream::connect(path).await.unwrap();
    sock.write_all(&request).await.unwrap();
    let mut out = Vec::new();
    let _ = sock.read_to_end(&mut out).await;
    String::from_utf8(out).unwrap()
}

/// Figures that every one of them differs from the others, so that a swapped pair shows.
fn figures() -> Figures {
    Figures {
        uptime_ms: 1_234,
        requests: 50,
        blocked: 3,
        policy_refused: 2,
        upstream_failures: 4,
        config: [0xab; 32],
        managed: None,
        resolve_timeout_ms: 30_000,
        config_replaced: 5,
        config_refused: 1,
        reputation: None,
    }
}

fn status_line(phase: &str, switching: bool, reloading: bool, ready: bool) -> String {
    status_with(phase, switching, reloading, ready, "")
}

/// The line of a status whose `engines` has the entries `more` after the one of Coraza (each starts with a comma).
fn status_with(phase: &str, switching: bool, reloading: bool, ready: bool, more: &str) -> String {
    format!(
        "{{\"generation\":\"{0}\",\"mode\":\"block\",\"engine\":\"coraza\",\"phase\":\"{phase}\",\"switching\":{switching},\"reloading\":{reloading},\"ready\":{ready},\"uptime_ms\":1234,\"requests\":50,\"blocked\":3,\"policy_refused\":2,\"upstream_failures\":4,\"config\":\"{1}\",\"managed\":null,\"resolve_timeout_ms\":30000,\"config_reloads\":{{\"replaced\":5,\"refused\":1}},\"engines\":[{{\"engine\":\"coraza\",\"generation\":\"{0}\",\"mode\":\"block\",\"phase\":\"{phase}\"}}{more}]}}\n",
        "a".repeat(64),
        "ab".repeat(32)
    )
}

fn switch_request(c: u8) -> Vec<u8> {
    format!(
        "{{\"op\":\"switch\",\"expect\":\"{}\"}}\n",
        char::from(c).to_string().repeat(64)
    )
    .into_bytes()
}

/// A switch order for the engine `engine`.
fn switch_on(engine: &str) -> Vec<u8> {
    format!(
        "{{\"op\":\"switch\",\"engine\":\"{engine}\",\"expect\":\"{}\"}}\n",
        "b".repeat(64)
    )
    .into_bytes()
}

fn mode_of(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn the_socket_has_mode_0600_and_an_old_socket_nobody_listens_at_is_replaced_and_anything_else_ends_the_start()
 {
    runtime().block_on(async {
        let dir = scratch();
        let path = dir.path().join("c.sock");
        // What a process that was killed leaves: a socket file that nobody listens at.
        drop(StdListener::bind(&path).unwrap());
        assert!(path.exists());
        let bound = bind(&path).unwrap();
        assert_eq!(mode_of(&path), 0o600);
        assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
        UnixStream::connect(&path).await.unwrap();
        // The file goes with the socket.
        drop(bound);
        assert!(!path.exists());

        // A socket that a process listens at is not taken over: the start ends and the file stays.
        let live = StdListener::bind(&path).unwrap();
        assert_eq!(
            bind(&path).err(),
            Some("the control socket is in use by another process")
        );
        StdStream::connect(&path).unwrap();
        drop(live);
        fs::remove_file(&path).unwrap();

        // A file that is not a socket, a link and a directory are not removed and end the start.
        let refused = Some("something other than a socket of this user is at the path");
        fs::write(&path, b"x").unwrap();
        assert_eq!(bind(&path).err(), refused);
        assert_eq!(fs::read(&path).unwrap(), b"x");
        fs::remove_file(&path).unwrap();
        symlink(dir.path(), &path).unwrap();
        assert_eq!(bind(&path).err(), refused);
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(bind(&path).err(), refused);
        fs::remove_dir(&path).unwrap();

        // A file that took the place of the socket while it was served is not removed with it.
        let bound = bind(&path).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"y").unwrap();
        drop(bound);
        assert_eq!(fs::read(&path).unwrap(), b"y");
        fs::remove_file(&path).unwrap();

        // The directory has to be the user's and closed to others.
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(
            bind(&path).err(),
            Some("the directory has group or other permission bits")
        );
        assert!(!path.exists());
    });
}

#[test]
fn a_status_and_a_switch_go_to_the_main_loop_and_its_answers_to_the_client() {
    runtime().block_on(async {
        let dir = scratch();
        let path = dir.path().join("c.sock");
        let (log, lines) = recording();
        let (mut control, changes) = serving(&path, Duration::from_secs(30), unused(), &log);

        let client = tokio::spawn(ask(path.clone(), b"{\"op\":\"status\"}\n".to_vec()));
        let Some(Order::Status(reply)) = control.orders.recv().await else {
            panic!("no status order");
        };
        reply.send(control.status(false, false, figures())).unwrap();
        assert_eq!(
            client.await.unwrap(),
            status_line("ready", false, false, true)
        );

        // A kernel that failed is not ready, and a switch and a reading under way are told.
        changes.send_replace(state(Phase::Failed(Failure::BudgetExhausted)));
        let client = tokio::spawn(ask(path.clone(), b"{\"op\":\"status\"}\n".to_vec()));
        let Some(Order::Status(reply)) = control.orders.recv().await else {
            panic!("no status order");
        };
        reply.send(control.status(true, true, figures())).unwrap();
        assert_eq!(
            client.await.unwrap(),
            status_line("failed", true, true, false)
        );

        // A switch is answered when the main loop says so, with the generation that serves then.
        let client = tokio::spawn(ask(path.clone(), switch_request(b'b')));
        let Some(Order::Switch(order)) = control.orders.recv().await else {
            panic!("no switch order");
        };
        assert_eq!(order.expect(), fingerprint(b'b'));
        assert_eq!(order.engine(), Engine::Coraza);
        control.hold(order);
        control.switch_ended(Engine::Coraza, true, Some(fingerprint(b'b')), &log);
        assert_eq!(
            client.await.unwrap(),
            format!(
                "{{\"result\":\"switched\",\"generation\":\"{}\"}}\n",
                "b".repeat(64)
            )
        );
        let client = tokio::spawn(ask(path.clone(), switch_request(b'c')));
        let Some(Order::Switch(order)) = control.orders.recv().await else {
            panic!("no switch order");
        };
        control.hold(order);
        control.switch_ended(Engine::Coraza, false, Some(fingerprint(b'b')), &log);
        assert_eq!(
            client.await.unwrap(),
            format!(
                "{{\"result\":\"failed\",\"reason\":\"not switched\",\"generation\":\"{}\"}}\n",
                "b".repeat(64)
            )
        );
        let client = tokio::spawn(ask(path.clone(), switch_request(b'c')));
        let Some(Order::Switch(order)) = control.orders.recv().await else {
            panic!("no switch order");
        };
        order.finish(
            Outcome::Refused,
            Some("current changed"),
            Some(fingerprint(b'a')),
            &log,
        );
        assert_eq!(
            client.await.unwrap(),
            format!(
                "{{\"result\":\"refused\",\"reason\":\"current changed\",\"generation\":\"{}\"}}\n",
                "a".repeat(64)
            )
        );
        // One record line for each switch order.
        let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        assert_eq!(
            lines.texts(),
            [
                format!("control: switch expect {b}: switched, serving {b}"),
                format!("control: switch expect {c}: failed (not switched), serving {b}"),
                format!("control: switch expect {c}: refused (current changed), serving {a}"),
            ]
        );
    });
}

#[test]
fn a_status_names_every_engine_that_runs_and_a_switch_is_for_one_engine_and_answered_by_its_end_only()
 {
    runtime().block_on(async {
        let dir = scratch();
        let path = dir.path().join("c.sock");
        let (log, lines) = recording();
        let (mut control, changes) = serving(&path, Duration::from_millis(200), unused(), &log);

        // Two engines run: the fields of an older status are those of the default engine, `engines` has both, and the
        // proxy is not ready while the kernel of one of them is not.
        changes.send_replace(both(Phase::Ready, Phase::Starting));
        let client = tokio::spawn(ask(path.clone(), b"{\"op\":\"status\"}\n".to_vec()));
        let Some(Order::Status(reply)) = control.orders.recv().await else {
            panic!("no status order");
        };
        reply.send(control.status(false, false, figures())).unwrap();
        let more = format!(
            ",{{\"engine\":\"modsecurity\",\"generation\":\"{}\",\"mode\":\"detect\",\"phase\":\"starting\"}}",
            "d".repeat(64)
        );
        assert_eq!(
            client.await.unwrap(),
            status_with("ready", false, false, false, &more)
        );
        changes.send_replace(both(Phase::Ready, Phase::Ready));
        let client = tokio::spawn(ask(path.clone(), b"{\"op\":\"status\"}\n".to_vec()));
        let Some(Order::Status(reply)) = control.orders.recv().await else {
            panic!("no status order");
        };
        reply.send(control.status(false, false, figures())).unwrap();
        let more = more.replace("starting", "ready");
        assert_eq!(
            client.await.unwrap(),
            status_with("ready", false, false, true, &more)
        );

        // A switch that names the engine is for it; the end of the switch of another engine does not answer it.
        let client = tokio::spawn(ask(path.clone(), switch_on("modsecurity")));
        let Some(Order::Switch(order)) = control.orders.recv().await else {
            panic!("no switch order");
        };
        assert_eq!(order.engine(), Engine::ModSecurity);
        control.hold(order);
        control.switch_ended(Engine::Coraza, true, Some(fingerprint(b'a')), &log);
        control.switch_ended(Engine::ModSecurity, true, Some(fingerprint(b'd')), &log);
        assert_eq!(
            client.await.unwrap(),
            format!(
                "{{\"result\":\"switched\",\"generation\":\"{}\"}}\n",
                "d".repeat(64)
            )
        );
        assert_eq!(
            lines.texts(),
            [format!(
                "control: switch expect {}: switched, serving {}",
                "b".repeat(64),
                "d".repeat(64)
            )]
        );

        // An engine that does not run has no generation that serves: a busy answer says `null`.
        changes.send_replace(state(Phase::Ready));
        let client = tokio::spawn(ask(path.clone(), switch_on("modsecurity")));
        let Some(Order::Switch(_order)) = control.orders.recv().await else {
            panic!("no switch order");
        };
        assert_eq!(
            client.await.unwrap(),
            "{\"result\":\"busy\",\"reason\":\"switch under way\",\"generation\":null}\n"
        );
        // A switch that names no engine is for the default engine.
        let client = tokio::spawn(ask(path.clone(), switch_request(b'b')));
        let Some(Order::Switch(order)) = control.orders.recv().await else {
            panic!("no switch order");
        };
        assert_eq!(order.engine(), Engine::Coraza);
        order.finish(Outcome::Unchanged, Some("already serving"), None, &log);
        client.await.unwrap();
    });
}

/// A status answer for the default engine alone, ready and not switching, with `figures`.
fn status_answer(figures: Figures) -> Answer {
    Answer::Status {
        generation: fingerprint(b'a'),
        mode: "block",
        engine: "coraza",
        phase: "ready",
        switching: false,
        reloading: false,
        ready: true,
        figures,
        engines: vec![EngineLine {
            engine: "coraza",
            generation: fingerprint(b'a'),
            mode: "block",
            phase: "ready",
        }],
    }
}

#[test]
fn a_status_has_the_list_of_the_reputation_store_for_a_proxy_that_has_a_store_and_no_key_for_one_that_has_not()
 {
    // No reputation store: the line is what it was, with no key.
    let line = status_answer(figures()).line();
    assert_eq!(line, status_line("ready", false, false, true));
    assert!(!line.contains("reputation"));

    let (sha256, digits) = ([0x11; 32], "11".repeat(32));
    for (reputation, told) in [
        // A list in use that is young and asked, and one that is old and that no policy asks.
        (
            ReputationFigures {
                enabled: true,
                applied: Some(sha256),
                age_ms: Some(3_600_000),
                stale: Some(false),
            },
            format!(
                "{{\"enabled\":true,\"applied\":\"{digits}\",\"age_ms\":3600000,\"stale\":false}}"
            ),
        ),
        (
            ReputationFigures {
                enabled: false,
                applied: Some(sha256),
                age_ms: Some(86_400_000),
                stale: Some(true),
            },
            format!(
                "{{\"enabled\":false,\"applied\":\"{digits}\",\"age_ms\":86400000,\"stale\":true}}"
            ),
        ),
        // No list in use: nothing to tell the age of.
        (
            ReputationFigures {
                enabled: true,
                applied: None,
                age_ms: None,
                stale: None,
            },
            "{\"enabled\":true,\"applied\":null,\"age_ms\":null,\"stale\":null}".to_owned(),
        ),
        // A list in use whose age is not known, for the clock is before the time of its record.
        (
            ReputationFigures {
                enabled: false,
                applied: Some(sha256),
                age_ms: None,
                stale: None,
            },
            format!(
                "{{\"enabled\":false,\"applied\":\"{digits}\",\"age_ms\":null,\"stale\":null}}"
            ),
        ),
    ] {
        let line = status_answer(Figures {
            reputation: Some(reputation),
            ..figures()
        })
        .line();
        // The key comes after the figures and before the engines; the rest of the line is what it was.
        assert_eq!(
            line,
            status_line("ready", false, false, true).replace(
                ",\"engines\"",
                &format!(",\"reputation\":{told},\"engines\"")
            )
        );
        assert!(serde_json::from_str::<Value>(&line).is_ok(), "{line}");
    }
}

#[test]
fn a_status_with_every_field_at_its_greatest_value_is_no_longer_than_a_line_may_be() {
    // The longest word of each field, the greatest of each number and a digest wherever one may be, with the longest
    // engine name in the place of every engine.
    let engine = || EngineLine {
        engine: "modsecurity",
        generation: fingerprint(b'f'),
        mode: "detect",
        phase: "stopping",
    };
    let line = Answer::Status {
        generation: fingerprint(b'f'),
        mode: "detect",
        engine: "modsecurity",
        phase: "stopping",
        switching: false,
        reloading: false,
        ready: false,
        figures: Figures {
            uptime_ms: u64::MAX,
            requests: u64::MAX,
            blocked: u64::MAX,
            policy_refused: u64::MAX,
            upstream_failures: u64::MAX,
            config: [0xff; 32],
            managed: Some([0xff; 32]),
            resolve_timeout_ms: u64::MAX,
            config_replaced: u64::MAX,
            config_refused: u64::MAX,
            reputation: Some(ReputationFigures {
                enabled: false,
                applied: Some([0xff; 32]),
                age_ms: Some(u64::MAX),
                stale: Some(false),
            }),
        },
        engines: vec![engine(), engine()],
    }
    .line();
    assert!(line.len() <= LINE_MAX, "{} bytes", line.len());
    assert_eq!(line.matches("\"modsecurity\"").count(), 3);
}

#[test]
fn a_line_that_is_not_a_request_is_answered_with_a_word_and_never_reaches_the_main_loop() {
    runtime().block_on(async {
        let dir = scratch();
        let path = dir.path().join("c.sock");
        let (log, _lines) = recording();
        let (mut control, _changes) = serving(&path, Duration::from_secs(30), unused(), &log);
        let upper = format!("{{\"op\":\"switch\",\"expect\":\"{}\"}}\n", "A".repeat(64));
        let reload = |managed: &str| format!("{{\"op\":\"reload\",\"managed\":\"{managed}\"}}\n");
        let both = format!(
            "{{\"op\":\"reload\",\"managed\":\"{0}\",\"expect\":\"{0}\"}}\n",
            "a".repeat(64)
        );
        let unknown = format!(
            "{{\"op\":\"reload\",\"managed\":\"{}\",\"x\":1}}\n",
            "a".repeat(64)
        );
        let mut past_the_limit = vec![b' '; LINE_MAX];
        past_the_limit.push(b'\n');
        let cases: [(Vec<u8>, &str); 18] = [
            (b"not json\n".to_vec(), "malformed request"),
            (b"{\"op\":\"stop\"}\n".to_vec(), "unknown op"),
            (
                b"{\"op\":\"status\",\"x\":1}\n".to_vec(),
                "malformed request",
            ),
            (
                b"{\"op\":\"status\",\"expect\":\"a\"}\n".to_vec(),
                "malformed request",
            ),
            (b"{\"op\":\"switch\"}\n".to_vec(), "malformed request"),
            (
                b"{\"op\":\"status\"} {\"op\":\"status\"}\n".to_vec(),
                "malformed request",
            ),
            (upper.into_bytes(), "bad expect"),
            // An engine is `coraza` or `modsecurity` exactly, and only a switch names one.
            (switch_on("Coraza"), "bad engine"),
            (switch_on(""), "bad engine"),
            (
                b"{\"op\":\"status\",\"engine\":\"coraza\"}\n".to_vec(),
                "malformed request",
            ),
            (
                b"{\"op\":\"switch\",\"expect\":\"abc\"}\n".to_vec(),
                "bad expect",
            ),
            // A reload names its version, and nothing else.
            (b"{\"op\":\"reload\"}\n".to_vec(), "malformed request"),
            (both.into_bytes(), "malformed request"),
            (unknown.into_bytes(), "malformed request"),
            (
                format!("{{\"op\":\"status\",\"managed\":\"{}\"}}\n", "a".repeat(64)).into_bytes(),
                "malformed request",
            ),
            // 64 lowercase digits, and one more or an uppercase one is not a name.
            (reload(&"A".repeat(64)).into_bytes(), "bad managed"),
            (reload(&"a".repeat(65)).into_bytes(), "bad managed"),
            // 4096 bytes without a line feed, and the first byte past that.
            (past_the_limit, "line too long"),
        ];
        for (request, reason) in cases {
            let answer = ask(path.clone(), request).await;
            assert_eq!(
                answer,
                format!("{{\"result\":\"error\",\"reason\":\"{reason}\"}}\n")
            );
        }
        assert!(control.orders.try_recv().is_err());

        // A line of exactly 4096 bytes with its line feed is read.
        let mut fits = b"{\"op\":\"status\"}".to_vec();
        fits.resize(LINE_MAX - 1, b' ');
        fits.push(b'\n');
        assert_eq!(fits.len(), LINE_MAX);
        let client = tokio::spawn(ask(path.clone(), fits));
        let Some(Order::Status(reply)) = control.orders.recv().await else {
            panic!("no status order");
        };
        reply.send(control.status(false, false, figures())).unwrap();
        assert_eq!(
            client.await.unwrap(),
            status_line("ready", false, false, true)
        );
    });
}

#[test]
fn a_fifth_connection_is_closed_and_a_switch_that_is_not_answered_in_time_is_told_busy() {
    runtime().block_on(async {
        let dir = scratch();
        let path = dir.path().join("c.sock");
        let (log, lines) = recording();
        let (mut control, _changes) = serving(&path, Duration::from_millis(100), unused(), &log);
        let mut held = Vec::new();
        for _ in 0..SEATS {
            held.push(UnixStream::connect(&path).await.unwrap());
        }
        // Let the accept side take the four places.
        sleep(Duration::from_millis(100)).await;
        let mut fifth = UnixStream::connect(&path).await.unwrap();
        let mut out = Vec::new();
        timeout(Duration::from_secs(1), fifth.read_to_end(&mut out))
            .await
            .expect("the fifth connection is closed at once")
            .ok();
        assert!(out.is_empty());
        drop(held);
        sleep(Duration::from_millis(100)).await;

        // The order is taken and not answered: the client is told that the switch is going on.
        let client = tokio::spawn(ask(path.clone(), switch_request(b'b')));
        let Some(Order::Switch(order)) = control.orders.recv().await else {
            panic!("no switch order");
        };
        let busy = |reason: &str| {
            format!(
                "{{\"result\":\"busy\",\"reason\":\"{reason}\",\"generation\":\"{}\"}}\n",
                "a".repeat(64)
            )
        };
        assert_eq!(client.await.unwrap(), busy("switch under way"));
        drop(order);
        // An order that is dropped without an answer is the stop.
        let client = tokio::spawn(ask(path.clone(), switch_request(b'b')));
        let Some(Order::Switch(order)) = control.orders.recv().await else {
            panic!("no switch order");
        };
        drop(order);
        assert_eq!(client.await.unwrap(), busy("stopping"));

        // Orders that nobody takes wait in the queue, which holds four; the fifth finds no place.
        for _ in 0..SEATS {
            let answer = ask(path.clone(), switch_request(b'b')).await;
            assert_eq!(answer, busy("switch under way"));
        }
        let answer = ask(path.clone(), switch_request(b'b')).await;
        assert_eq!(answer, busy("too many orders"));
        // Every busy answer of a connection has the record line of a switch order.
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let line =
            |reason: &str| format!("control: switch expect {b}: busy ({reason}), serving {a}");
        let mut want = vec![line("switch under way"), line("stopping")];
        want.extend(vec![line("switch under way"); SEATS]);
        want.push(line("too many orders"));
        assert_eq!(lines.texts(), want);

        // The handle closes the socket and removes its file.
        drop(control);
        assert!(!path.exists());
    });
}

fn reload_request(c: u8) -> Vec<u8> {
    format!(
        "{{\"op\":\"reload\",\"managed\":\"{}\"}}\n",
        char::from(c).to_string().repeat(64)
    )
    .into_bytes()
}

#[test]
fn a_reload_is_answered_when_the_main_loop_says_so_and_a_refusal_is_escaped_by_the_json_writer() {
    runtime().block_on(async {
        let dir = scratch();
        let path = dir.path().join("c.sock");
        let (log, lines) = recording();
        let (in_force, wanted) = ([0x11; 32], [0xbb; 32]);
        let (mut control, _changes) = serving(
            &path,
            Duration::from_millis(100),
            setup(Some(in_force), Duration::from_secs(30)),
            &log,
        );
        let next = setup(Some(wanted), Duration::from_secs(30));
        let (b, c) = ("b".repeat(64), "c".repeat(64));

        // The order names the version; the answer has the main file and the version in force when it is given.
        let client = tokio::spawn(ask(path.clone(), reload_request(b'b')));
        let Some(Order::Reload(order)) = control.orders.recv().await else {
            panic!("no reload order");
        };
        assert_eq!(order.managed(), wanted);
        control.hold_reload(order);
        control.reload_ended(Ok(()), &next, &log);
        assert_eq!(
            client.await.unwrap(),
            format!(
                "{{\"result\":\"replaced\",\"config\":\"{}\",\"managed\":\"{b}\"}}\n",
                "ab".repeat(32)
            )
        );

        // A sentence is written as JSON writes a string: a quote, a backslash and a control character are escaped.
        let client = tokio::spawn(ask(path.clone(), reload_request(b'c')));
        let Some(Order::Reload(order)) = control.orders.recv().await else {
            panic!("no reload order");
        };
        control.hold_reload(order);
        let detail = "a \"quoted\" \\ name\u{1}";
        let refusal = Refusal {
            reason: Reason::Tls,
            detail: detail.to_owned(),
        };
        control.reload_ended(Err(refusal), &next, &log);
        let line = client.await.unwrap();
        assert_eq!(
            line,
            format!(
                "{{\"result\":\"refused\",\"reason\":\"tls\",\"detail\":\"a \\\"quoted\\\" \\\\ name\\u0001\",\"managed\":\"{b}\"}}\n"
            )
        );
        let read: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(read["detail"], detail);

        // A reading that no order asked for (SIGHUP) answers nobody; a busy answer of the main loop has no detail and
        // names the version in force, or `null`.
        control.reload_ended(Ok(()), &next, &log);
        let client = tokio::spawn(ask(path.clone(), reload_request(b'c')));
        let Some(Order::Reload(order)) = control.orders.recv().await else {
            panic!("no reload order");
        };
        order.finish(Reloaded::Busy("starting"), &unused(), &log);
        assert_eq!(
            client.await.unwrap(),
            "{\"result\":\"busy\",\"reason\":\"starting\",\"managed\":null}\n"
        );
        assert_eq!(
            lines.texts(),
            [
                format!("control: reload {b}: replaced"),
                format!("control: reload {c}: refused (tls)"),
                format!("control: reload {c}: busy (starting)"),
            ]
        );
    });
}

#[test]
fn a_reload_is_waited_for_as_long_as_the_setup_in_force_may_look_names_up_and_the_margin() {
    runtime().block_on(async {
        let dir = scratch();
        let path = dir.path().join("c.sock");
        let (log, lines) = recording();
        // A switch would be told after 100 ms; a reading of this setup only after 1 ms and the margin.
        let (mut control, _changes) = serving(
            &path,
            Duration::from_millis(100),
            setup(Some([0x11; 32]), Duration::from_millis(1)),
            &log,
        );
        let a = "11".repeat(32);
        let busy = |reason: &str| {
            format!("{{\"result\":\"busy\",\"reason\":\"{reason}\",\"managed\":\"{a}\"}}\n")
        };
        let started = tokio::time::Instant::now();
        let client = tokio::spawn(ask(path.clone(), reload_request(b'b')));
        let Some(Order::Reload(order)) = control.orders.recv().await else {
            panic!("no reload order");
        };
        assert_eq!(client.await.unwrap(), busy("reload under way"));
        let waited = started.elapsed();
        assert!(
            waited >= SWITCH_MARGIN && waited < SWITCH_MARGIN + Duration::from_secs(10),
            "waited {waited:?}"
        );
        // The order ends later: it gets its second line, and nobody reads the answer.
        order.finish(Reloaded::Replaced, &unused(), &log);
        // An order that is dropped without an answer is the stop.
        let client = tokio::spawn(ask(path.clone(), reload_request(b'b')));
        let Some(Order::Reload(order)) = control.orders.recv().await else {
            panic!("no reload order");
        };
        drop(order);
        assert_eq!(client.await.unwrap(), busy("stopping"));
        let b = "b".repeat(64);
        assert_eq!(
            lines.texts(),
            [
                format!("control: reload {b}: busy (reload under way)"),
                format!("control: reload {b}: replaced"),
                format!("control: reload {b}: busy (stopping)"),
            ]
        );
    });
}

/// The state of the server at `index` of a group, for the pages that the tests make.
fn server_state(index: usize) -> ServerState {
    ServerState {
        index,
        address: "127.0.0.1:9000".parse().unwrap(),
        weight: 1,
        weight_override: None,
        backup: false,
        max_fails: 1,
        fail_timeout_ms: 10_000,
        drain: false,
        usable: true,
        excluded_ms: 0,
        fails: 0,
        in_progress: 2,
        health: None,
    }
}

fn group_state(name: &str, servers: usize) -> GroupState<'_> {
    GroupState {
        name,
        balance: "round_robin",
        servers: (0..servers).map(server_state).collect(),
    }
}

/// The setup that an answer was read from: the file `ab` 32 times, no managed version, the 5th replacement, 1.234 s.
fn mark() -> Mark {
    Mark {
        config: "ab".repeat(32),
        managed: None,
        replaced: 5,
        uptime_ms: 1_234,
    }
}

#[test]
fn the_questions_about_the_groups_have_their_keys_and_a_page_that_is_a_whole_number_below_64() {
    let read = |line: &str| parse(line.as_bytes());
    assert_eq!(
        read(r#"{"op":"upstreams","page":0}"#),
        Ok(Ask::Upstreams(0))
    );
    assert_eq!(
        read(r#"{"op":"upstreams","page":63}"#),
        Ok(Ask::Upstreams(63))
    );
    let Ok(Ask::Servers(group, page)) = read(r#"{"op":"servers","group":"main-1_a","page":7}"#)
    else {
        panic!("not a question about the servers");
    };
    assert_eq!((group.as_str(), page), ("main-1_a", 7));
    let longest = format!(
        r#"{{"op":"servers","group":"{}","page":0}}"#,
        "a".repeat(64)
    );
    assert!(matches!(read(&longest), Ok(Ask::Servers(..))));

    // A page of 64 is told so; a number with a sign is not read.
    assert_eq!(read(r#"{"op":"upstreams","page":64}"#), Err("bad page"));
    assert_eq!(
        read(r#"{"op":"upstreams","page":-1}"#),
        Err("malformed request")
    );
    // A group has the form of the name of a group; when both are wrong the group is told first.
    let long = format!(
        r#"{{"op":"servers","group":"{}","page":0}}"#,
        "a".repeat(65)
    );
    assert_eq!(read(&long), Err("bad group"));
    // The name of the way to the admin process is not of that form: it cannot be asked for.
    assert_eq!(
        read(r#"{"op":"servers","group":"admin route","page":64}"#),
        Err("bad group")
    );
    assert_eq!(
        read(r#"{"op":"servers","group":"main","page":64}"#),
        Err("bad page")
    );
    // Each op has its keys and no others.
    for line in [
        r#"{"op":"upstreams"}"#,
        r#"{"op":"upstreams","page":0,"group":"main"}"#,
        r#"{"op":"servers","page":0}"#,
        r#"{"op":"servers","group":"main"}"#,
        r#"{"op":"status","page":0}"#,
        r#"{"op":"status","group":"main"}"#,
        r#"{"op":"switch","page":0,"expect":"a"}"#,
    ] {
        assert_eq!(read(line), Err("malformed request"), "{line}");
    }
    // The line that a proxy of an older version writes for a line with `page` or `group`: its reading knew four keys
    // only and refused the rest before it looked at the op.
    assert_eq!(
        Answer::Error("malformed request").line(),
        "{\"result\":\"error\",\"reason\":\"malformed request\"}\n"
    );
}

#[test]
fn the_groups_and_the_servers_are_answered_by_page_with_the_counts_of_all_of_them_and_the_setup_they_were_read_from()
 {
    let names: Vec<String> = (0..20).map(|n| format!("group{n}")).collect();
    let states = || names.iter().map(|name| group_state(name, 1));
    let answer = |page: u8| Answer::upstreams(page, 20, states(), mark()).line();
    let listed = |page: u8| -> Value { serde_json::from_str(&answer(page)).unwrap() };
    // 16 groups to a page, then the rest, then none, with the counts right.
    for (page, first, count) in [
        (0, "group0", 16),
        (1, "group16", 4),
        (2, "", 0),
        (63, "", 0),
    ] {
        let line = listed(page);
        assert_eq!(
            (line["groups"].as_u64(), line["pages"].as_u64()),
            (Some(20), Some(2))
        );
        assert_eq!(line["page"], page);
        let groups = line["upstreams"].as_array().unwrap();
        assert_eq!(groups.len(), count, "page {page}");
        if count > 0 {
            assert_eq!(groups[0]["name"], first);
        }
    }
    // One group with a server: the keys are in the order of the answer, and so are the figures.
    let one = group_state("main", 1);
    assert_eq!(
        Answer::upstreams(0, 1, std::iter::once(one.clone()), mark()).line(),
        format!(
            "{{\"groups\":1,\"pages\":1,\"page\":0,\"config\":\"{0}\",\"managed\":null,\"replaced\":5,\"uptime_ms\":1234,\"upstreams\":[{{\"name\":\"main\",\"balance\":\"round_robin\",\"servers\":1,\"usable\":1,\"in_progress\":2}}]}}\n",
            "ab".repeat(32)
        )
    );
    assert_eq!(
        Answer::servers(0, &one, mark()).line(),
        format!(
            "{{\"group\":\"main\",\"balance\":\"round_robin\",\"servers\":1,\"pages\":1,\"page\":0,\"config\":\"{0}\",\"managed\":null,\"replaced\":5,\"uptime_ms\":1234,\"entries\":[{{\"index\":0,\"address\":\"127.0.0.1:9000\",\"weight\":1,\"weight_override\":null,\"backup\":false,\"max_fails\":1,\"fail_timeout_ms\":10000,\"drain\":false,\"usable\":true,\"excluded_ms\":0,\"fails\":0,\"in_progress\":2,\"health\":null}}]}}\n",
            "ab".repeat(32)
        )
    );
    // A server of a group with `health` tells what the checks found: one that was not checked yet has nothing but
    // `down` and `streak`, and one that was has the rest.
    let health = |checked: Option<(u16, &'static str, u64)>| HealthState {
        down: checked.is_some(),
        streak: 3,
        status: checked.map(|(status, _, _)| status),
        reason: checked.map(|(_, reason, _)| reason),
        checked_ms: checked.map(|(_, _, ms)| ms),
    };
    let mut watched = group_state("main", 2);
    watched.servers[0].health = Some(health(None));
    watched.servers[1].health = Some(health(Some((500, "status", 1_250))));
    let line = Answer::servers(0, &watched, mark()).line();
    assert!(
        line.contains("\"health\":{\"down\":false,\"streak\":3,\"status\":null,\"reason\":null,\"checked_ms\":null}}"),
        "{line}"
    );
    assert!(
        line.contains("\"health\":{\"down\":true,\"streak\":3,\"status\":500,\"reason\":\"status\",\"checked_ms\":1250}}"),
        "{line}"
    );

    // 7 servers to a page, in the order of the group.
    let many = group_state("many", 10);
    let page = |page: u8| -> Value {
        serde_json::from_str(&Answer::servers(page, &many, mark()).line()).unwrap()
    };
    for (number, first, count) in [(0, 0, 7), (1, 7, 3), (2, 0, 0), (63, 0, 0)] {
        let line = page(number);
        assert_eq!(
            (line["servers"].as_u64(), line["pages"].as_u64()),
            (Some(10), Some(2))
        );
        let entries = line["entries"].as_array().unwrap();
        assert_eq!(entries.len(), count, "page {number}");
        if count > 0 {
            assert_eq!(entries[0]["index"], first);
        }
    }
    // A managed version is told in 64 digits.
    let managed = Mark {
        managed: Some("cd".repeat(32)),
        ..mark()
    };
    let line: Value = serde_json::from_str(&Answer::servers(0, &one, managed).line()).unwrap();
    assert_eq!(line["managed"], "cd".repeat(32));
}

#[test]
fn a_page_with_every_field_at_its_greatest_value_is_no_longer_than_a_line_may_be() {
    let name = "g".repeat(64);
    let far = SocketAddr::V6(SocketAddrV6::new(
        Ipv6Addr::from(u128::MAX),
        u16::MAX,
        0,
        u32::MAX,
    ));
    let largest = ServerState {
        index: usize::MAX,
        address: far,
        weight: i64::MAX,
        weight_override: Some(i64::MAX),
        backup: false,
        max_fails: u32::MAX,
        fail_timeout_ms: u64::MAX,
        drain: false,
        usable: false,
        excluded_ms: u64::MAX,
        fails: u32::MAX,
        in_progress: u64::MAX,
        // The longest word of a reason has 7 letters.
        health: Some(HealthState {
            down: false,
            streak: u32::MAX,
            status: Some(u16::MAX),
            reason: Some("invalid"),
            checked_ms: Some(u64::MAX),
        }),
    };
    let mark = Mark {
        config: "f".repeat(64),
        managed: Some("f".repeat(64)),
        replaced: u64::MAX,
        uptime_ms: u64::MAX,
    };
    // 8 servers would be 4096 bytes and more: a page of the servers has 7.
    let group = GroupState {
        name: &name,
        balance: "round_robin",
        servers: vec![largest.clone(); 8],
    };
    let servers = Answer::servers(0, &group, mark.clone()).line();
    assert!(servers.len() <= LINE_MAX, "{} bytes", servers.len());
    // 16 groups of 64 servers that can all be chosen and have the greatest figures, at page 63: the groups before the
    // page are passed over.
    let usable = ServerState {
        usable: true,
        ..largest
    };
    let big = GroupState {
        name: &name,
        balance: "round_robin",
        servers: vec![usable; 64],
    };
    let groups = Answer::upstreams(63, 64, std::iter::repeat_n(big, 64 * 16), mark).line();
    assert!(groups.len() <= LINE_MAX, "{} bytes", groups.len());
    // The page that the largest row is on is full: both have all the rows that a page may.
    assert_eq!(servers.matches("\"index\"").count(), 7);
    assert_eq!(groups.matches("\"name\"").count(), 16);
}

#[test]
fn a_question_about_the_groups_goes_to_the_main_loop_and_is_answered_by_it_or_told_no_answer() {
    runtime().block_on(async {
        let dir = scratch();
        let path = dir.path().join("c.sock");
        let (log, lines) = recording();
        let (mut control, _changes) = serving(&path, Duration::from_secs(30), unused(), &log);

        let client = tokio::spawn(ask(
            path.clone(),
            b"{\"op\":\"upstreams\",\"page\":2}\n".to_vec(),
        ));
        let Some(Order::Upstreams(page, reply)) = control.orders.recv().await else {
            panic!("no order for the groups");
        };
        assert_eq!(page, 2);
        let one = group_state("main", 1);
        let answer = Answer::upstreams(page, 1, std::iter::once(one.clone()), mark());
        let line = answer.line();
        reply.send(answer).unwrap();
        assert_eq!(client.await.unwrap(), line);

        let client = tokio::spawn(ask(
            path.clone(),
            b"{\"op\":\"servers\",\"group\":\"main\",\"page\":1}\n".to_vec(),
        ));
        let Some(Order::Servers(group, page, reply)) = control.orders.recv().await else {
            panic!("no order for the servers");
        };
        assert_eq!((group.as_str(), page), ("main", 1));
        reply.send(Answer::Error("unknown group")).unwrap();
        assert_eq!(
            client.await.unwrap(),
            "{\"result\":\"error\",\"reason\":\"unknown group\"}\n"
        );

        // The main loop that drops the order (it is stopping) leaves the client with `no answer`.
        let client = tokio::spawn(ask(
            path.clone(),
            b"{\"op\":\"upstreams\",\"page\":0}\n".to_vec(),
        ));
        let Some(Order::Upstreams(_, reply)) = control.orders.recv().await else {
            panic!("no order for the groups");
        };
        drop(reply);
        assert_eq!(
            client.await.unwrap(),
            "{\"result\":\"error\",\"reason\":\"no answer\"}\n"
        );
        // They write no record line.
        assert!(lines.texts().is_empty());
    });
}

/// The line of an order of `op` on the server at place 2 of the group `main`, which has the address `[::1]:9001`, as
/// the 5th reading of the configuration left it, with `more` after the keys (each starts with a comma).
fn operate_line(op: &str, more: &str) -> String {
    format!(r#"{{"op":"{op}","group":"main","index":2,"address":"[::1]:9001","replaced":5{more}}}"#)
}

#[test]
fn the_orders_on_a_server_have_their_keys_and_values_in_range_and_a_missing_weight_is_not_a_null_one()
 {
    let read = |line: &str| parse(line.as_bytes());
    let operation = |change: Change| {
        Ok(Ask::Operate(Operation {
            group: GroupName::parse("main").unwrap(),
            index: 2,
            address: "[::1]:9001".parse().unwrap(),
            replaced: 5,
            change,
        }))
    };
    assert_eq!(
        read(&operate_line("drain", r#","drain":true"#)),
        operation(Change::Drain(true))
    );
    assert_eq!(
        read(&operate_line("drain", r#","drain":false"#)),
        operation(Change::Drain(false))
    );
    assert_eq!(read(&operate_line("clear", "")), operation(Change::Clear));
    // A weight is 1 to 100, and `null` takes it away.
    for (text, weight) in [
        ("1", Weight::new(1)),
        ("100", Weight::new(100)),
        ("null", None),
    ] {
        assert_eq!(
            read(&operate_line("weight", &format!(",\"weight\":{text}"))),
            operation(Change::Weight(weight)),
            "{text}"
        );
    }
    for text in ["0", "101", "256"] {
        let line = operate_line("weight", &format!(",\"weight\":{text}"));
        assert_eq!(read(&line), Err("bad weight"), "{text}");
    }
    // The place of a server is 0 to 63; as a page, a number with a sign or a fraction, or text, is not read.
    let place = |index: &str| {
        operate_line("clear", "").replace("\"index\":2", &format!("\"index\":{index}"))
    };
    assert!(matches!(read(&place("0")), Ok(Ask::Operate(_))));
    assert!(matches!(read(&place("63")), Ok(Ask::Operate(_))));
    assert_eq!(read(&place("64")), Err("bad index"));
    for text in ["-1", "1.5", "\"1\""] {
        assert_eq!(read(&place(text)), Err("malformed request"), "{text}");
    }
    let mut address = operate_line("clear", "");
    address = address.replace("[::1]:9001", "localhost:80");
    assert_eq!(read(&address), Err("bad address"));
    assert_eq!(
        read(&operate_line("clear", "").replace("main", "admin route")),
        Err("bad group")
    );
    // When several values are wrong, the group is told first, then the place, the address and the weight.
    let wrong = |group: &str, index: u32, address: &str, weight: u32| {
        format!(
            r#"{{"op":"weight","group":"{group}","index":{index},"address":"{address}","replaced":5,"weight":{weight}}}"#
        )
    };
    assert_eq!(read(&wrong("a b", 64, "x", 0)), Err("bad group"));
    assert_eq!(read(&wrong("main", 64, "x", 0)), Err("bad index"));
    assert_eq!(read(&wrong("main", 2, "x", 0)), Err("bad address"));
    assert_eq!(read(&wrong("main", 2, "[::1]:1", 0)), Err("bad weight"));
    // Each op has all its keys and no others. A `weight` order without `weight` does not take the weight away.
    for line in [
        operate_line("weight", ""),
        operate_line("drain", ""),
        operate_line("drain", r#","weight":null"#),
        // A `drain` of `null` is there, and is no `true` or `false`, and no other op has the key.
        operate_line("drain", r#","drain":null"#),
        operate_line("clear", r#","drain":null"#),
        operate_line("weight", r#","drain":null,"weight":5"#),
        operate_line("drain", r#","drain":true,"weight":5"#),
        operate_line("weight", r#","drain":true"#),
        operate_line("weight", r#","weight":5,"drain":true"#),
        operate_line("clear", r#","drain":true"#),
        operate_line("clear", r#","weight":null"#),
        operate_line("clear", r#","x":1"#),
        operate_line("clear", "").replace(r#","replaced":5"#, ""),
        operate_line("clear", "").replace(r#","group":"main""#, ""),
        operate_line("clear", "").replace(r#","index":2"#, ""),
        operate_line("clear", "").replace(r#","address":"[::1]:9001""#, ""),
        operate_line("clear", "").replace(r#","replaced":5"#, r#","replaced":-1"#),
        operate_line("clear", r#","page":0"#),
        operate_line("clear", r#","expect":"a""#),
        r#"{"op":"status","index":2}"#.to_owned(),
        r#"{"op":"upstreams","page":0,"replaced":5}"#.to_owned(),
    ] {
        assert_eq!(read(&line), Err("malformed request"), "{line}");
    }
    assert_eq!(read(r#"{"op":"restart","index":2}"#), Err("unknown op"));
}

#[test]
fn an_operation_goes_to_the_main_loop_which_answers_and_records_it_and_one_nobody_waits_for_is_abandoned()
 {
    runtime().block_on(async {
        let dir = scratch();
        let path = dir.path().join("c.sock");
        let (log, lines) = recording();
        let (mut control, _changes) = serving(&path, Duration::from_secs(30), unused(), &log);
        let line = |op: &str, more: &str| format!("{}\n", operate_line(op, more)).into_bytes();
        let next = |order: Option<Order>| match order {
            Some(Order::Operate(order)) => order,
            _ => panic!("no order for a server"),
        };

        // Done: the order holds what the line said, and the answer has the number of readings.
        let client = tokio::spawn(ask(path.clone(), line("drain", r#","drain":true"#)));
        let order = next(control.orders.recv().await);
        let operation = order.operation();
        assert_eq!(
            (
                operation.group.as_str(),
                operation.index,
                operation.address,
                operation.replaced
            ),
            ("main", 2, "[::1]:9001".parse().unwrap(), 5)
        );
        assert_eq!(operation.change, Change::Drain(true));
        assert!(!order.abandoned());
        order.finish(Operated::Done(5), &log);
        assert_eq!(
            client.await.unwrap(),
            "{\"result\":\"done\",\"replaced\":5}\n"
        );

        // Refused, with the word of the reason.
        let client = tokio::spawn(ask(path.clone(), line("weight", r#","weight":null"#)));
        let order = next(control.orders.recv().await);
        assert_eq!(order.operation().change, Change::Weight(None));
        order.finish(Operated::Refused("server changed"), &log);
        assert_eq!(
            client.await.unwrap(),
            "{\"result\":\"refused\",\"reason\":\"server changed\"}\n"
        );
        let client = tokio::spawn(ask(path.clone(), line("clear", "")));
        next(control.orders.recv().await).finish(Operated::Refused("configuration changed"), &log);
        assert_eq!(
            client.await.unwrap(),
            "{\"result\":\"refused\",\"reason\":\"configuration changed\"}\n"
        );

        // An order that is dropped without an answer is the stop.
        let client = tokio::spawn(ask(path.clone(), line("weight", r#","weight":7"#)));
        drop(next(control.orders.recv().await));
        assert_eq!(
            client.await.unwrap(),
            "{\"result\":\"busy\",\"reason\":\"stopping\"}\n"
        );

        // An order that is not answered in time is told busy, and nobody waits for it any more: the main loop that
        // takes it later sees that, and writes `dropped`.
        let client = tokio::spawn(ask(path.clone(), line("clear", "")));
        let order = next(control.orders.recv().await);
        assert_eq!(
            client.await.unwrap(),
            "{\"result\":\"busy\",\"reason\":\"no answer\"}\n"
        );
        assert!(order.abandoned());
        order.dropped(&log);

        let place = "upstream main server 2 [::1]:9001";
        assert_eq!(
            lines.texts(),
            [
                format!("control: drain {place}: on (done)"),
                format!("control: weight {place}: none (refused server changed)"),
                format!("control: clear {place}: (refused configuration changed)"),
                format!("control: weight {place}: 7 (busy stopping)"),
                format!("control: clear {place}: (busy no answer)"),
                format!("control: clear {place}: (dropped)"),
            ]
        );
    });
}
