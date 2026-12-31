use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::SystemTime;

use bytes::Bytes;
use http::HeaderMap;
use http::header::{CONTENT_TYPE, HeaderValue};
use serde_json::Value;
use tukuyomi_kernel::{Engine, Matched};

use super::*;
use crate::acme::base64;
use crate::admin::audit::Append;
use crate::admin::file_store::FileAdminStore;
use crate::admin::file_store::tests::{TestDir, scratch};
use crate::admin::waf::history::{Activation, Ended, Kind};
use crate::config::Keep;
use crate::inbound::conn::probe::Terms;
use crate::log;
use crate::log::sink::RecordFile;
use crate::policy::reputation::Store;
use crate::rules::bundle::{Bundle, BundlePath, Fingerprint, Mode, hex};
use crate::rules::file_store::FileStore;
use crate::rules::routes::Routes;
use crate::rules::store::{NOT_EXPECTED, Staged};
use crate::rules::trial::{Failed, Finish};
use crate::rules::tryout::{Case, Decided, Fate, Ran};

const CX: Cx<'static> = Cx {
    id: "0123456789abcdef-1",
    client: IpAddr::V4(Ipv4Addr::LOCALHOST),
};
const WAITS: Waits = Waits {
    ready: Duration::from_secs(1),
    inspect: Duration::from_secs(1),
    stop: Duration::from_secs(1),
    slice: Duration::from_millis(20),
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

// ---- the proxy, as far as its control socket goes ----

#[derive(Clone, Copy, PartialEq, Eq)]
enum Behavior {
    /// Switches at once.
    Switch,
    Refuse,
    /// Says `busy` and switches 400 ms later.
    Busy,
    /// As `Busy`, and closes the next two connections without a word.
    BusyDeaf,
    /// Says `busy` and never switches.
    Lost,
    /// Says `busy` and goes away.
    Gone,
}

/// What to do when the proxy is asked for its state, once.
type Hook = Box<dyn FnOnce() + Send>;

struct Proxy {
    /// The generation that serves Coraza, which the proxy runs from the start.
    serving: Arc<Mutex<Fingerprint>>,
    /// The generation that serves ModSecurity, and whether the proxy runs that engine.
    modsecurity: Arc<Mutex<Fingerprint>>,
    runs_modsecurity: Arc<AtomicBool>,
    /// The engine of each order, by the word of the order.
    engines_asked: Arc<Mutex<Vec<String>>>,
    /// A proxy of an older version: it does not send its engines.
    old: Arc<AtomicBool>,
    /// The value of `reputation` in its state, as the text of JSON; none for a proxy that has no reputation store.
    reputation: Arc<Mutex<Option<String>>>,
    behavior: Arc<Mutex<Behavior>>,
    orders: Arc<Mutex<Vec<Fingerprint>>>,
    /// The next connections, that many, are closed without a word, as the proxy does when its places are taken.
    closing: Arc<AtomicUsize>,
    /// Runs when the state is asked for the next time.
    hook: Arc<Mutex<Option<Hook>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Proxy {
    fn start(path: &Path) -> Proxy {
        let listener = UnixListener::bind(path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut proxy = Proxy {
            serving: Arc::new(Mutex::new(Fingerprint::of(b"none"))),
            modsecurity: Arc::new(Mutex::new(Fingerprint::of(b"none"))),
            runs_modsecurity: Arc::new(AtomicBool::new(false)),
            engines_asked: Arc::new(Mutex::new(Vec::new())),
            old: Arc::new(AtomicBool::new(false)),
            reputation: Arc::new(Mutex::new(None)),
            behavior: Arc::new(Mutex::new(Behavior::Switch)),
            orders: Arc::new(Mutex::new(Vec::new())),
            closing: Arc::new(AtomicUsize::new(0)),
            hook: Arc::new(Mutex::new(None)),
            stop: Arc::new(AtomicBool::new(false)),
            thread: None,
        };
        let (serving, behavior, orders, stop) = (
            proxy.serving.clone(),
            proxy.behavior.clone(),
            proxy.orders.clone(),
            proxy.stop.clone(),
        );
        let (modsecurity, runs_modsecurity, engines_asked, old) = (
            proxy.modsecurity.clone(),
            proxy.runs_modsecurity.clone(),
            proxy.engines_asked.clone(),
            proxy.old.clone(),
        );
        let (closing, hook) = (proxy.closing.clone(), proxy.hook.clone());
        let reputation = proxy.reputation.clone();
        let pending = Arc::new(AtomicBool::new(false));
        let thread = thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let Ok((mut sock, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(5));
                    continue;
                };
                if closing.load(Ordering::SeqCst) > 0 {
                    closing.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                sock.set_nonblocking(false).unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut line = String::new();
                if BufReader::new(sock.try_clone().unwrap())
                    .read_line(&mut line)
                    .is_err()
                {
                    continue;
                }
                let ask: Value = serde_json::from_str(&line).unwrap();
                let current = *serving.lock().unwrap();
                let mut gone = false;
                let answer = if ask["op"] == "status" {
                    let hooked = hook.lock().unwrap().take();
                    if let Some(hooked) = hooked {
                        hooked();
                    }
                    let engines = if old.load(Ordering::SeqCst) {
                        String::new()
                    } else {
                        let mut list = format!(
                            r#"{{"engine":"coraza","generation":"{}","mode":"block","phase":"ready"}}"#,
                            current.hex()
                        );
                        if runs_modsecurity.load(Ordering::SeqCst) {
                            list.push_str(&format!(
                                r#",{{"engine":"modsecurity","generation":"{}","mode":"block","phase":"ready"}}"#,
                                modsecurity.lock().unwrap().hex()
                            ));
                        }
                        format!(r#","engines":[{list}]"#)
                    };
                    let reputation = reputation
                        .lock()
                        .unwrap()
                        .as_ref()
                        .map_or_else(String::new, |said| format!(r#","reputation":{said}"#));
                    format!(
                        r#"{{"generation":"{}","mode":"block","engine":"coraza","phase":"ready","switching":{},"ready":true{reputation}{engines}}}"#,
                        current.hex(),
                        pending.load(Ordering::SeqCst)
                    )
                } else {
                    let expect =
                        Fingerprint::from_hex(ask["expect"].as_str().unwrap().as_bytes()).unwrap();
                    orders.lock().unwrap().push(expect);
                    let engine = ask["engine"].as_str().unwrap().to_owned();
                    engines_asked.lock().unwrap().push(engine.clone());
                    // The engine that is ordered: its generation and whether it runs.
                    let (slot, runs) = if engine == "modsecurity" {
                        (modsecurity.clone(), runs_modsecurity.clone())
                    } else {
                        (serving.clone(), Arc::new(AtomicBool::new(true)))
                    };
                    let current = *slot.lock().unwrap();
                    let running = runs.load(Ordering::SeqCst);
                    let behavior = *behavior.lock().unwrap();
                    let (result, now) = if behavior == Behavior::Refuse {
                        ("refused", running.then_some(current))
                    } else if running && expect == current {
                        ("unchanged", Some(current))
                    } else if behavior == Behavior::Switch {
                        *slot.lock().unwrap() = expect;
                        runs.store(true, Ordering::SeqCst);
                        ("switched", Some(expect))
                    } else {
                        gone = behavior == Behavior::Gone;
                        if matches!(behavior, Behavior::Busy | Behavior::BusyDeaf) {
                            if behavior == Behavior::BusyDeaf {
                                closing.store(2, Ordering::SeqCst);
                            }
                            pending.store(true, Ordering::SeqCst);
                            let (slot, runs, pending) =
                                (slot.clone(), runs.clone(), pending.clone());
                            thread::spawn(move || {
                                thread::sleep(Duration::from_millis(400));
                                *slot.lock().unwrap() = expect;
                                runs.store(true, Ordering::SeqCst);
                                pending.store(false, Ordering::SeqCst);
                            });
                        }
                        ("busy", running.then_some(current))
                    };
                    let now =
                        now.map_or_else(|| "null".to_owned(), |now| format!("\"{}\"", now.hex()));
                    format!(r#"{{"result":"{result}","generation":{now}}}"#)
                };
                let _ = sock.write_all(format!("{answer}\n").as_bytes());
                if gone {
                    break;
                }
            }
        });
        proxy.thread = Some(thread);
        proxy
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            thread.join().unwrap();
        }
    }
}

// ---- the trial, the audit log and the rig ----

struct FakeTrial {
    fail: Arc<Mutex<Option<Failed>>>,
    runs: Arc<AtomicUsize>,
    /// The engine and the mode of each trial that was run.
    tried: Arc<Mutex<Vec<(Engine, Mode)>>>,
    /// The configuration has an inspector for ModSecurity.
    modsecurity: Arc<AtomicBool>,
    /// What the runs of the tries did, and what they are told to do.
    trying: Arc<Mutex<TryLog>>,
}

/// The runs of the tries that the fake made: the directory, the fingerprint and the number of the requests of each (with whether the
/// directory was there), and what the next ones are told to do.
#[derive(Default)]
struct TryLog {
    runs: Vec<(PathBuf, Fingerprint, usize, bool)>,
    /// The engine of each run.
    engines: Vec<Engine>,
    /// The run with this number (from 0) ends with a process or a directory that is left.
    unclean: Option<usize>,
    /// The run with this number (from 0) fails with this.
    fail: Option<(usize, Failed)>,
    /// Runs at the start of the first run.
    hook: Option<Hook>,
    /// The first run, which is the one of the base, finds every request blocked; the others find none.
    block_base: bool,
}

impl Trial for FakeTrial {
    /// As the configuration is: Coraza has its inspector, `kernel.inspector`, and ModSecurity has none in
    /// `kernel.engines` unless the test says so.
    fn usable(&self, engine: Engine) -> Result<(), &'static str> {
        match engine {
            Engine::Coraza => Ok(()),
            Engine::ModSecurity if self.modsecurity.load(Ordering::SeqCst) => Ok(()),
            Engine::ModSecurity => {
                Err("kernel.engines has no inspector for the engine of the generation")
            }
        }
    }

    fn run(
        &self,
        _: &Staged,
        _: bool,
        engine: Engine,
        mode: Mode,
        stop: &AtomicBool,
    ) -> Result<Finish, &'static str> {
        self.runs.fetch_add(1, Ordering::SeqCst);
        self.tried.lock().unwrap().push((engine, mode));
        let result = match *self.fail.lock().unwrap() {
            _ if stop.load(Ordering::SeqCst) => Err(Failed::Interrupted),
            Some(failed) => Err(failed),
            None => Ok(Vec::new()),
        };
        Ok(Finish {
            result,
            detail: None,
            clean: true,
        })
    }

    fn tryout(
        &self,
        dir: &Path,
        fingerprint: Fingerprint,
        engine: Engine,
        _: Mode,
        _: &Routes,
        cases: &[Case],
        stop: &AtomicBool,
    ) -> Result<Ran, &'static str> {
        let mut log = self.trying.lock().unwrap();
        let at = log.runs.len();
        log.engines.push(engine);
        log.runs
            .push((dir.to_path_buf(), fingerprint, cases.len(), dir.is_dir()));
        let hook = log.hook.take();
        let fail = log
            .fail
            .take_if(|(number, _)| *number == at)
            .map(|(_, failed)| failed);
        let block = log.block_base && at == 0;
        let clean = log.unclean != Some(at);
        drop(log);
        if let Some(hook) = hook {
            hook();
        }
        let result = match fail {
            _ if stop.load(Ordering::SeqCst) => Err(Failed::Interrupted),
            Some(failed) => Err(failed),
            None => Ok(vec![
                if block {
                    Fate::Judged(
                        Decided::Block {
                            rule_id: 949110,
                            status: 403,
                        },
                        Matched::NONE,
                    )
                } else {
                    Fate::Judged(Decided::Allow, Matched::NONE)
                };
                cases.len()
            ]),
        };
        Ok(Ran {
            result,
            detail: None,
            clean,
        })
    }
}

/// An audit sink that writes the file and takes nothing while `fail` is set.
struct Sink {
    fail: Arc<AtomicBool>,
    file: RecordFile,
}

impl Append for Sink {
    fn append(&mut self, line: &[u8]) -> bool {
        !self.fail.load(Ordering::SeqCst) && Append::append(&mut self.file, line)
    }
}

struct Rig {
    waf: Waf,
    dir: TestDir,
    /// The directory of the control socket, apart from `dir` so that the path of the socket stays short.
    _ctl: TestDir,
    audit: Arc<AuditLog>,
    admin: Arc<FileAdminStore>,
    audit_fails: Arc<AtomicBool>,
    trial_fails: Arc<Mutex<Option<Failed>>>,
    runs: Arc<AtomicUsize>,
    tried: Arc<Mutex<Vec<(Engine, Mode)>>>,
    modsecurity: Arc<AtomicBool>,
    trying: Arc<Mutex<TryLog>>,
    proxy: Option<Proxy>,
}

fn rig(with_proxy: bool) -> Rig {
    rig_with(with_proxy, None, Engine::Coraza)
}

fn rig_with(with_proxy: bool, records: Option<Records>, default_engine: Engine) -> Rig {
    let dir = scratch();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dir.path().join("rules"))
        .unwrap();
    let admin_dir = dir.path().join("admin");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&admin_dir)
        .unwrap();
    let admin = Arc::new(FileAdminStore::open(&admin_dir).unwrap());
    let audit_dir = admin_dir.join("audit");
    let audit_fails = Arc::new(AtomicBool::new(false));
    let sink = Sink {
        fail: audit_fails.clone(),
        file: RecordFile::open_in("audit", &audit_dir, 1 << 20, 2).unwrap(),
    };
    let (logger, _) = log::recording();
    let audit = Arc::new(AuditLog::with_sink(Box::new(sink), &audit_dir, logger));
    let (trial_fails, runs) = (Arc::new(Mutex::new(None)), Arc::new(AtomicUsize::new(0)));
    let tried = Arc::new(Mutex::new(Vec::new()));
    let ctl = scratch();
    let socket = ctl.path().join("c.sock");
    let proxy = with_proxy.then(|| Proxy::start(&socket));
    let rules = StoreConfig::File {
        dir: dir.path().join("rules"),
    };
    let config = Config {
        rules: &rules,
        control: &socket,
        crs_dir: None,
        records: records.as_ref(),
        waits: WAITS,
        terms: Terms {
            max_head_bytes: 8192,
            max_body: 1 << 20,
            inspect_body: 16384,
        },
        default_engine,
        notifications: None,
        reputation: None,
    };
    let modsecurity = Arc::new(AtomicBool::new(false));
    let trying = Arc::new(Mutex::new(TryLog::default()));
    let trial = FakeTrial {
        fail: trial_fails.clone(),
        runs: runs.clone(),
        tried: tried.clone(),
        modsecurity: modsecurity.clone(),
        trying: trying.clone(),
    };
    let waf = Waf::new(config, admin.clone(), audit.clone(), Box::new(trial));
    Rig {
        waf,
        dir,
        _ctl: ctl,
        audit,
        admin,
        audit_fails,
        trial_fails,
        runs,
        tried,
        modsecurity,
        trying,
        proxy,
    }
}

fn bundle(engine: Engine, n: u32, mode: Mode, routes: Routes) -> Bundle {
    let path = BundlePath::parse("rules/r.conf").unwrap();
    Bundle::new(
        engine,
        mode,
        vec![(path.clone(), format!("SecDebugLogLevel {n}\n").into_bytes())],
        vec![path],
        routes,
    )
    .unwrap()
}

fn b64(data: &[u8]) -> String {
    let text = base64::url(data).replace('-', "+").replace('_', "/");
    format!("{text}{}", "=".repeat((4 - text.len() % 4) % 4))
}

impl Rig {
    fn store(&self) -> FileStore {
        FileStore::open(&self.dir.path().join("rules")).unwrap()
    }

    /// A generation whose rule file differs by `n`.
    fn make(&self, n: u32) -> Fingerprint {
        self.make_for(Engine::Coraza, n)
    }

    /// A generation of `engine` whose rule file differs by `n`. The store takes it whatever the engine is; the
    /// refusal of an engine that cannot be used is the business of the routes.
    fn make_for(&self, engine: Engine, n: u32) -> Fingerprint {
        let bundle = bundle(engine, n, Mode::Block, Routes::default());
        let mut store = self.store();
        store.stage(&bundle).unwrap();
        store.commit().unwrap();
        bundle.fingerprint()
    }

    /// The rules store chooses `generation` and the proxy serves it.
    fn start_on(&self, generation: Fingerprint) {
        self.store().activate(generation).unwrap();
        if let Some(proxy) = &self.proxy {
            *proxy.serving.lock().unwrap() = generation;
        }
    }

    fn current(&self) -> Option<Fingerprint> {
        self.store().current(Engine::Coraza).unwrap()
    }

    fn serving(&self) -> Fingerprint {
        *self.proxy.as_ref().unwrap().serving.lock().unwrap()
    }

    fn behave(&self, behavior: Behavior) {
        *self.proxy.as_ref().unwrap().behavior.lock().unwrap() = behavior;
    }

    /// Runs `hook` when the proxy is asked for its state next, which is after the check of `expect` of a switch and
    /// before the choice.
    fn on_status(&self, hook: impl FnOnce() + Send + 'static) {
        *self.proxy.as_ref().unwrap().hook.lock().unwrap() = Some(Box::new(hook));
    }

    /// The proxy closes the next `times` connections without a word.
    fn close_next(&self, times: usize) {
        self.proxy
            .as_ref()
            .unwrap()
            .closing
            .store(times, Ordering::SeqCst);
    }

    fn orders(&self) -> Vec<Fingerprint> {
        self.proxy.as_ref().unwrap().orders.lock().unwrap().clone()
    }

    fn call(&self, op: Op, method: &str, path: &str, query: &str, body: &str) -> Answer {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let req = Req {
            method: Method::from_bytes(method.as_bytes()).unwrap(),
            path: path.to_owned(),
            query: query.to_owned(),
            headers,
            peer: SocketAddr::from(([127, 0, 0, 1], 5)),
            body: Bytes::copy_from_slice(body.as_bytes()),
        };
        self.waf.handle(op, &req, &who(), &CX)
    }

    fn post(&self, op: Op, body: Value) -> Answer {
        self.call(op, "POST", "/x", "", &body.to_string())
    }

    fn get(&self, op: Op, path: &str, query: &str) -> Answer {
        self.call(op, "GET", path, query, "")
    }

    fn activate(&self, to: Fingerprint, expect: Fingerprint) -> Answer {
        let body = json!({"generation": to.hex(), "expect": expect.hex()});
        self.post(Op::Activate, body)
    }

    /// An activation of `to` for an engine that has no generation chosen.
    fn activate_none(&self, to: Fingerprint) -> Answer {
        self.post(
            Op::Activate,
            json!({"generation": to.hex(), "expect": null}),
        )
    }

    fn rollback(&self, expect: Fingerprint) -> Answer {
        self.post(Op::Rollback, json!({"expect": expect.hex()}))
    }

    fn rollback_of(&self, engine: Engine, expect: Fingerprint) -> Answer {
        let body = json!({"engine": engine.name(), "expect": expect.hex()});
        self.post(Op::Rollback, body)
    }

    /// The configuration has an inspector for ModSecurity.
    fn allow_modsecurity(&self) {
        self.modsecurity.store(true, Ordering::SeqCst);
    }

    /// The engine of each order that the proxy got, by its word.
    fn engines_asked(&self) -> Vec<String> {
        self.proxy
            .as_ref()
            .unwrap()
            .engines_asked
            .lock()
            .unwrap()
            .clone()
    }

    fn remove(&self, generation: Fingerprint) -> Answer {
        let path = format!("/api/generations/{}", generation.hex());
        self.call(Op::Remove, "DELETE", &path, "", "")
    }

    fn import(&self, body: &Value) -> Answer {
        self.call(
            Op::Import,
            "POST",
            "/api/generations",
            "",
            &body.to_string(),
        )
    }

    /// The engine of the generation that the answer of an import says it made, as the rules store has it.
    fn made_for(&self, made: &Answer) -> Engine {
        let fingerprint = made.body["fingerprint"].as_str().unwrap();
        let fingerprint = Fingerprint::from_hex(fingerprint.as_bytes()).unwrap();
        self.store().engine(fingerprint).unwrap()
    }

    /// The lines of the audit log, the newest first.
    fn lines(&self) -> Vec<Value> {
        self.audit.recent(100).unwrap()
    }

    /// The history, the newest first, as (kind, from, to, result).
    fn history(&self) -> Vec<(Kind, Fingerprint, Fingerprint, Ended)> {
        self.admin
            .activations(100)
            .unwrap()
            .iter()
            .map(|a: &Activation| (a.kind, a.from, a.to, a.result))
            .collect()
    }
}

fn fields<'a>(line: &'a Value, keys: &[&str]) -> Vec<&'a str> {
    keys.iter()
        .map(|key| line[key].as_str().unwrap_or("-"))
        .collect()
}

// ---- switching ----

#[test]
fn an_activation_with_a_wrong_expect_is_409_and_changes_nothing() {
    let rig = rig(true);
    let (g1, g2, g3) = (rig.make(1), rig.make(2), rig.make(3));
    rig.start_on(g1);
    let answer = rig.activate(g3, g2);
    assert_eq!(answer.status, StatusCode::CONFLICT);
    assert_eq!(rig.current(), Some(g1));
    assert!(rig.orders().is_empty());
    assert!(rig.history().is_empty());
    let line = &rig.lines()[0];
    assert_eq!(
        fields(line, &["action", "result", "reason", "actor", "id"]),
        ["activate", "denied", "expect", "ola", "0123456789abcdef-1"]
    );
    // A generation that the store does not have, and digits that are not 64.
    assert_eq!(
        rig.activate(Fingerprint::of(b"x"), g1).status,
        StatusCode::NOT_FOUND
    );
    let bad = rig.post(
        Op::Activate,
        json!({"generation": "abc", "expect": g1.hex()}),
    );
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    let extra = rig.post(
        Op::Activate,
        json!({"generation": g2.hex(), "expect": g1.hex(), "force": true}),
    );
    assert_eq!(extra.status, StatusCode::BAD_REQUEST);
    assert_eq!(rig.current(), Some(g1));
    assert!(rig.history().is_empty());
}

#[test]
fn an_activation_with_the_proxy_unreachable_changes_nothing_and_is_written_to_the_history() {
    let rig = rig(false);
    let (g1, g2) = (rig.make(1), rig.make(2));
    rig.start_on(g1);
    // A request that has a wrong `expect` is refused first, and leaves no line: `from` is the generation the store has.
    assert_eq!(rig.activate(g2, g2).status, StatusCode::CONFLICT);
    assert!(rig.history().is_empty());
    let answer = rig.activate(g2, g1);
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.body["result"], "unreachable");
    assert_eq!(answer.body["chosen"], false);
    assert_eq!(rig.current(), Some(g1));
    assert_eq!(
        rig.history(),
        [(Kind::Activate, g1, g2, Ended::Unreachable)]
    );
    assert_eq!(
        fields(&rig.lines()[0], &["action", "result", "reason"]),
        ["activate", "denied", "unreachable"]
    );
    // The status says so as well, and a rollback has no switch to go back from.
    let status = rig.get(Op::Status, "/api/status", "");
    assert_eq!(status.body["reachable"], false);
    assert_eq!(status.body["proxy"], Value::Null);
    assert_eq!(status.body["current"], g1.hex());
    assert_eq!(rig.rollback(g1).status, StatusCode::CONFLICT);
}

#[test]
fn a_switch_is_written_to_the_history_and_a_rollback_goes_to_the_from_of_the_last_switch() {
    let rig = rig(true);
    let (g1, g2, g3) = (rig.make(1), rig.make(2), rig.make(3));
    rig.start_on(g1);
    let none = rig.rollback(g1);
    assert_eq!(none.status, StatusCode::CONFLICT);
    assert_eq!(none.body["error"], "there is no switch to go back from");

    let first = rig.activate(g2, g1);
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(first.body["result"], "switched");
    assert_eq!((rig.current(), rig.serving()), (Some(g2), g2));
    // The status says where a rollback would go, and a rollback goes there.
    let status = rig.get(Op::Status, "/api/status", "");
    assert_eq!(status.body["rollback_to"], g1.hex());
    // The proxy of this test sends no figures, as an older proxy does: each one is `null`, and the rest is there.
    assert_eq!(status.body["proxy"]["phase"], "ready");
    for key in [
        "reloading",
        "uptime_ms",
        "requests",
        "blocked",
        "policy_refused",
        "upstream_failures",
        "config",
        "managed",
        "resolve_timeout_ms",
        "config_reloads",
    ] {
        assert_eq!(status.body["proxy"][key], Value::Null, "{key}");
    }
    assert_eq!(rig.activate(g3, g2).body["result"], "switched");
    // The proxy refuses the next one: the store chooses it all the same, and the history says what happened.
    rig.behave(Behavior::Refuse);
    let refused = rig.activate(g1, g3);
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(
        (
            refused.body["result"].as_str(),
            refused.body["chosen"].as_bool()
        ),
        (Some("refused"), Some(true))
    );
    assert_eq!((rig.current(), rig.serving()), (Some(g1), g3));
    rig.behave(Behavior::Switch);
    // The store is brought back to what runs; the proxy has it already.
    let same = rig.activate(g3, g1);
    assert_eq!(same.body["result"], "unchanged");
    assert_eq!(same.status, StatusCode::OK);

    // The last switch that changed the generation was g2 to g3: that is where a rollback goes back to.
    let back = rig.rollback(g3);
    assert_eq!(back.status, StatusCode::OK, "{:?}", back.body);
    assert_eq!(back.body["generation"], g2.hex());
    assert_eq!((rig.current(), rig.serving()), (Some(g2), g2));
    // And a rollback of the rollback goes forward again. A stale expect changes nothing.
    assert_eq!(rig.rollback(g3).status, StatusCode::CONFLICT);
    assert_eq!(rig.rollback(g2).body["generation"], g3.hex());
    assert_eq!(
        rig.history(),
        [
            (Kind::Rollback, g2, g3, Ended::Switched),
            (Kind::Rollback, g3, g2, Ended::Switched),
            (Kind::Activate, g1, g3, Ended::Unchanged),
            (Kind::Activate, g3, g1, Ended::Refused),
            (Kind::Activate, g2, g3, Ended::Switched),
            (Kind::Activate, g1, g2, Ended::Switched),
        ]
    );
    let history = rig.get(Op::History, "/api/history", "");
    assert_eq!(history.body["entries"].as_array().unwrap().len(), 6);
    assert_eq!(history.body["entries"][0]["actor"], "ola");
    // The audit log has the switches with the generation before and after, and the one that failed.
    let lines = rig.lines();
    let activate = lines
        .iter()
        .rev()
        .find(|l| l["action"] == "activate")
        .unwrap();
    assert_eq!(
        fields(activate, &["result", "before", "after", "target"]),
        ["ok".to_owned(), g1.hex(), g2.hex(), g2.hex()]
            .each_ref()
            .map(String::as_str)
    );
    assert!(
        lines.iter().any(|l| l["action"] == "activate"
            && l["result"] == "failed"
            && l["reason"] == "refused")
    );
}

#[test]
fn a_switch_that_is_under_way_is_waited_for_and_one_that_is_lost_is_failed() {
    let rig = rig(true);
    let (g1, g2, g3) = (rig.make(1), rig.make(2), rig.make(3));
    rig.start_on(g1);
    rig.behave(Behavior::Busy);
    let answer = rig.activate(g2, g1);
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(answer.body["result"], "switched");
    assert_eq!(rig.serving(), g2);
    assert_eq!(rig.history()[0].3, Ended::Switched);
    rig.behave(Behavior::Lost);
    let lost = rig.activate(g3, g2);
    assert_eq!(lost.status, StatusCode::BAD_GATEWAY);
    assert_eq!(lost.body["result"], "failed");
    assert_eq!(rig.history()[0], (Kind::Activate, g2, g3, Ended::Failed));
    assert_eq!(rig.serving(), g2);
}

#[test]
fn a_generation_that_another_process_chose_after_the_check_is_not_overwritten() {
    let rig = rig(true);
    let (g1, g2, g3) = (rig.make(1), rig.make(2), rig.make(3));
    rig.start_on(g1);
    // A command chooses g3 when the proxy is asked, which is after the check of `expect` and before the choice.
    let rules = rig.dir.path().join("rules");
    rig.on_status(move || FileStore::open(&rules).unwrap().activate(g3).unwrap());
    let answer = rig.activate(g2, g1);
    assert_eq!(answer.status, StatusCode::CONFLICT);
    assert_eq!(answer.body["error"], NOT_EXPECTED.0);
    assert_eq!(rig.current(), Some(g3));
    assert!(rig.orders().is_empty() && rig.history().is_empty());
    assert_eq!(
        fields(&rig.lines()[0], &["action", "result", "reason"]),
        ["activate", "failed", "expect"]
    );
}

#[test]
fn a_generation_whose_manifest_cannot_be_read_or_is_not_sound_is_refused_by_the_store() {
    let rig = rig(true);
    let (g1, g2, g3) = (rig.make(1), rig.make(2), rig.make(3));
    rig.start_on(g1);
    assert_eq!(rig.activate(g2, g1).body["result"], "switched");
    let orders = rig.orders().len();
    let manifest = |generation: Fingerprint| {
        let generations = rig.dir.path().join("rules").join("generations");
        generations.join(generation.hex()).join("manifest.json")
    };
    // The engine of such a generation is not known here, so the check of the engine does not answer and the store
    // refuses the generation when it chooses it. The answer is 409 with the sentence of the store, the audit log has
    // the line of the request and then the failure, and the history has a refused line. The store, the proxy and the
    // orders to it are as they were.
    let refused_by_store = |answer: Answer, kind: Kind, to: Fingerprint, sentence: &str| {
        assert_eq!(answer.status, StatusCode::CONFLICT, "{:?}", answer.body);
        assert_eq!(answer.body["error"], sentence);
        let (action, lines) = (kind.word(), rig.lines());
        assert_eq!(
            fields(&lines[0], &["action", "result", "reason", "target"]),
            [action, "failed", "store", to.hex().as_str()]
        );
        assert_eq!(fields(&lines[1], &["action", "result"]), [action, "ok"]);
        assert_eq!(rig.history()[0], (kind, g2, to, Ended::Refused));
        assert_eq!((rig.current(), rig.serving()), (Some(g2), g2));
        assert_eq!(rig.orders().len(), orders);
    };

    // An activation of g3, whose manifest is the one of g1: it does not match the name of g3.
    fs::write(manifest(g3), fs::read(manifest(g1)).unwrap()).unwrap();
    let answer = rig.activate(g3, g2);
    let sentence = "the manifest of the generation does not match its name";
    refused_by_store(answer, Kind::Activate, g3, sentence);

    // A rollback to g1, whose manifest is gone. The refused activation is no switch, so the history still goes back
    // to g1.
    fs::remove_file(manifest(g1)).unwrap();
    let answer = rig.rollback(g2);
    let sentence = "the manifest of the generation cannot be read";
    refused_by_store(answer, Kind::Rollback, g1, sentence);
}

#[test]
fn a_proxy_without_a_place_is_asked_again_and_is_busy_only_if_it_still_has_none() {
    let rig = rig(true);
    let (g1, g2, g3) = (rig.make(1), rig.make(2), rig.make(3));
    rig.start_on(g1);
    // Busy before the switch: nothing is changed, and it is not the proxy being gone.
    rig.close_next(2);
    let busy = rig.activate(g2, g1);
    assert_eq!(busy.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(busy.body["error"], "the proxy is busy");
    assert_eq!(rig.current(), Some(g1));
    assert!(rig.orders().is_empty() && rig.history().is_empty());
    assert_eq!(
        fields(&rig.lines()[0], &["action", "result", "reason"]),
        ["activate", "denied", "busy"]
    );
    // The status says the same: the proxy is there, and its state could not be read.
    rig.close_next(2);
    let status = rig.get(Op::Status, "/api/status", "");
    assert_eq!(status.body["reachable"], true);
    assert_eq!(status.body["proxy"], Value::Null);
    // Without a place once, the second look finds one.
    rig.close_next(1);
    assert_eq!(rig.activate(g2, g1).body["result"], "switched");
    // A switch that is under way is waited for although the proxy has no place for the looks at it.
    rig.behave(Behavior::BusyDeaf);
    let answer = rig.activate(g3, g2);
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(answer.body["result"], "switched");
    assert_eq!(rig.history()[0], (Kind::Activate, g2, g3, Ended::Switched));
}

#[test]
fn a_switch_whose_end_cannot_be_read_is_unconfirmed_and_a_line_that_cannot_be_written_is_told() {
    let gone_rig = rig(true);
    let (g1, g2) = (gone_rig.make(1), gone_rig.make(2));
    gone_rig.start_on(g1);
    // The store is changed, and the proxy goes away before it says how the switch ended.
    gone_rig.behave(Behavior::Gone);
    let gone = gone_rig.activate(g2, g1);
    assert_eq!(gone.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        (gone.body["result"].as_str(), gone.body["chosen"].as_bool()),
        (Some("unconfirmed"), Some(true))
    );
    assert_eq!(gone_rig.current(), Some(g2));
    assert_eq!(
        gone_rig.history(),
        [(Kind::Activate, g1, g2, Ended::Unconfirmed)]
    );
    assert_eq!(
        fields(&gone_rig.lines()[0], &["action", "result", "reason"]),
        ["activate", "failed", "unconfirmed"]
    );

    // With a directory in place of the history, no answer that has a line for it hides that it was not written: the
    // proxy that cannot be reached (nothing is changed), and the store that refuses.
    let none = rig(false);
    let (g1, g2) = (none.make(1), none.make(2));
    none.start_on(g1);
    fs::create_dir(none.dir.path().join("admin").join("activations.log")).unwrap();
    let unreachable = none.activate(g2, g1);
    assert_eq!(unreachable.body["result"], "unreachable");
    assert_eq!(unreachable.body["history"], "not written");
    let up = rig(true);
    let (g1, g2) = (up.make(1), up.make(2));
    up.start_on(g1);
    fs::create_dir(up.dir.path().join("admin").join("activations.log")).unwrap();
    let mut other = up.store();
    other
        .stage(&bundle(Engine::Coraza, 9, Mode::Block, Routes::default()))
        .unwrap();
    let refused = up.activate(g2, g1);
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.body["history"], "not written");
    other.discard().unwrap();
    let switched = up.activate(g2, g1);
    assert_eq!(switched.body["result"], "switched");
    assert_eq!(switched.body["history"], "not written");
}

#[test]
fn a_rollback_is_refused_when_the_history_does_not_end_at_the_chosen_generation() {
    let rig = rig(true);
    let (g1, g2, g3) = (rig.make(1), rig.make(2), rig.make(3));
    rig.start_on(g1);
    assert_eq!(rig.activate(g2, g1).body["result"], "switched");
    // The proxy never switches to g3, and the store chooses it. A rollback does not jump back over g2, which the
    // proxy still serves.
    rig.behave(Behavior::Lost);
    assert_eq!(rig.activate(g3, g2).status, StatusCode::BAD_GATEWAY);
    assert_eq!((rig.current(), rig.serving()), (Some(g3), g2));
    let refused = rig.rollback(g3);
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(
        refused.body["error"],
        "the history does not end at the chosen generation"
    );
    assert_eq!((rig.current(), rig.serving()), (Some(g3), g2));
    // The operator chooses g2 again, which the proxy serves, and then switches to g3: now the history ends at the
    // chosen generation, and the rollback goes to g2.
    rig.behave(Behavior::Switch);
    assert_eq!(rig.activate(g2, g3).body["result"], "unchanged");
    assert_eq!(rig.activate(g3, g2).body["result"], "switched");
    let back = rig.rollback(g3);
    assert_eq!(back.status, StatusCode::OK, "{:?}", back.body);
    assert_eq!(back.body["generation"], g2.hex());
    // g1 was where the first rollback target was; it is not any more. g3 is, for the rollback of the rollback.
    assert_eq!(rig.remove(g3).status, StatusCode::CONFLICT);
    assert_eq!(rig.remove(g1).status, StatusCode::OK);
}

#[test]
fn nothing_is_changed_while_the_audit_log_cannot_take_the_line_or_another_change_is_under_way() {
    let rig = rig(true);
    let (g1, g2) = (rig.make(1), rig.make(2));
    rig.start_on(g1);
    rig.audit_fails.store(true, Ordering::SeqCst);
    assert_eq!(rig.activate(g2, g1).status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(rig.remove(g2).status, StatusCode::SERVICE_UNAVAILABLE);
    let body = json!({"rules": [{"name": "a.conf", "data": b64(b"a\n")}]});
    assert_eq!(rig.import(&body).status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(rig.current(), Some(g1));
    assert!(rig.orders().is_empty() && rig.history().is_empty());
    assert_eq!(rig.store().list().unwrap().len(), 2);
    assert_eq!(rig.runs.load(Ordering::SeqCst), 0);
    rig.audit_fails.store(false, Ordering::SeqCst);
    // A change of this process is under way: no change waits for it.
    let under_way = rig.waf.changing.lock().unwrap();
    for answer in [rig.activate(g2, g1), rig.remove(g2), rig.import(&body)] {
        assert_eq!(answer.status, StatusCode::CONFLICT);
        assert_eq!(answer.body["error"], "a change of the rules is under way");
    }
    drop(under_way);
    // The lock of the rules store is held by another process.
    let mut other = rig.store();
    other
        .stage(&bundle(Engine::Coraza, 9, Mode::Block, Routes::default()))
        .unwrap();
    let busy = rig.activate(g2, g1);
    assert_eq!(busy.status, StatusCode::CONFLICT);
    assert_eq!(
        busy.body["error"],
        "the rules store is in use by another command"
    );
    assert_eq!(rig.current(), Some(g1));
    other.discard().unwrap();
    assert_eq!(rig.activate(g2, g1).status, StatusCode::OK);
}

// ---- removing ----

#[test]
fn the_chosen_generation_the_target_of_a_rollback_and_one_in_use_are_not_removed() {
    let rig = rig(true);
    let (g1, g2, g3) = (rig.make(1), rig.make(2), rig.make(3));
    rig.start_on(g1);
    assert_eq!(rig.activate(g2, g1).status, StatusCode::OK);
    // g2 is chosen, g1 is where a rollback goes.
    for generation in [g2, g1] {
        let answer = rig.remove(generation);
        assert_eq!(answer.status, StatusCode::CONFLICT);
        assert_eq!(rig.store().list().unwrap().len(), 3);
    }
    let reasons: Vec<&str> = rig
        .lines()
        .iter()
        .filter(|l| l["action"] == "remove" && l["result"] == "denied")
        .map(|l| {
            if l["reason"] == "chosen" {
                "chosen"
            } else {
                "target"
            }
        })
        .collect();
    assert_eq!(reasons, ["target", "chosen"]);
    // A proxy holds g3.
    let store = rig.store();
    let hold = store.hold(g3).unwrap();
    let in_use = rig.remove(g3);
    assert_eq!(in_use.status, StatusCode::CONFLICT);
    assert_eq!(
        in_use.body["error"],
        "the generation is used by a running proxy"
    );
    drop(hold);
    let removed = rig.remove(g3);
    assert_eq!(
        (removed.status, removed.body["removed"].as_str()),
        (StatusCode::OK, Some(g3.hex().as_str()))
    );
    assert_eq!(rig.store().list().unwrap().len(), 2);
    assert!(
        rig.lines()
            .iter()
            .any(|l| l["action"] == "remove" && l["result"] == "ok" && l["target"] == g3.hex())
    );
    // One that the store does not have, and a path that is not a generation.
    assert_eq!(rig.remove(g3).status, StatusCode::NOT_FOUND);
    let path = rig.call(Op::Remove, "DELETE", "/api/generations/zz", "", "");
    assert_eq!(path.status, StatusCode::NOT_FOUND);
}

// ---- reading ----

#[test]
fn the_status_the_generations_and_one_generation_show_the_store_and_the_proxy() {
    let rig = rig(true);
    let g1 = rig.make(1);
    let routes = Routes::from_json(
        br#"[{"host":"admin.example.test","path":"/api/generations","action":"bypass"}]"#,
    )
    .unwrap();
    let detect = bundle(Engine::Coraza, 2, Mode::Detect, routes);
    let mut store = rig.store();
    store.stage(&detect).unwrap();
    store.commit().unwrap();
    let g2 = detect.fingerprint();
    rig.start_on(g1);

    let status = rig.get(Op::Status, "/api/status", "");
    assert_eq!(status.body["current"], g1.hex());
    assert_eq!(status.body["reachable"], true);
    assert_eq!(status.body["proxy"]["generation"], g1.hex());
    assert_eq!(status.body["proxy"]["phase"], "ready");
    assert_eq!(status.body["proxy"]["engine"], "coraza");
    // No switch has been asked for, and the configuration names no CRS.
    assert_eq!(status.body["rollback_to"], Value::Null);
    assert_eq!(status.body["crs"], json!({"available": false, "files": []}));

    let list = rig.get(Op::Generations, "/api/generations", "");
    assert_eq!(list.body["reachable"], true);
    let items = list.body["generations"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    for item in items {
        let first = item["fingerprint"] == g1.hex();
        assert_eq!(item["current"], first);
        assert_eq!(item["serving"], first);
        assert_eq!(item["mode"], if first { "block" } else { "detect" });
        assert_eq!(item["engine"], "coraza");
        assert_eq!(item["routes"], if first { 0 } else { 1 });
        assert!(item["made"].as_i64().unwrap() > 0);
    }

    let one = rig.get(
        Op::Generation,
        &format!("/api/generations/{}", g2.hex()),
        "",
    );
    assert_eq!(one.status, StatusCode::OK);
    assert_eq!(one.body["mode"], "detect");
    assert_eq!(one.body["engine"], "coraza");
    assert_eq!(one.body["current"], false);
    assert_eq!(one.body["load"], json!(["rules/r.conf"]));
    assert_eq!(one.body["files"][0]["path"], "rules/r.conf");
    assert_eq!(one.body["files"][0]["sha256"].as_str().unwrap().len(), 64);
    assert_eq!(
        one.body["routes"],
        json!([{"host": "admin.example.test", "path": "/api/generations", "action": "bypass"}])
    );
    for path in [
        format!("/api/generations/{}", Fingerprint::of(b"x").hex()),
        "/api/generations/zz".to_owned(),
    ] {
        assert_eq!(
            rig.get(Op::Generation, &path, "").status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
}

#[test]
fn a_file_of_a_generation_is_read_by_its_number_in_the_manifest() {
    let rig = rig(false);
    let (text, binary) = (
        BundlePath::parse("rules/r.conf").unwrap(),
        BundlePath::parse("rules/z.data").unwrap(),
    );
    let made = Bundle::new(
        Engine::Coraza,
        Mode::Block,
        vec![
            (text.clone(), b"SecDebugLogLevel 1\r\n".to_vec()),
            (binary, vec![0xff, 0xfe, 0x00]),
        ],
        vec![text],
        Routes::default(),
    )
    .unwrap();
    let mut store = rig.store();
    store.stage(&made).unwrap();
    store.commit().unwrap();
    let path = format!("/api/generations/{}/file", made.fingerprint().hex());
    let read = |query: &str| rig.get(Op::File, &path, query);

    let first = read("index=0");
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(
        first.body,
        json!({
            "path": "rules/r.conf", "size": 20, "encoding": "utf8", "data": "SecDebugLogLevel 1\r\n",
            "sha256": Value::String(crate::admin::users::password::hex(&crate::rules::bundle::sha256(
                b"SecDebugLogLevel 1\r\n"
            ))),
        })
    );
    // A file that is not text comes in base64, the last file is the one before the number of the files, and that
    // number is no file.
    let last = read("index=1");
    assert_eq!(last.status, StatusCode::OK);
    assert_eq!(
        (
            &last.body["path"],
            &last.body["encoding"],
            &last.body["data"]
        ),
        (&json!("rules/z.data"), &json!("base64"), &json!("//4A"))
    );
    assert_eq!(read("index=2").status, StatusCode::NOT_FOUND);
    // The query has `index` once and nothing else, as digits without a leading zero (and at most four of them).
    for query in [
        "",
        "index",
        "index=",
        "index=-1",
        "index=1x",
        "index=01",
        "index=00",
        "index=10000",
        "index=%31",
        "index=0&index=1",
        "index=0&path=rules/r.conf",
        "path=rules/r.conf",
    ] {
        assert_eq!(read(query).status, StatusCode::BAD_REQUEST, "{query}");
    }
    assert_eq!(read("index=9999").status, StatusCode::NOT_FOUND);
    // A generation that the store does not have, and a path that names none.
    for other in [
        format!("/api/generations/{}/file", Fingerprint::of(b"x").hex()),
        "/api/generations/zz/file".to_owned(),
    ] {
        assert_eq!(
            rig.get(Op::File, &other, "index=0").status,
            StatusCode::NOT_FOUND,
            "{other}"
        );
    }
    // A file that is not as the manifest says is not given.
    let file = rig
        .dir
        .path()
        .join("rules/generations")
        .join(made.fingerprint().hex())
        .join("rules/r.conf");
    fs::write(&file, "other\n").unwrap();
    assert_eq!(read("index=0").status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(read("index=1").status, StatusCode::OK);
}

#[test]
fn the_status_lists_the_conf_files_of_the_crs_directory_by_name_only() {
    let mut rig = rig(false);
    let crs = scratch();
    let rules = crs.path().join("rules");
    fs::create_dir(&rules).unwrap();
    for name in ["b.conf", "a.conf", "c.data", "d.example"] {
        fs::write(rules.join(name), b"x").unwrap();
    }
    fs::create_dir(rules.join("e.conf")).unwrap();
    std::os::unix::fs::symlink(rules.join("a.conf"), rules.join("f.conf")).unwrap();
    rig.waf.crs_dir = Some(crs.path().to_path_buf());
    let status = rig.get(Op::Status, "/api/status", "");
    assert_eq!(
        status.body["crs"],
        json!({"available": true, "files": ["a.conf", "b.conf"]})
    );
    assert!(
        !status
            .body
            .to_string()
            .contains(crs.path().to_str().unwrap())
    );
    // A directory that cannot be read: the CRS is configured, and no file is listed.
    rig.waf.crs_dir = Some(crs.path().join("missing"));
    let gone = rig.get(Op::Status, "/api/status", "");
    assert_eq!(gone.body["crs"], json!({"available": true, "files": []}));
    // A link in place of the directory, or of its `rules` directory, is not followed, as the import does not.
    let linked = scratch();
    std::os::unix::fs::symlink(crs.path(), linked.path().join("whole")).unwrap();
    std::os::unix::fs::symlink(&rules, linked.path().join("rules")).unwrap();
    for dir in [linked.path().join("whole"), linked.path().to_path_buf()] {
        rig.waf.crs_dir = Some(dir);
        let status = rig.get(Op::Status, "/api/status", "");
        assert_eq!(status.body["crs"], json!({"available": true, "files": []}));
    }
}

#[test]
fn the_status_is_refused_when_the_history_cannot_be_read_or_the_generations_cannot_be_listed() {
    let rig = rig(false);
    let g1 = rig.make(1);
    rig.start_on(g1);
    assert_eq!(
        rig.get(Op::Status, "/api/status", "").status,
        StatusCode::OK
    );
    // A directory in place of the history: 503, as the history route answers.
    let history = rig.dir.path().join("admin").join("activations.log");
    fs::create_dir(&history).unwrap();
    let unreadable = rig.get(Op::Status, "/api/status", "");
    assert_eq!(unreadable.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(unreadable.body, json!({"error": "unavailable"}));
    fs::remove_dir(&history).unwrap();
    // A file in place of the directory of the generations: the rules store cannot list them, and says why.
    let generations = rig.dir.path().join("rules").join("generations");
    fs::remove_dir_all(&generations).unwrap();
    fs::write(&generations, b"x").unwrap();
    let broken = rig.get(Op::Status, "/api/status", "");
    assert_eq!(broken.status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        broken.body,
        json!({"error": "the generations directory is not a real directory"})
    );
}

#[test]
fn the_records_route_reads_the_record_files_or_says_that_there_are_none() {
    let none = rig(false);
    let answer = none.get(Op::Records, "/api/records", "");
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    assert_eq!(answer.body["error"], "records are not configured");

    let dir = scratch();
    let record = json!({"ts": "2026-10-25T08:00:00.000Z", "type": "request", "id": "0123456789abcdef-3", "path": "/a%20b"});
    fs::write(dir.path().join("records.log"), format!("{record}\n")).unwrap();
    let config = Records {
        dir: dir.path().to_path_buf(),
        file_bytes: 1 << 20,
        files: 2,
        keep: Keep::BestEffort,
        sync_ms: None,
        ship: None,
        search: None,
    };
    let rig = rig_with(false, Some(config), Engine::Coraza);
    let found = rig.get(Op::Records, "/api/records", "id=0123456789abcdef-3");
    assert_eq!(found.status, StatusCode::OK);
    assert_eq!(found.body["records"], json!([record]));
    assert_eq!(found.body["next"], Value::Null);
    assert!(
        rig.get(Op::Records, "/api/records", "id=00-0").body["records"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        rig.get(Op::Records, "/api/records", "color=red").status,
        StatusCode::BAD_REQUEST
    );
    let gone = rig.get(Op::Records, "/api/records", "file=0&offset=0&inode=1");
    assert_eq!(gone.status, StatusCode::CONFLICT);
    // A directory that others can reach is not read.
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o750)).unwrap();
    let open = rig.get(Op::Records, "/api/records", "");
    assert_eq!(open.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        open.body["error"],
        "the directory has group or other permission bits"
    );
}

#[test]
fn the_records_route_filters_by_the_engine_that_judged_the_request() {
    let dir = scratch();
    let line = |id: &str, engine: &str| json!({"ts": "2026-10-25T08:00:00.000Z", "type": "request", "id": id, "engine": engine});
    let (a, b) = (
        line("0123456789abcdef-1", "coraza"),
        line("0123456789abcdef-2", "modsecurity"),
    );
    fs::write(dir.path().join("records.log"), format!("{a}\n{b}\n")).unwrap();
    let config = Records {
        dir: dir.path().to_path_buf(),
        file_bytes: 1 << 20,
        files: 2,
        keep: Keep::BestEffort,
        sync_ms: None,
        ship: None,
        search: None,
    };
    let rig = rig_with(false, Some(config), Engine::Coraza);
    let of = |query: &str| rig.get(Op::Records, "/api/records", query);
    assert_eq!(of("engine=modsecurity").body["records"], json!([b]));
    assert_eq!(of("engine=coraza").body["records"], json!([a]));
    // The name, exactly as a record has it; a name that is no engine is not taken.
    assert_eq!(of("engine=ModSecurity").status, StatusCode::BAD_REQUEST);
    assert_eq!(of("engine=other").status, StatusCode::BAD_REQUEST);
}

// ---- importing ----

#[test]
fn an_import_makes_a_generation_that_is_not_chosen_and_says_what_it_made() {
    let rig = rig(true);
    let g1 = rig.make(1);
    rig.start_on(g1);
    let body = json!({
        "rules": [{"name": "a.conf", "data": b64(b"SecDebugLogLevel 7\n")}],
        "data": [{"name": "list.data", "data": b64(b"one\n")}],
        "detect_only": true,
        "routes": [{"path": "/api/generations", "action": "bypass"}],
    });
    let made = rig.import(&body);
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.body);
    assert_eq!(made.body["result"], "created");
    assert_eq!(made.body["trial"]["passed"], true);
    let fingerprint = made.body["fingerprint"].as_str().unwrap().to_owned();
    assert_eq!(rig.import(&body).body["result"], "existing");
    assert_eq!(rig.runs.load(Ordering::SeqCst), 2);
    let one = rig.get(
        Op::Generation,
        &format!("/api/generations/{fingerprint}"),
        "",
    );
    assert_eq!(
        (
            one.body["mode"].as_str(),
            one.body["routes"].as_array().map(Vec::len)
        ),
        (Some("detect"), Some(1))
    );
    assert_eq!(one.body["load"], json!(["rules/a.conf"]));
    // It is not chosen, and nothing is left staged.
    assert_eq!(rig.current(), Some(g1));
    assert_eq!(
        fs::read_dir(rig.dir.path().join("rules").join("staging"))
            .unwrap()
            .count(),
        0
    );
    let line = rig
        .lines()
        .into_iter()
        .rev()
        .find(|l| l["action"] == "import")
        .unwrap();
    assert_eq!(
        fields(&line, &["result", "actor", "target"]),
        ["ok", "ola", fingerprint.as_str()]
    );
}

#[test]
fn an_import_that_fails_its_trial_leaves_no_generation_and_a_bad_input_is_refused_before_anything_is_staged()
 {
    let rig = rig(false);
    let body = json!({"rules": [{"name": "a.conf", "data": b64(b"a\n")}]});
    *rig.trial_fails.lock().unwrap() = Some(Failed::NotReady);
    let failed = rig.import(&body);
    assert_eq!(failed.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(failed.body["trial"]["passed"], false);
    assert!(rig.store().list().unwrap().is_empty());
    assert_eq!(
        fs::read_dir(rig.dir.path().join("rules").join("staging"))
            .unwrap()
            .count(),
        0
    );
    let lines = rig.lines();
    assert_eq!(
        fields(&lines[0], &["action", "result", "reason"]),
        ["import", "failed", "trial"]
    );
    assert_eq!(fields(&lines[1], &["action", "result"]), ["import", "ok"]);
    *rig.trial_fails.lock().unwrap() = None;
    let runs = rig.runs.load(Ordering::SeqCst);

    // A name that is a path, a name outside the rules, a CRS that the configuration does not have, a key that is not
    // known, a file that is not base64, and no rule file at all.
    let part = |name: &str| json!({"name": name, "data": b64(b"a\n")});
    let cases = [
        json!({"rules": [part("sub/a.conf")]}),
        json!({"rules": [part("../a.conf")]}),
        json!({"rules": [part("/etc/a.conf")]}),
        json!({"rules": [part("a.conf")], "crs": true}),
        json!({"rules": [part("a.conf")], "crs_dir": "/etc"}),
        json!({"rules": [{"name": "a.conf", "data": "!!!!"}]}),
        json!({"data": [part("l.data")]}),
        json!({"rules": [part("a.conf")], "routes": [{"path": "/", "action": "bypass"}]}),
    ];
    for case in cases {
        let answer = rig.import(&case);
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{case}");
        assert!(answer.body["error"].is_string(), "{case}");
    }
    // `null` for the routes is not a table of routes, and is not read as no table.
    let null = rig.import(&json!({"rules": [part("a.conf")], "routes": null}));
    assert_eq!(
        (
            null.status,
            null.body["error"].as_str(),
            null.body["subject"].as_str()
        ),
        (
            StatusCode::BAD_REQUEST,
            Some("the routes file is not a JSON array of routes of the expected form"),
            Some("routes")
        )
    );
    let subject = rig
        .import(&json!({"rules": [part("sub/a\u{7f}.conf")]}))
        .body["subject"]
        .clone();
    assert_eq!(subject, "sub/a\\x7f.conf");
    assert_eq!(rig.runs.load(Ordering::SeqCst), runs);
    assert!(rig.store().list().unwrap().is_empty());
    // A process that is stopping ends the trial that it would run.
    rig.waf.interrupt();
    let stopped = rig.import(&body);
    assert_eq!(stopped.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(stopped.body["trial"]["failure"], "stopped by a signal");
    assert!(rig.store().list().unwrap().is_empty());
    // Not JSON, and not the JSON type.
    assert_eq!(
        rig.call(Op::Import, "POST", "/api/generations", "", "{")
            .status,
        StatusCode::BAD_REQUEST
    );
}

// ---- importing from a generation ----

#[test]
fn an_import_from_a_base_makes_the_generation_from_its_files_and_the_audit_line_says_where_it_came_from()
 {
    let rig = rig(false);
    let base = rig.make(1);
    let edit = json!({
        "base": base.hex(),
        "put": [{"path": "rules/a.conf", "data": b64(b"SecDebugLogLevel 2\n")}],
        "load": ["rules/a.conf", "rules/r.conf"],
        "detect_only": true,
        "routes": [{"path": "/api/generations", "action": "bypass"}],
    });
    let made = rig.import(&edit);
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.body);
    assert_eq!(made.body["result"], "created");
    assert!(made.body.get("crs_setup_differs").is_none());
    let fingerprint = made.body["fingerprint"].as_str().unwrap().to_owned();
    let one = rig.get(
        Op::Generation,
        &format!("/api/generations/{fingerprint}"),
        "",
    );
    assert_eq!(one.body["load"], json!(["rules/a.conf", "rules/r.conf"]));
    assert_eq!(
        (
            one.body["mode"].as_str(),
            one.body["routes"].as_array().map(Vec::len)
        ),
        (Some("detect"), Some(1))
    );
    // The trial is run with the engine and the mode of what was made, not with what an import without them gets.
    assert_eq!(*rig.tried.lock().unwrap(), [(Engine::Coraza, Mode::Detect)]);
    // The audit line says from which generation, and says nothing of the files.
    let line = rig
        .lines()
        .into_iter()
        .find(|l| l["action"] == "import")
        .unwrap();
    assert_eq!(
        fields(&line, &["target", "before", "after"]),
        [
            fingerprint.as_str(),
            base.hex().as_str(),
            fingerprint.as_str()
        ]
    );
    assert!(line.to_string().len() < 4096);
    // The same request again is the same generation, and a request that changes nothing gives the base.
    assert_eq!(rig.import(&edit).body["result"], "existing");
    let same = rig.import(&json!({"base": base.hex()}));
    assert_eq!(
        (
            same.body["result"].as_str(),
            same.body["fingerprint"].as_str()
        ),
        (Some("existing"), Some(base.hex().as_str()))
    );
    assert_eq!(rig.runs.load(Ordering::SeqCst), 3);
    // Nothing is chosen by it.
    assert_eq!(rig.current(), None);
}

#[test]
fn an_import_from_a_base_of_modsecurity_is_tried_with_that_engine_where_it_can_be_used_and_refused_where_it_cannot()
 {
    let rig = rig(false);
    let base = rig.make_for(Engine::ModSecurity, 1);
    // No `engine` in the body is the engine of the base, not the default engine, and the configuration has no
    // inspector for it yet.
    let body = json!({"base": base.hex(), "detect_only": true});
    assert_eq!(rig.import(&body).status, StatusCode::BAD_REQUEST);
    assert_eq!(rig.runs.load(Ordering::SeqCst), 0);
    rig.allow_modsecurity();
    let made = rig.import(&body);
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.body);
    assert_eq!(rig.made_for(&made), Engine::ModSecurity);
    assert_eq!(
        *rig.tried.lock().unwrap(),
        [(Engine::ModSecurity, Mode::Detect)]
    );
}

#[test]
fn a_base_that_is_not_there_is_404_and_a_base_with_a_file_that_is_not_as_its_manifest_says_is_409()
{
    let rig = rig(false);
    let (broken, sound) = (rig.make(1), rig.make(2));
    let absent = rig.import(&json!({"base": Fingerprint::of(b"x").hex()}));
    assert_eq!(absent.status, StatusCode::NOT_FOUND);
    // An engine that cannot be used here, and a change that is refused, are 400 before anything is staged.
    let engine = rig.import(&json!({"base": sound.hex(), "engine": "modsecurity"}));
    assert_eq!(engine.status, StatusCode::BAD_REQUEST);
    let remove = rig.import(&json!({"base": sound.hex(), "remove": ["rules/absent.conf"]}));
    assert_eq!(remove.status, StatusCode::BAD_REQUEST);
    assert_eq!(remove.body["subject"], "rules/absent.conf");
    let file = rig
        .dir
        .path()
        .join("rules/generations")
        .join(broken.hex())
        .join("rules/r.conf");
    fs::write(file, "SecDebugLogLevel 9\n").unwrap();
    let conflict = rig.import(&json!({"base": broken.hex()}));
    assert_eq!(conflict.status, StatusCode::CONFLICT);
    assert_eq!(
        conflict.body["error"],
        "a file of the generation differs from its manifest"
    );
    // No audit line, no trial and no generation came of these.
    assert!(rig.lines().is_empty());
    assert_eq!(rig.runs.load(Ordering::SeqCst), 0);
    assert_eq!(rig.store().list().unwrap().len(), 2);
}

#[test]
fn a_file_before_the_crs_is_loaded_first_and_an_upgrade_takes_the_new_crs_and_says_whether_its_setup_file_differs()
 {
    let mut rig = rig(false);
    let crs = scratch();
    let write = |name: &str, text: &str| {
        let path = crs.path().join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    };
    let crs_one = || {
        write("crs-setup.conf", "setup one\n");
        write("rules/A.conf", "a one\n");
        write("rules/B.conf", "b one\n");
        write("rules/words.data", "words\n");
    };
    crs_one();
    rig.waf.crs_dir = Some(crs.path().to_path_buf());
    let part = |name: &str, text: &str| json!({"name": name, "data": b64(text.as_bytes())});
    let made = rig.import(&json!({
        "crs": true,
        "rules_before": [part("before.conf", "b\n")],
        "rules": [part("local.conf", "l\n")],
    }));
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.body);
    let first = made.body["fingerprint"].as_str().unwrap().to_owned();
    let load = |fingerprint: &str| {
        let path = format!("/api/generations/{fingerprint}");
        rig.get(Op::Generation, &path, "").body["load"].clone()
    };
    assert_eq!(
        load(&first),
        json!([
            "crs/crs-setup.conf",
            "rules/before.conf",
            "crs/rules/A.conf",
            "crs/rules/B.conf",
            "rules/local.conf"
        ])
    );
    // The CRS of the host has changed: the upgrade takes its rule files, turns off what it is told to, keeps the
    // setup file and the files of the operator, and says that the setup file is not the one of the host.
    write("crs-setup.conf", "setup two\n");
    write("rules/A.conf", "a two\n");
    let up = rig.import(&json!({"base": first, "crs": true, "crs_off": ["B.conf"]}));
    assert_eq!(up.status, StatusCode::OK, "{:?}", up.body);
    assert_eq!(up.body["crs_setup_differs"], true);
    let second = up.body["fingerprint"].as_str().unwrap();
    assert_ne!(second, first);
    assert_eq!(
        load(second),
        json!([
            "crs/crs-setup.conf",
            "rules/before.conf",
            "crs/rules/A.conf",
            "rules/local.conf"
        ])
    );
    // The CRS of the base again: the base again, with a setup file that is the same.
    crs_one();
    let again = rig.import(&json!({"base": first, "crs": true}));
    assert_eq!(
        (
            again.body["fingerprint"].as_str(),
            again.body["result"].as_str()
        ),
        (Some(first.as_str()), Some("existing"))
    );
    assert_eq!(again.body["crs_setup_differs"], false);
    assert!(
        rig.tried
            .lock()
            .unwrap()
            .iter()
            .all(|&tried| tried == (Engine::Coraza, Mode::Block))
    );
    // A file that is not a file of the CRS, and a CRS directory that is not one: the name is the last part.
    let unknown = rig.import(&json!({"base": first, "crs": true, "crs_off": ["X.conf"]}));
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.body["subject"], "X.conf");
    fs::remove_file(crs.path().join("crs-setup.conf")).unwrap();
    let missing = rig.import(&json!({"base": first, "crs": true}));
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);
    let last = crs.path().file_name().unwrap().to_str().unwrap();
    assert_eq!(missing.body["subject"], last);
    assert!(
        !missing
            .body
            .to_string()
            .contains(crs.path().parent().unwrap().to_str().unwrap())
    );
}

// ---- the table ----

#[test]
fn the_table_gives_each_route_its_role_and_a_generation_in_a_path_is_a_star() {
    assert_eq!(pattern("/api/generations/abc"), "/api/generations/*");
    assert_eq!(pattern("/api/generations"), "/api/generations");
    assert_eq!(
        pattern("/api/generations/abc/file"),
        "/api/generations/*/file"
    );
    assert_eq!(pattern("/api/generations/abc/other"), "/api/generations/*");
    assert_eq!(pattern("/api/generations/abc/file/"), "/api/generations/*");
    assert_eq!(pattern("/api/status"), "/api/status");
    assert_eq!(
        body_limit(&Method::POST, "/api/generations"),
        Some(12 << 20)
    );
    assert_eq!(body_limit(&Method::POST, "/api/try"), Some(12 << 20));
    for path in [
        "/api/generations",
        "/api/try",
        "/api/activate",
        "/api/rollback",
    ] {
        assert!(slow(&Method::POST, path), "{path}");
    }
    assert!(!slow(&Method::GET, "/api/generations"));
    assert!(!slow(&Method::POST, "/api/login"));
    assert!(!slow(&Method::DELETE, "/api/generations/x"));
    for (method, path) in [
        (Method::GET, "/api/generations"),
        (Method::POST, "/api/activate"),
        (Method::PUT, "/api/generations"),
        (Method::POST, "/api/generations/x"),
    ] {
        assert_eq!(body_limit(&method, path), None, "{method} {path}");
    }
    // A viewer reads; an operator changes, and reads the content of a file of a generation.
    for route in &ROUTES {
        let least = if route.method == Method::GET && route.path != "/api/generations/*/file" {
            Role::Viewer
        } else {
            Role::Operator
        };
        assert_eq!(route.least, Some(least), "{} {}", route.method, route.path);
        assert!(route.path.starts_with("/api/"));
    }
    assert_eq!(ROUTES.len(), 13);
    // The server gives an answer the longer of an import with a trial that runs out all its times (6 s here) and two
    // waits for a switch (16 s), and a margin.
    let mut rig = rig(false);
    assert_eq!(rig.waf.longest(), Duration::from_secs(1 + 1 + 14 + 7));
    // With longer waits for a request, the trial of four requests is the longer: ready, four verdicts, the stop, and
    // the margin.
    rig.waf.waits.inspect = Duration::from_secs(10);
    assert_eq!(rig.waf.longest(), Duration::from_secs(1 + 4 * 10 + 1 + 7));
}

#[test]
fn a_generation_of_an_engine_that_cannot_be_used_is_refused_at_import_activate_and_rollback() {
    let rig = rig(true);
    let (g1, other, second) = (
        rig.make(1),
        rig.make_for(Engine::ModSecurity, 2),
        rig.make_for(Engine::ModSecurity, 3),
    );
    rig.start_on(g1);
    let sentence = "kernel.engines has no inspector for the engine of the generation";
    let lines = |rig: &Rig| fields(&rig.lines()[0], &["action", "result", "reason"]).join(" ");

    // An activation: ModSecurity has none chosen, so the client expects none, and then the engine is what is refused:
    // 409 with the sentence, audited as denied. The store, the proxy and the history are untouched.
    let answer = rig.activate_none(other);
    assert_eq!(answer.status, StatusCode::CONFLICT);
    assert_eq!(answer.body["error"], sentence);
    assert_eq!(lines(&rig), "activate denied engine");
    assert_eq!(rig.current(), Some(g1));
    assert_eq!(rig.store().current(Engine::ModSecurity), Ok(None));
    assert!(rig.orders().is_empty());
    assert!(rig.history().is_empty());

    // A rollback of that engine to a generation of it: the history of the engine goes from `other` to `second`, which
    // the rules store chooses now.
    let line = Activation::new(
        SystemTime::now(),
        "ola",
        (other, second),
        Kind::Activate,
        Ended::Switched,
    )
    .of(Engine::ModSecurity);
    rig.admin.record_activation(&line).unwrap();
    rig.store().activate(second).unwrap();
    assert_eq!(rig.history().len(), 1);
    let answer = rig.rollback_of(Engine::ModSecurity, second);
    assert_eq!(answer.status, StatusCode::CONFLICT);
    assert_eq!(answer.body["error"], sentence);
    assert_eq!(lines(&rig), "rollback denied engine");
    assert_eq!(rig.store().current(Engine::ModSecurity), Ok(Some(second)));
    assert!(rig.orders().is_empty());
    assert_eq!(rig.history().len(), 1);

    // An import: 400 before anything is staged or tried, for a refused engine and for a name that is none.
    let rules = json!([{"name": "a.conf", "data": "YQo="}]);
    let answer = rig.import(&json!({"rules": rules, "engine": "modsecurity"}));
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    assert_eq!(answer.body["error"], sentence);
    for name in ["Coraza", "", "mod_security"] {
        let answer = rig.import(&json!({"rules": rules, "engine": name}));
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{name:?}");
        assert_eq!(
            answer.body["error"],
            "engine is not the name of an engine (coraza or modsecurity)"
        );
    }
    assert_eq!(rig.runs.load(Ordering::SeqCst), 0);
    assert_eq!(rig.store().list().unwrap().len(), 3);
    // Without the key the engine is the default engine, which is Coraza in this rig, and the import goes on to its
    // trial.
    let made = rig.import(&json!({"rules": rules}));
    assert_eq!(made.status, StatusCode::OK);
    assert_eq!(rig.runs.load(Ordering::SeqCst), 1);
    assert_eq!(rig.made_for(&made), Engine::Coraza);
}

#[test]
fn an_import_is_for_the_default_engine_unless_the_body_names_an_engine() {
    let rig = rig_with(false, None, Engine::ModSecurity);
    // Both engines can be used here, so that the engine of the generation tells which one the import was for.
    rig.modsecurity.store(true, Ordering::SeqCst);
    let rules = json!([{"name": "a.conf", "data": "YQo="}]);
    let made = rig.import(&json!({"rules": rules}));
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.body);
    assert_eq!(rig.made_for(&made), Engine::ModSecurity);
    let made = rig.import(&json!({"rules": rules, "engine": "coraza"}));
    assert_eq!(made.status, StatusCode::OK, "{:?}", made.body);
    assert_eq!(rig.made_for(&made), Engine::Coraza);
}

// ---- the engines ----

#[test]
fn an_engine_that_does_not_run_is_started_by_its_activation_and_a_rollback_goes_back_in_the_history_of_its_engine()
 {
    let rig = rig(true);
    rig.allow_modsecurity();
    let (c1, c2) = (rig.make(1), rig.make(2));
    let (m1, m2) = (
        rig.make_for(Engine::ModSecurity, 3),
        rig.make_for(Engine::ModSecurity, 4),
    );
    rig.start_on(c1);

    // ModSecurity does not run and has none chosen: the client expects none, and the activation starts the engine.
    let answer = rig.activate_none(m1);
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["result"], "switched");
    assert_eq!(answer.body["engine"], "modsecurity");
    // There is no generation before it: `from` is the generation itself, which no rollback goes back to.
    assert_eq!(answer.body["from"], m1.hex());
    assert_eq!(answer.body["generation"], m1.hex());
    assert_eq!(rig.store().current(Engine::ModSecurity), Ok(Some(m1)));
    assert_eq!(rig.current(), Some(c1));
    assert_eq!(rig.engines_asked(), ["modsecurity"]);
    let kept = rig.admin.activations(10).unwrap();
    assert_eq!(kept[0].engine, Some(Engine::ModSecurity));

    // The next generation of ModSecurity, then a switch of Coraza, which is the newest line of the history.
    assert_eq!(rig.activate(m2, m1).status, StatusCode::OK);
    assert_eq!(rig.activate(c2, c1).status, StatusCode::OK);
    assert_eq!(
        rig.engines_asked(),
        ["modsecurity", "modsecurity", "coraza"]
    );

    // A rollback of ModSecurity is not drawn to the line of Coraza, and goes to the generation before `m2`.
    let answer = rig.rollback_of(Engine::ModSecurity, m2);
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["generation"], m1.hex());
    assert_eq!(rig.store().current(Engine::ModSecurity), Ok(Some(m1)));
    assert_eq!(rig.current(), Some(c2));
    assert_eq!(
        rig.engines_asked().last().map(String::as_str),
        Some("modsecurity")
    );
    // A rollback that names no engine is one of the default engine.
    let answer = rig.rollback(c2);
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["engine"], "coraza");
    assert_eq!(rig.current(), Some(c1));
    // A name that is no engine is not taken.
    let answer = rig.post(
        Op::Rollback,
        json!({"engine": "Coraza", "expect": c1.hex()}),
    );
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
}

#[test]
fn what_the_client_expects_is_the_generation_chosen_for_the_engine_and_null_is_none() {
    let rig = rig(true);
    rig.allow_modsecurity();
    let (c1, c2) = (rig.make(1), rig.make(2));
    let m1 = rig.make_for(Engine::ModSecurity, 3);
    rig.start_on(c1);
    // Coraza has a generation chosen, so none is not what is expected; ModSecurity has none, so a generation is not.
    for answer in [rig.activate_none(c2), rig.activate(m1, c1)] {
        assert_eq!(answer.status, StatusCode::CONFLICT);
        assert_eq!(answer.body["error"], NOT_EXPECTED.0);
    }
    assert_eq!(rig.current(), Some(c1));
    assert_eq!(rig.store().current(Engine::ModSecurity), Ok(None));
    assert!(rig.orders().is_empty() && rig.history().is_empty());
    // The key is there in every request: one that leaves it out is not one that expects none.
    let answer = rig.post(Op::Activate, json!({"generation": m1.hex()}));
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    // The generation that is chosen is activated again: the engine that does not run is started by it.
    rig.store().activate(m1).unwrap();
    let answer = rig.activate(m1, m1);
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["result"], "switched");
    let answer = rig.activate(m1, m1);
    assert_eq!(answer.body["result"], "unchanged");
}

#[test]
fn a_proxy_that_does_not_report_its_engines_is_not_switched() {
    let rig = rig(true);
    let (c1, c2, c3) = (rig.make(1), rig.make(2), rig.make(3));
    rig.start_on(c1);
    assert_eq!(rig.activate(c2, c1).status, StatusCode::OK);
    let (orders, history) = (rig.orders().len(), rig.history().len());
    rig.proxy
        .as_ref()
        .unwrap()
        .old
        .store(true, Ordering::SeqCst);
    for answer in [rig.activate(c3, c2), rig.rollback(c2)] {
        assert_eq!(answer.status, StatusCode::CONFLICT);
        assert_eq!(
            answer.body["error"],
            "the proxy does not report its engines"
        );
    }
    assert_eq!(
        fields(&rig.lines()[0], &["action", "result", "reason"]),
        ["rollback", "denied", "version"]
    );
    assert_eq!(rig.current(), Some(c2));
    assert_eq!((rig.orders().len(), rig.history().len()), (orders, history));
}

#[test]
fn the_status_and_the_generations_tell_each_engine_its_chosen_and_serving_generation() {
    let rig = rig(true);
    rig.allow_modsecurity();
    let (c1, c2) = (rig.make(1), rig.make(2));
    let m1 = rig.make_for(Engine::ModSecurity, 3);
    rig.start_on(c1);
    assert_eq!(rig.activate_none(m1).status, StatusCode::OK);
    assert_eq!(rig.activate(c2, c1).status, StatusCode::OK);

    let status = rig.get(Op::Status, "/api/status", "").body;
    // The fields of an older version are those of the default engine, and `engines` has each engine.
    assert_eq!(status["current"], c2.hex());
    assert_eq!(status["rollback_to"], c1.hex());
    assert_eq!(
        status["engines"],
        json!([
            {"engine": "coraza", "current": c2.hex(), "rollback_to": c1.hex()},
            {"engine": "modsecurity", "current": m1.hex(), "rollback_to": null},
        ])
    );
    let running = &status["proxy"]["engines"];
    assert_eq!(running[0]["engine"], "coraza");
    assert_eq!(running[0]["generation"], c2.hex());
    assert_eq!(running[1]["engine"], "modsecurity");
    assert_eq!(running[1]["generation"], m1.hex());

    // A generation is chosen and serving for its engine.
    let generations = rig.get(Op::Generations, "/api/generations", "").body;
    let flags = |fingerprint: Fingerprint| {
        let item = generations["generations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["fingerprint"] == fingerprint.hex())
            .unwrap();
        (
            item["current"].as_bool().unwrap(),
            item["serving"].as_bool().unwrap(),
        )
    };
    assert_eq!(flags(c1), (false, false));
    assert_eq!(flags(c2), (true, true));
    assert_eq!(flags(m1), (true, true));
    // The generation that a rollback of its engine goes to is not removed, and the one of the other engine is.
    let answer = rig.remove(c1);
    assert_eq!(answer.status, StatusCode::CONFLICT);
    assert_eq!(
        answer.body["error"],
        "the generation is the target of a rollback"
    );
}

#[test]
fn the_status_names_the_default_engine() {
    for (engine, name) in [
        (Engine::Coraza, "coraza"),
        (Engine::ModSecurity, "modsecurity"),
    ] {
        let rig = rig_with(false, None, engine);
        let status = rig.get(Op::Status, "/api/status", "").body;
        assert_eq!(status["default_engine"], name);
    }
}

#[test]
fn the_notifications_route_says_that_they_are_not_configured_not_confirmed_or_reads_the_state() {
    let mut rig = rig(false);
    let answer = rig.get(Op::Notifications, "/api/notifications", "");
    assert_eq!(
        (answer.status, answer.body),
        (StatusCode::OK, json!({"configured": false}))
    );
    let dir = scratch();
    rig.waf.notifications = Some(dir.path().to_path_buf());
    let answer = rig.get(Op::Notifications, "/api/notifications", "");
    assert_eq!(
        (answer.status, answer.body),
        (
            StatusCode::OK,
            json!({"configured": true, "phase": "unconfirmed"})
        )
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let state = |at: u64| {
        format!(
            "{{\"version\":1,\"updated_at_ms\":{at},\"phase\":\"running\",\"status\":\"normal\",\"inspector\":\"up\",\"waiting\":0,\"failed\":0,\"dropped\":0}}\n"
        )
    };
    // The process writes the file with the mode 0600, in a directory of its own with the mode 0700.
    let write = |at: u64| {
        let path = dir.path().join("notify.state");
        let _ = fs::remove_file(&path);
        fs::write(&path, state(at)).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    };
    write(now);
    let answer = rig.get(Op::Notifications, "/api/notifications", "");
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["phase"], "running");
    assert_eq!(answer.body["inspector"], "up");
    write(now - 60_000);
    let answer = rig.get(Op::Notifications, "/api/notifications", "");
    assert_eq!(answer.body["phase"], "stale");
    assert!(answer.body.get("inspector").is_none());
    // A file that is not one that the process writes, and a directory that is not private, are not read.
    fs::write(dir.path().join("notify.state"), "{}\n").unwrap();
    assert_eq!(
        rig.get(Op::Notifications, "/api/notifications", "").status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    write(now);
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        rig.get(Op::Notifications, "/api/notifications", "").status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    // The route is for the viewer, takes a token, and has no way to send anything: one GET and no more.
    let route = ROUTES
        .iter()
        .filter(|r| r.path == "/api/notifications")
        .collect::<Vec<_>>();
    assert_eq!(route.len(), 1);
    assert_eq!(
        (route[0].method.as_str(), route[0].least, route[0].token),
        ("GET", Some(Role::Viewer), true)
    );
}

// ---- the reputation list ----

/// The list of a store: one network of each family and one line that allows.
const LIST: &str = "20.0.0.0/8\n2600::/16\n!21.0.0.0/8\n";

/// A directory for a reputation store in `rig`, with the permission 0700, which the route reads, and the age from
/// which a list in it is old.
fn reputation_store(rig: &mut Rig, max_age: Duration) -> PathBuf {
    let dir = rig.dir.path().join("reputation");
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    rig.waf.reputation = Some((dir.clone(), max_age));
    dir
}

fn proxy_says(rig: &Rig, reputation: &str) {
    *rig.proxy.as_ref().unwrap().reputation.lock().unwrap() = Some(reputation.to_owned());
}

#[test]
fn the_reputation_route_has_nothing_to_say_without_a_store_and_does_not_ask_the_proxy() {
    let rig = rig(true);
    let asked = Arc::new(AtomicBool::new(false));
    let flag = asked.clone();
    rig.on_status(move || flag.store(true, Ordering::SeqCst));
    let answer = rig.get(Op::Reputation, "/api/reputation", "");
    assert_eq!(
        (answer.status, answer.body),
        (StatusCode::OK, json!({"configured": false}))
    );
    assert!(!asked.load(Ordering::SeqCst));
    // The route is for the viewer, takes a token, and has no way to fetch or to change anything: one GET and no more.
    let routes = ROUTES
        .iter()
        .filter(|r| r.path == "/api/reputation")
        .collect::<Vec<_>>();
    assert_eq!(routes.len(), 1);
    assert_eq!(
        (routes[0].method.as_str(), routes[0].least, routes[0].token),
        ("GET", Some(Role::Viewer), true)
    );
}

#[test]
fn the_reputation_route_tells_the_chosen_list_and_the_list_the_proxy_uses_apart() {
    let mut rig = rig(true);
    let dir = reputation_store(&mut rig, Duration::from_secs(86_400));
    // Nothing is put in the store, and the proxy says nothing of a reputation store (an older proxy, or one that
    // has none): `current` and `proxy` are `null`.
    let answer = rig.get(Op::Reputation, "/api/reputation", "");
    assert_eq!(
        (answer.status, answer.body),
        (
            StatusCode::OK,
            json!({"configured": true, "current": null, "proxy": null})
        )
    );
    // The proxy turns the list on and has none in use.
    proxy_says(
        &rig,
        r#"{"enabled":true,"applied":null,"age_ms":null,"stale":null}"#,
    );
    let answer = rig.get(Op::Reputation, "/api/reputation", "");
    assert_eq!(
        answer.body,
        json!({
            "configured": true,
            "current": null,
            "proxy": {"enabled": true, "applied": null, "age_ms": null, "stale": null},
        })
    );

    // A list is put in: its digest, the ranges it keeps for each family and the allow line that was left out.
    let sha256 = Store::open(&dir)
        .unwrap()
        .import(LIST.as_bytes())
        .unwrap()
        .sha256;
    let answer = rig.get(Op::Reputation, "/api/reputation", "");
    assert_eq!(answer.status, StatusCode::OK);
    let current = &answer.body["current"];
    assert_eq!(current["sha256"], hex(&sha256));
    assert_eq!(
        (
            &current["ipv4_ranges"],
            &current["ipv6_ranges"],
            &current["allowed"]
        ),
        (&json!(1), &json!(1), &json!(1))
    );
    // The list was put in just now, a day is far from old, and the time is the time of the record.
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let at = current["checked_at_ms"].as_u64().unwrap();
    assert!((now - 60_000..=now + 1_000).contains(&at), "{at} {now}");
    assert!(current["age_ms"].as_u64().unwrap() < 60_000);
    assert_eq!(current["stale"], false);
    let mut keys: Vec<&str> = current
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "age_ms",
            "allowed",
            "checked_at_ms",
            "ipv4_ranges",
            "ipv6_ranges",
            "sha256",
            "stale"
        ]
    );
    // The proxy still says it uses none: the two are not mixed.
    assert_eq!(answer.body["proxy"]["applied"], Value::Null);

    // The proxy uses another list, which it was told of at another time and which is old.
    let other = Fingerprint::of(b"another list");
    proxy_says(
        &rig,
        &format!(
            r#"{{"enabled":false,"applied":"{}","age_ms":90000000,"stale":true}}"#,
            other.hex()
        ),
    );
    let answer = rig.get(Op::Reputation, "/api/reputation", "");
    assert_eq!(
        answer.body["proxy"],
        json!({"enabled": false, "applied": other.hex(), "age_ms": 90_000_000, "stale": true})
    );
    assert_eq!(answer.body["current"]["sha256"], hex(&sha256));
    assert_eq!(answer.body["current"]["stale"], false);
    // The limit is the one of the configuration: a list that is as old as it, which is none at all here, is old.
    rig.waf.reputation = Some((dir.clone(), Duration::ZERO));
    let answer = rig.get(Op::Reputation, "/api/reputation", "");
    assert_eq!(answer.body["current"]["stale"], true);
    // Nothing of the place of the store or of how the proxy reads it is in the answer.
    let text = answer.body.to_string();
    assert!(!text.contains(dir.to_str().unwrap()) && !text.contains("reputation_store"));
}

#[test]
fn the_reputation_route_is_unavailable_for_a_store_that_is_not_sound_and_for_a_reading_that_finds_one_going_on()
 {
    let mut rig = rig(true);
    let dir = reputation_store(&mut rig, Duration::from_secs(86_400));
    let asked = Arc::new(AtomicBool::new(false));
    let unavailable = |rig: &Rig| {
        let flag = asked.clone();
        rig.on_status(move || flag.store(true, Ordering::SeqCst));
        let answer = rig.get(Op::Reputation, "/api/reputation", "");
        // The answer says nothing of why, and the proxy is not asked: what is shown of the earlier moment is not kept.
        assert_eq!(
            (answer.status, answer.body),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                json!({"error": "unavailable"})
            )
        );
        assert!(!asked.load(Ordering::SeqCst));
        *rig.proxy.as_ref().unwrap().hook.lock().unwrap() = None;
    };
    let store = Store::open(&dir).unwrap();
    let sha256 = store.import(LIST.as_bytes()).unwrap().sha256;
    let list = dir.join(format!("{}.list", hex(&sha256)));
    let ok = |rig: &Rig| rig.get(Op::Reputation, "/api/reputation", "").status == StatusCode::OK;
    assert!(ok(&rig));

    // The list that is chosen differs from its name, though the record is whole: the proxy would keep the table that it
    // has, but the route reads the list again.
    let kept = fs::read(&list).unwrap();
    fs::write(&list, "22.0.0.0/8\n").unwrap();
    unavailable(&rig);
    fs::write(&list, &kept).unwrap();
    assert!(ok(&rig));
    // The list that is chosen is not there, and a list is there that no record chooses.
    fs::remove_file(&list).unwrap();
    unavailable(&rig);
    fs::write(&list, &kept).unwrap();
    fs::set_permissions(&list, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(ok(&rig));
    fs::remove_file(dir.join("current")).unwrap();
    unavailable(&rig);
    // A store that is not a directory of its own: not there, and not private.
    fs::write(dir.join("current"), format!("{}\n", hex(&sha256))).unwrap();
    fs::set_permissions(dir.join("current"), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(ok(&rig));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).unwrap();
    unavailable(&rig);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    rig.waf.reputation = Some((dir.join("none"), Duration::from_secs(1)));
    unavailable(&rig);
    rig.waf.reputation = Some((dir.clone(), Duration::from_secs(86_400)));
    assert!(ok(&rig));

    // One reading at a time: a request that finds one going on is answered at once, and the slot is given back when
    // that one is done.
    let reading = rig.waf.reading().ok().expect("the slot is free");
    unavailable(&rig);
    drop(reading);
    assert!(ok(&rig));
}

// ---- the try of an edit ----

impl Rig {
    fn try_it(&self, body: &Value) -> Answer {
        self.call(Op::Try, "POST", "/api/try", "", &body.to_string())
    }

    /// The directories of the store that hold a bundle between a start and an end, by name: `staging` and `tries`.
    fn leftovers(&self) -> (usize, usize) {
        let count = |name: &str| {
            fs::read_dir(self.dir.path().join("rules").join(name)).map_or(0, Iterator::count)
        };
        (count("staging"), count("tries"))
    }
}

fn try_body(base: Fingerprint, request: Value) -> Value {
    json!({
        "base": base.hex(),
        "put": [{"path": "rules/fp.conf", "data": b64(b"SecDebugLogLevel 9\n")}],
        "load": ["rules/fp.conf", "rules/r.conf"],
        "probe": {"host": "shop.example", "method": "POST", "path": "/cart", "request": request},
    })
}

#[test]
fn a_try_runs_the_base_and_the_edit_makes_no_generation_leaves_nothing_and_writes_one_line_with_no_content()
 {
    let rig = rig(false);
    let base = rig.make(1);
    rig.trying.lock().unwrap().block_base = true;
    let secret = "SESSION=secret-cookie-value";
    let answer = rig.try_it(&try_body(
        base,
        json!({"query": "q=%3Cscript%3E", "headers": [{"name": "Cookie", "value": secret}], "body": {"type": "application/x-www-form-urlencoded", "data": b64(b"password=secret-body-value")}}),
    ));
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    // The base is blocked in the fake and the edit is not: the request passes, and no sample was newly stopped.
    assert_eq!(answer.body["request"]["effect"], "passes");
    assert_eq!(answer.body["samples"]["tried"], 27);
    assert_eq!(
        answer.body["samples"]["newly_passing"]
            .as_array()
            .unwrap()
            .len(),
        27
    );
    assert_eq!(answer.body["changed"], true);
    assert_eq!(answer.body["base"], base.hex());
    assert_ne!(answer.body["edited"], base.hex());
    // Both generations block, and the samples say the places they were put in: a `POST` has a form.
    assert_eq!(
        (&answer.body["mode"], &answer.body["edited_mode"]),
        (&json!("block"), &json!("block"))
    );
    assert_eq!(
        answer.body["samples"]["places"],
        json!(["query", "form", "cookie"])
    );
    // Two runs: the base in its own directory and the edit in a directory of the tries, which was there while it ran; of 28 requests.
    let runs = rig.trying.lock().unwrap().runs.clone();
    assert_eq!(runs.len(), 2);
    assert_eq!(
        runs[0].0,
        rig.dir
            .path()
            .join("rules")
            .join("generations")
            .join(base.hex())
    );
    assert!(
        runs[1]
            .0
            .starts_with(rig.dir.path().join("rules").join("tries"))
    );
    assert_eq!(
        (runs[0].2, runs[1].2, runs[0].3, runs[1].3),
        (28, 28, true, true)
    );
    // Nothing is left: no generation, no staged bundle, no bundle of a try. It is no trial of an import.
    assert_eq!(rig.store().list().unwrap().len(), 1);
    assert_eq!(rig.leftovers(), (0, 0));
    assert_eq!(rig.runs.load(Ordering::SeqCst), 0);
    // One line: the action, the edited generation as the target, the base and the edit; and none of what was pasted, here or in the answer.
    let lines = rig.lines();
    assert_eq!(lines.len(), 1);
    assert_eq!(
        fields(&lines[0], &["action", "result", "actor", "before", "after"]),
        [
            "try",
            "ok",
            "ola",
            base.hex().as_str(),
            answer.body["edited"].as_str().unwrap()
        ]
    );
    assert_eq!(lines[0]["target"], answer.body["edited"]);
    for text in [lines[0].to_string(), answer.body.to_string()] {
        for secret in [
            secret,
            "secret-body-value",
            "%3Cscript%3E",
            "/cart",
            "shop.example",
        ] {
            assert!(!text.contains(secret), "{secret}");
        }
    }
}

#[test]
fn the_answer_has_the_mode_of_each_generation_and_a_request_with_no_body_has_no_form() {
    let rig = rig(false);
    let base = rig.make(1);
    // An edit that makes the generation only detect, for a `GET`: the modes differ, and there is no form among the places.
    let mut body = try_body(base, json!({}));
    body["detect_only"] = json!(true);
    body["probe"]["method"] = json!("GET");
    let answer = rig.try_it(&body);
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(
        (&answer.body["mode"], &answer.body["edited_mode"]),
        (&json!("block"), &json!("detect"))
    );
    assert_eq!(answer.body["samples"]["places"], json!(["query", "cookie"]));
    assert_eq!(answer.body["samples"]["tried"], 18);
}

#[test]
fn a_try_takes_no_lock_of_the_rules_store_and_the_base_cannot_be_removed_while_it_runs() {
    let rig = rig(false);
    let (base, other) = (rig.make(1), rig.make(2));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (path, log) = (rig.dir.path().join("rules"), seen.clone());
    rig.trying.lock().unwrap().hook = Some(Box::new(move || {
        let mut store = FileStore::open(&path).unwrap();
        // The lock of the store is free: a bundle is staged and made, a generation is chosen, one that nothing uses is removed.
        let made = bundle(Engine::Coraza, 3, Mode::Block, Routes::default());
        log.lock().unwrap().push(
            store
                .stage(&made)
                .map(|_| ())
                .and_then(|()| store.commit().map(|_| ()))
                .map_err(|e| e.0),
        );
        log.lock()
            .unwrap()
            .push(store.activate(other).map_err(|e| e.0));
        // The base is held, as a running proxy holds a generation.
        log.lock()
            .unwrap()
            .push(store.remove(base).map_err(|e| e.0));
    }));
    let answer = rig.try_it(&try_body(base, json!({"query": "a=1"})));
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(
        *seen.lock().unwrap(),
        [
            Ok(()),
            Ok(()),
            Err("the generation is used by a running proxy")
        ]
    );
    // After the try the hold is let go: the base can be removed, once it is not the chosen one.
    assert_eq!(rig.current(), Some(other));
    rig.store().remove(base).unwrap();
}

#[test]
fn a_second_try_is_409_a_base_that_is_not_there_is_404_and_the_input_that_is_refused_starts_nothing()
 {
    let rig = rig(false);
    let base = rig.make(1);
    {
        let _trying = rig.waf.trying().unwrap_or_else(|_| panic!("taken"));
        let answer = rig.try_it(&try_body(base, json!({})));
        assert_eq!(
            (answer.status, answer.body["error"].as_str()),
            (StatusCode::CONFLICT, Some("a try is under way"))
        );
    }
    assert!(rig.trying.lock().unwrap().runs.is_empty());
    assert_eq!(
        rig.try_it(&try_body(Fingerprint::of(b"none"), json!({})))
            .status,
        StatusCode::NOT_FOUND
    );
    // A header that would start another field is refused with the name of the header, and no run starts, no line is written.
    let bad = rig.try_it(&try_body(
        base,
        json!({"headers": [{"name": "X-A", "value": "a\r\nHost: evil"}]}),
    ));
    assert_eq!(
        (bad.status, bad.body["subject"].as_str()),
        (StatusCode::BAD_REQUEST, Some("X-A"))
    );
    let bad = rig.try_it(&json!({"base": base.hex(), "probe": {"host": "a", "method": "GET", "path": "/"}, "crs": true}));
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert!(rig.trying.lock().unwrap().runs.is_empty());
    assert!(rig.lines().is_empty());
    assert_eq!(rig.leftovers(), (0, 0));
    // A base of an engine that cannot be used here is refused as an import is, and so is an edit that makes one.
    let ms = rig.make_for(Engine::ModSecurity, 5);
    let answer = rig.try_it(&try_body(ms, json!({})));
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
    let mut engine = try_body(base, json!({}));
    engine["engine"] = "modsecurity".into();
    assert_eq!(rig.try_it(&engine).status, StatusCode::BAD_REQUEST);
    assert!(rig.trying.lock().unwrap().runs.is_empty());
}

#[test]
fn a_run_that_fails_is_422_with_the_run_and_everything_is_given_back_and_a_stop_ends_a_try() {
    let rig = rig(false);
    let base = rig.make(1);
    rig.trying.lock().unwrap().fail = Some((1, Failed::NotReady));
    let answer = rig.try_it(&try_body(base, json!({})));
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        (answer.body["run"].as_str(), answer.body["error"].as_str()),
        (Some("edited"), Some("the try failed"))
    );
    assert_eq!(rig.leftovers(), (0, 0));
    assert_eq!(
        fields(&rig.lines()[0], &["action", "result", "reason"]),
        ["try", "failed", "trial"]
    );
    // The runs are counted over the whole life of the rig: this is the third.
    rig.trying.lock().unwrap().fail = Some((2, Failed::NotReady));
    let answer = rig.try_it(&try_body(base, json!({})));
    assert_eq!(
        (answer.status, answer.body["run"].as_str()),
        (StatusCode::UNPROCESSABLE_ENTITY, Some("base"))
    );
    // The second run was not made after the first failed.
    assert_eq!(rig.trying.lock().unwrap().runs.len(), 3);
    rig.waf.interrupt();
    let answer = rig.try_it(&try_body(base, json!({})));
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(answer.body["failure"], "stopped by a signal");
    assert_eq!(rig.leftovers(), (0, 0));
}

#[test]
fn a_try_is_not_started_when_the_audit_log_cannot_take_its_line() {
    let rig = rig(false);
    let base = rig.make(1);
    rig.audit_fails.store(true, Ordering::SeqCst);
    let answer = rig.try_it(&try_body(base, json!({})));
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(rig.trying.lock().unwrap().runs.is_empty());
    assert_eq!(rig.leftovers(), (0, 0));
}

#[test]
fn a_run_that_leaves_a_process_or_a_directory_fails_the_try_as_the_trial_of_an_import_does() {
    let rig = rig(false);
    let base = rig.make(1);
    // The runs are counted over the whole life of the rig: the edited run of the first try is the second.
    rig.trying.lock().unwrap().unclean = Some(1);
    let answer = rig.try_it(&try_body(base, json!({})));
    assert_eq!(answer.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        (
            answer.body["run"].as_str(),
            answer.body["failure"].as_str(),
            answer.body["unclean"].as_bool()
        ),
        (
            Some("edited"),
            Some("the inspector did not stop cleanly; a process or a directory may be left behind"),
            Some(true)
        )
    );
    assert_eq!(rig.leftovers(), (0, 0));
    // The base that does not end cleanly stops the try before the second run.
    rig.trying.lock().unwrap().unclean = Some(2);
    let answer = rig.try_it(&try_body(base, json!({})));
    assert_eq!(answer.body["run"].as_str(), Some("base"));
    assert_eq!(rig.trying.lock().unwrap().runs.len(), 3);
    assert_eq!(
        fields(&rig.lines()[0], &["action", "result", "reason"]),
        ["try", "failed", "trial"]
    );
}

#[test]
fn a_request_that_one_engine_refuses_is_tried_by_neither_and_each_run_gets_the_request_for_its_engine()
 {
    let rig = rig(false);
    rig.allow_modsecurity();
    let base = rig.make(1);
    // An XML body is read by Coraza and refused (415) by ModSecurity, so an edit that moves the generation from one to the other
    // has no request that both could be given.
    let request = json!({"body": {"type": "application/xml", "data": b64(b"<a>b</a>")}});
    let mut body = try_body(base, request.clone());
    body["engine"] = "modsecurity".into();
    let answer = rig.try_it(&body);
    assert_eq!(answer.status, StatusCode::OK, "{:?}", answer.body);
    assert_eq!(
        answer.body["request"],
        json!({"proxy_answer": 415, "reason": "body type not supported", "engine": "modsecurity", "run": "edited"})
    );
    // Both runs have the samples only (27: the method is POST), and each was made for its own engine.
    let log = rig.trying.lock().unwrap();
    assert_eq!(log.engines, [Engine::Coraza, Engine::ModSecurity]);
    assert_eq!((log.runs[0].2, log.runs[1].2), (27, 27));
    drop(log);
    // Without a change of the engine both runs have the request.
    let answer = rig.try_it(&try_body(base, request));
    assert_eq!(answer.body["request"]["effect"], "not_reproduced");
    let log = rig.trying.lock().unwrap();
    assert_eq!((log.runs[2].2, log.runs[3].2), (28, 28));
}

#[test]
fn the_refusals_of_the_rules_store_say_what_a_try_is_about() {
    for (store, words) in [
        (
            "the bundle cannot be written to the rules store",
            "the edited rules cannot be written to the rules store",
        ),
        (
            "the generation is being removed",
            "the base generation is being removed",
        ),
        (
            "the rules store directory cannot be read",
            "the rules store directory cannot be read",
        ),
    ] {
        let answer = tryout::try_refused(StoreError(store));
        assert_eq!(
            (answer.status, answer.body["error"].as_str()),
            (StatusCode::CONFLICT, Some(words))
        );
    }
}
