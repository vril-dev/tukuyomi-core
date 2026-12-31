use std::future::poll_fn;
use std::io;
use std::io::Write;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::mpsc::{Receiver, sync_channel};
use std::thread::{self, JoinHandle};

use flate2::Compression;
use flate2::write::GzEncoder;
use tokio::io::AsyncWrite;
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::{Builder, Runtime};
use tokio::sync::{Semaphore, oneshot};
use tokio::task::JoinHandle as Served;
use tokio::time::{sleep, timeout};
use tukuyomi_kernel::{Engine, Matched, Reason, Verdict};

use super::*;
use crate::config::{
    Capture, CaptureMode, ForwardConfig, Keep, PolicyConfig, ProxyConfig, RouteConfig,
};
use crate::forward::group::Secret;
use crate::inbound::challenge::Challenge;
use crate::inbound::http1::run as run_session;
use crate::inbound::session::{RequestIds, serve, serve_on};
use crate::inbound::transport::tls::Tls;
use crate::inspect::driver::{Answer, Ingress, Outcome, Work};
use crate::inspect::engines::Gates;
use crate::log::capture::{self, Captures};
use crate::log::counters::Counters;
use crate::log::{Lines, recording};
use crate::policy::RateLimit;
use crate::policy::reputation::Reputation;
use crate::route::{Rule, Table};
use crate::rules::bundle::{self, Fingerprint};
use crate::rules::routes::{Route, Routes};
use crate::rules::store::ENGINES;

pub(in crate::gateway::inbound) const FORM: &str = "application/x-www-form-urlencoded";
const BUDGET: usize = 1 << 20;
const PERMITS: usize = 4;

pub(in crate::gateway::inbound) fn pair(name: &str, value: &str) -> (String, String) {
    (name.to_string(), value.to_string())
}

/// One gzip member of `data`.
pub(in crate::gateway::inbound) fn gz(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}
#[test]
fn a_stage_ends_at_the_earlier_of_its_own_end_and_the_request_time() {
    let start = Instant::now();
    let request_by = start + Duration::from_secs(10);
    assert_eq!(
        stage(start, Duration::from_secs(11), request_by),
        start + Duration::from_secs(10)
    );
    assert_eq!(
        stage(start, Duration::from_secs(3), request_by),
        start + Duration::from_secs(3)
    );
    assert_eq!(after(start, Duration::MAX), start);
}

// ---- the connection, over real sockets, with a driver that is a thread in this test ----

pub(in crate::gateway::inbound) fn config() -> ProxyConfig {
    let secs = Duration::from_secs;
    ProxyConfig {
        listeners: Vec::new(),
        max_conns: 16,
        max_head_bytes: 8192,
        max_body: 1024,
        inspect_body: 1024,
        max_body_wire: 4096,
        max_buffered_bytes: BUDGET,
        upstream_max_headers: 64,
        upstream_max_head_bytes: 8192,
        upstream_head_wire: 65536,
        drive_slice: Duration::from_millis(10),
        ready_wait: secs(5),
        head_read: secs(5),
        body_read: secs(5),
        inspect_wait: secs(5),
        upstream_connect: secs(5),
        upstream_header: secs(5),
        request_total: secs(10),
        response_idle: secs(5),
        conn_total: secs(20),
        stop_inspect: secs(1),
        stop_wait: secs(5),
        // A connection is not kept, unless a test turns it on.
        keepalive_timeout: Duration::ZERO,
        keepalive_requests: 1000,
        keepalive_time: secs(10),
        lingering_time: secs(1),
        lingering_timeout: Duration::from_millis(100),
        lingering_bytes: 1 << 20,
        trusted_proxies: Vec::new(),
        upstream_keepalive: 0,
        upstream_keepalive_timeout: secs(5),
        upstream_keepalive_requests: 1000,
        socket_activation: false,
        inspect_response_body: 1024,
        inspect_response_wait: Duration::from_secs(2),
    }
}

/// What the driver of a test does with a ticket.
#[derive(Clone, Copy)]
pub(in crate::gateway::inbound) enum Mode {
    /// Answers every ticket with this.
    Answer(Outcome),
    /// Answers a ticket for Coraza with the first and one for ModSecurity with the second.
    Split(Outcome, Outcome),
    /// Answers a ticket for a request with the first and a ticket for a response with the second.
    Respond(Outcome, Outcome),
    /// Keeps every ticket and never answers.
    Hold,
    /// The driver is gone: the way to it is closed.
    Gone,
    /// The way to the driver is full.
    Full,
}

#[derive(Debug)]
pub(in crate::gateway::inbound) struct Seen {
    pub(in crate::gateway::inbound) method: String,
    pub(in crate::gateway::inbound) uri: String,
    pub(in crate::gateway::inbound) proto: String,
    /// The engine that the ticket was made for.
    pub(in crate::gateway::inbound) engine: Engine,
    /// The address the inspection was told is the client's.
    pub(in crate::gateway::inbound) client: SocketAddr,
    pub(in crate::gateway::inbound) headers: Vec<(String, String)>,
    pub(in crate::gateway::inbound) body: Vec<u8>,
    /// The body goes on after the bytes in `body`.
    pub(in crate::gateway::inbound) cut: bool,
    /// For a ticket that was kept: the connection had dropped its end when the driver stopped.
    abandoned: bool,
}

/// What the driver answers for `outcome` of `engine`: a verdict comes with the generation that gave it, as it does
/// from the driver.
fn answered(outcome: Outcome, engine: Engine) -> Answer {
    let by = match outcome {
        Outcome::Verdict(verdict) => Some(Judge {
            generation: Fingerprint::from_hex(&[b'7'; 64]).unwrap(),
            engine,
            mode: bundle::Mode::Block,
            verdict,
            matched: Matched::NONE,
        }),
        Outcome::Refused(_) | Outcome::Unavailable => None,
    };
    Answer { outcome, by }
}

/// The driver of a test: `answer` is what it answers a ticket for Coraza and a ticket for ModSecurity, or none.
fn driver(
    rx: Receiver<Msg>,
    answer: Option<[Outcome; 2]>,
    response: Option<Outcome>,
) -> JoinHandle<Vec<Seen>> {
    thread::spawn(move || {
        let mut kept = Vec::new();
        while let Ok(msg) = rx.recv() {
            let Msg::Ticket(ticket) = msg else { continue };
            let req = match &ticket.work {
                Work::Request(req) => req,
                Work::Response(resp) => {
                    // What a response ticket tells is kept like a request: the method of the request, the path, the
                    // fields and the bytes of the response.
                    let seen = Seen {
                        engine: ticket.engine,
                        method: format!("RESPONSE {}", resp.status),
                        uri: String::from_utf8_lossy(&resp.path).into_owned(),
                        proto: String::from_utf8_lossy(resp.resp_proto).into_owned(),
                        client: resp.client,
                        headers: resp
                            .headers
                            .iter()
                            .map(|(n, v)| {
                                (
                                    String::from_utf8_lossy(n).into_owned(),
                                    String::from_utf8_lossy(v).into_owned(),
                                )
                            })
                            .collect(),
                        body: resp.body.bytes.to_vec(),
                        cut: resp.cut,
                        abandoned: false,
                    };
                    match response {
                        Some(outcome) => {
                            let _ = ticket.reply.send(answered(outcome, ticket.engine));
                            kept.push((seen, None));
                        }
                        None => kept.push((seen, Some(ticket))),
                    }
                    continue;
                }
            };
            let seen = Seen {
                engine: ticket.engine,
                method: String::from_utf8_lossy(&req.method).into_owned(),
                uri: String::from_utf8_lossy(&req.uri).into_owned(),
                proto: String::from_utf8_lossy(req.proto).into_owned(),
                client: req.client,
                headers: req
                    .headers
                    .iter()
                    .map(|(n, v)| {
                        (
                            String::from_utf8_lossy(n).into_owned(),
                            String::from_utf8_lossy(v).into_owned(),
                        )
                    })
                    .collect(),
                body: req.body.bytes.to_vec(),
                cut: req.cut,
                abandoned: false,
            };
            match answer {
                Some(outcomes) => {
                    let outcome = outcomes[usize::from(ticket.engine == Engine::ModSecurity)];
                    let _ = ticket.reply.send(answered(outcome, ticket.engine));
                    kept.push((seen, None));
                }
                None => kept.push((seen, Some(ticket))),
            }
        }
        kept.into_iter()
            .map(|(seen, ticket)| Seen {
                abandoned: ticket.is_some_and(|t| t.reply.is_closed()),
                ..seen
            })
            .collect()
    })
}

pub(in crate::gateway::inbound) struct Rig {
    pub(in crate::gateway::inbound) ctx: Arc<Ctx>,
    listener: TcpListener,
    tx: Option<SyncSender<Msg>>,
    driver: Option<JoinHandle<Vec<Seen>>>,
    /// The receiving end of a way that is full, kept so that it stays open.
    _full: Option<Receiver<Msg>>,
    /// The lines that the connections wrote to the record.
    pub(in crate::gateway::inbound) lines: Lines,
}

fn runtime() -> Runtime {
    Builder::new_current_thread().enable_all().build().unwrap()
}

/// Runs a test body; a body that hangs fails the test instead of the run.
pub(in crate::gateway::inbound) fn run<F: std::future::Future>(body: F) -> F::Output {
    runtime().block_on(async {
        timeout(Duration::from_secs(60), body)
            .await
            .expect("the test hung")
    })
}

impl Rig {
    /// A rig whose one group has one server, at an address where nothing listens, so a request that goes on ends
    /// in 502.
    pub(in crate::gateway::inbound) async fn new(cfg: ProxyConfig, mode: Mode) -> Rig {
        let server = "127.0.0.1:2".parse().unwrap();
        Rig::with(cfg, mode, &ForwardConfig::of(&[server])).await
    }

    pub(in crate::gateway::inbound) async fn with(
        cfg: ProxyConfig,
        mode: Mode,
        forward: &ForwardConfig,
    ) -> Rig {
        Rig::with_tls(cfg, mode, forward, Tls::none()).await
    }

    /// The same, for a proxy with the listeners of `cfg`, of which `tls` holds the TLS ones.
    pub(in crate::gateway::inbound) async fn with_tls(
        cfg: ProxyConfig,
        mode: Mode,
        forward: &ForwardConfig,
        tls: Tls,
    ) -> Rig {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let budget = Arc::new(Semaphore::new(cfg.max_buffered_bytes));
        let (tx, rx) = sync_channel(if matches!(mode, Mode::Full) {
            1
        } else {
            PERMITS + 1
        });
        let (log, lines) = recording();
        let shared = Arc::new(Shared {
            budget,
            gates: Gates::new(PERMITS, PERMITS, 2),
            log,
            captures: None,
            ingress: Arc::new(Ingress::new(tx.clone())),
            ids: RequestIds::new().unwrap(),
            counters: Counters::start(),
            setup: SharedSetup::new(Setup::new(
                cfg,
                [0; 32],
                forward,
                tls,
                None,
                PolicyConfig::default(),
                Keep::BestEffort,
                CaptureMode::Off,
                &Secret::fixed(),
                None,
            )),
            sticky: Secret::fixed(),
            reputation: None,
        });
        let ctx = Arc::new(Ctx {
            setup: shared.setup.current(),
            shared,
        });
        let (driver, full) = match mode {
            Mode::Answer(outcome) => (
                Some(driver(rx, Some([outcome, outcome]), Some(outcome))),
                None,
            ),
            Mode::Split(coraza, modsecurity) => (
                Some(driver(rx, Some([coraza, modsecurity]), Some(coraza))),
                None,
            ),
            Mode::Respond(request, response) => (
                Some(driver(rx, Some([request, request]), Some(response))),
                None,
            ),
            Mode::Hold => (Some(driver(rx, None, None)), None),
            Mode::Gone => (None, None),
            Mode::Full => {
                tx.try_send(Msg::Stop {
                    inspect_by: std::time::Instant::now(),
                })
                .unwrap();
                (None, Some(rx))
            }
        };
        Rig {
            ctx,
            listener,
            tx: Some(tx),
            driver,
            _full: full,
            lines,
        }
    }

    /// The same rig, with the setup that `change` makes of this one. No connection has started.
    fn amended(mut self, change: impl FnOnce(&mut Setup)) -> Rig {
        let ctx = Arc::try_unwrap(self.ctx).unwrap_or_else(|_| panic!("no connection has started"));
        let shared =
            Arc::try_unwrap(ctx.shared).unwrap_or_else(|_| panic!("no connection has started"));
        let Shared {
            budget,
            gates,
            log,
            captures,
            ingress,
            ids,
            counters,
            setup: current,
            sticky,
            reputation,
        } = shared;
        // The shared state held the setup too; with it gone, the context holds the setup alone.
        drop(current);
        let mut setup =
            Arc::try_unwrap(ctx.setup).unwrap_or_else(|_| panic!("no connection has started"));
        change(&mut setup);
        let shared = Arc::new(Shared {
            budget,
            gates,
            log,
            captures,
            ingress,
            ids,
            counters,
            setup: SharedSetup::new(setup),
            sticky,
            reputation,
        });
        self.ctx = Arc::new(Ctx {
            setup: shared.setup.current(),
            shared,
        });
        self
    }

    /// The same rig, with the list of a reputation store in use. No connection has started.
    pub(in crate::gateway::inbound) fn with_reputation(mut self, reputation: Reputation) -> Rig {
        let Ctx { shared, setup } =
            Arc::try_unwrap(self.ctx).unwrap_or_else(|_| panic!("no connection has started"));
        let mut shared =
            Arc::try_unwrap(shared).unwrap_or_else(|_| panic!("no connection has started"));
        shared.reputation = Some(Arc::new(reputation));
        self.ctx = Arc::new(Ctx {
            setup,
            shared: Arc::new(shared),
        });
        self
    }

    /// The same rig, with the queue of the copies of the requests that a rule judged. No connection has started.
    fn with_captures(mut self, captures: Captures) -> Rig {
        let Ctx { shared, setup } =
            Arc::try_unwrap(self.ctx).unwrap_or_else(|_| panic!("no connection has started"));
        let mut shared =
            Arc::try_unwrap(shared).unwrap_or_else(|_| panic!("no connection has started"));
        shared.captures = Some(captures);
        self.ctx = Arc::new(Ctx {
            setup,
            shared: Arc::new(shared),
        });
        self
    }

    /// The same rig, answering the challenge of the CA as `challenge` says.
    pub(in crate::gateway::inbound) fn with_challenge(self, challenge: Challenge) -> Rig {
        self.amended(|setup| setup.challenge = Some(challenge))
    }

    /// A client connects and the connection is served in the background.
    pub(in crate::gateway::inbound) async fn connect(&self) -> (TcpStream, Served<()>) {
        let client = TcpStream::connect(self.listener.local_addr().unwrap())
            .await
            .unwrap();
        let (sock, peer) = self.listener.accept().await.unwrap();
        let local = sock.local_addr().unwrap();
        let task = tokio::spawn(serve(
            sock,
            peer,
            local,
            self.ctx.clone(),
            0,
            Instant::now(),
        ));
        (client, task)
    }

    /// A client connects and the connection is served in the background as the listener at `listener` serves it.
    pub(in crate::gateway::inbound) async fn connect_on(
        &self,
        listener: usize,
    ) -> (TcpStream, Served<()>) {
        let client = TcpStream::connect(self.listener.local_addr().unwrap())
            .await
            .unwrap();
        let (sock, peer) = self.listener.accept().await.unwrap();
        let local = sock.local_addr().unwrap();
        let task = tokio::spawn(serve_on(sock, peer, local, self.ctx.clone(), listener));
        (client, task)
    }

    /// The same as `connect_on`, for a connection that is served as if `peer` were the address it came from.
    pub(in crate::gateway::inbound) async fn connect_from(
        &self,
        peer: SocketAddr,
        listener: usize,
    ) -> (TcpStream, Served<()>) {
        let client = TcpStream::connect(self.listener.local_addr().unwrap())
            .await
            .unwrap();
        let (sock, _) = self.listener.accept().await.unwrap();
        let local = sock.local_addr().unwrap();
        let task = tokio::spawn(serve_on(sock, peer, local, self.ctx.clone(), listener));
        (client, task)
    }

    /// Waits for the connection to end and the driver to stop; checks that nothing is held any more.
    pub(in crate::gateway::inbound) async fn finish(self, served: Served<()>) -> Vec<Seen> {
        timeout(Duration::from_secs(30), served)
            .await
            .expect("the connection ended")
            .unwrap();
        self.finish_ctx().await
    }

    /// The same for a rig whose connections have all ended.
    async fn finish_ctx(mut self) -> Vec<Seen> {
        self.ctx.shared.ingress.close();
        drop(self.tx.take());
        // The driver stops when the last sender is gone. The streams of an HTTP/2 connection are tasks of their own
        // that drop theirs when they next run, so the runtime must not be blocked while it waits.
        let seen = match self.driver.take() {
            Some(driver) => {
                timeout(Duration::from_secs(30), async {
                    while !driver.is_finished() {
                        sleep(Duration::from_millis(5)).await;
                    }
                })
                .await
                .expect("the driver stopped");
                driver.join().unwrap()
            }
            None => Vec::new(),
        };
        assert_eq!(
            self.ctx.shared.budget.available_permits(),
            self.ctx.setup.cfg.max_buffered_bytes
        );
        for engine in ENGINES {
            let gate = self.ctx.shared.gates.of(engine);
            assert_eq!(gate.inspect.available_permits(), PERMITS);
            assert_eq!(gate.response.available_permits(), PERMITS);
        }
        seen
    }
}

pub(in crate::gateway::inbound) async fn put(sock: &TcpStream, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        sock.writable().await.unwrap();
        match sock.try_write(bytes) {
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => panic!("write failed: {e}"),
        }
    }
}

/// Ends the sending direction of a client.
pub(in crate::gateway::inbound) async fn finish_sending(sock: &mut TcpStream) {
    poll_fn(|cx| Pin::new(&mut *sock).poll_shutdown(cx))
        .await
        .unwrap();
}

/// Everything the server sends until it closes.
pub(in crate::gateway::inbound) async fn read_all(sock: &TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    timeout(Duration::from_secs(30), async {
        loop {
            sock.readable().await.unwrap();
            match sock.try_read(&mut buf) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
    })
    .await
    .expect("the server closed the connection");
    out
}

pub(in crate::gateway::inbound) struct Parsed {
    pub(in crate::gateway::inbound) status: u16,
    pub(in crate::gateway::inbound) headers: Vec<(String, String)>,
    pub(in crate::gateway::inbound) body: Vec<u8>,
}

impl Parsed {
    pub(in crate::gateway::inbound) fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

pub(in crate::gateway::inbound) fn parse_response(raw: &[u8]) -> Parsed {
    let mut storage = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut storage);
    let httparse::Status::Complete(n) = response.parse(raw).expect("a response") else {
        panic!("an incomplete response: {:?}", String::from_utf8_lossy(raw));
    };
    Parsed {
        status: response.code.unwrap(),
        headers: response
            .headers
            .iter()
            .map(|h| {
                (
                    h.name.to_string(),
                    String::from_utf8_lossy(h.value).into_owned(),
                )
            })
            .collect(),
        body: raw[n..].to_vec(),
    }
}

/// One request, one connection, and what came back and what the driver saw.
async fn exchange(cfg: ProxyConfig, mode: Mode, request: &[u8]) -> (Vec<u8>, Vec<Seen>) {
    let rig = Rig::new(cfg, mode).await;
    let (client, task) = rig.connect().await;
    put(&client, request).await;
    let response = read_all(&client).await;
    // A client that has closed does not keep the connection in its last wait.
    drop(client);
    let seen = rig.finish(task).await;
    (response, seen)
}

/// Like `exchange`, but the connection is run as `serve` runs it, and the reply that its record line is made
/// of comes back as well.
async fn exchange_with_reply(
    cfg: ProxyConfig,
    mode: Mode,
    request: &[u8],
) -> (Vec<u8>, Vec<Seen>, Reply) {
    let rig = Rig::new(cfg, mode).await;
    let client = TcpStream::connect(rig.listener.local_addr().unwrap())
        .await
        .unwrap();
    let (sock, peer) = rig.listener.accept().await.unwrap();
    let local = sock.local_addr().unwrap();
    let ctx = rig.ctx.clone();
    let (sent, reply) = oneshot::channel();
    let task = tokio::spawn(async move {
        let summary = run_session(sock, peer, local, &ctx, 0, Instant::now(), Scheme::Http).await;
        let _ = sent.send(summary.last);
    });
    put(&client, request).await;
    let response = read_all(&client).await;
    drop(client);
    let seen = rig.finish(task).await;
    (response, seen, reply.await.unwrap())
}

pub(in crate::gateway::inbound) fn form_post(body_lines: &str) -> Vec<u8> {
    format!("POST /p?q=1 HTTP/1.1\r\nHost: example.test\r\nContent-Type: {FORM}\r\n{body_lines}")
        .into_bytes()
}

const ALLOW: Outcome = Outcome::Verdict(Verdict::Allow);

pub(in crate::gateway::inbound) const BLOCK: Outcome = Outcome::Verdict(Verdict::Block {
    phase: 2,
    rule_id: 9202,
    status: 403,
});

#[test]
fn a_blocked_request_is_answered_with_the_status_of_the_rule() {
    run(async {
        let (raw, seen) = exchange(
            config(),
            Mode::Answer(BLOCK),
            b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n",
        )
        .await;
        let response = parse_response(&raw);
        assert_eq!(response.status, 403);
        assert_eq!(response.all("content-length"), ["0"]);
        assert_eq!(response.all("connection"), ["close"]);
        assert!(response.body.is_empty());
        assert_eq!(seen.len(), 1);
        assert_eq!(
            (seen[0].method.as_str(), seen[0].uri.as_str()),
            ("GET", "/a")
        );
        assert_eq!(seen[0].headers, [pair("Host", "h")]);
    });
}

/// The context after one request whose verdict is `outcome`, for the counters.
async fn counted(outcome: Outcome) -> Arc<Ctx> {
    let rig = Rig::new(config(), Mode::Answer(outcome)).await;
    let ctx = rig.ctx.clone();
    let (client, task) = rig.connect().await;
    put(&client, b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n").await;
    let _ = read_all(&client).await;
    drop(client);
    rig.finish(task).await;
    ctx
}

fn count(samples: &[(&str, u64)], label: &str) -> u64 {
    samples
        .iter()
        .find(|(known, _)| *known == label)
        .map_or(0, |&(_, count)| count)
}

#[test]
fn the_counters_have_the_class_the_rule_and_the_reason_of_an_answer() {
    run(async {
        let ctx = counted(BLOCK).await;
        let requests = ctx.shared.counters.requests.samples();
        assert_eq!(count(&requests, "blocked"), 1);
        assert_eq!(requests.iter().map(|&(_, n)| n).sum::<u64>(), 1);
        assert_eq!(
            ctx.shared.counters.rule_hits.samples(),
            [("block", 1), ("detect", 0)]
        );
        let reasons = ctx.shared.counters.uninspectable.samples();
        assert!(reasons.iter().all(|&(_, n)| n == 0), "{reasons:?}");

        // The kernel could not inspect the request: the answer is a failure, and the reason is counted, not a rule.
        let lost = Outcome::Verdict(Verdict::Uninspectable(Reason::InspectorLost));
        let ctx = counted(lost).await;
        assert_eq!(count(&ctx.shared.counters.requests.samples(), "failed"), 1);
        let reasons = ctx.shared.counters.uninspectable.samples();
        assert_eq!(count(&reasons, "inspector_lost"), 1);
        assert_eq!(reasons.iter().map(|&(_, n)| n).sum::<u64>(), 1);
        assert_eq!(
            ctx.shared.counters.rule_hits.samples(),
            [("block", 0), ("detect", 0)]
        );
    });
}

/// The address that the inspection is told is the client's, for a request from the loopback address with
/// the given `X-Forwarded-For` lines, when `trusted` are the networks of `trusted_proxies`.
async fn told_client(trusted: &[&str], lines: &[&str]) -> SocketAddr {
    let cfg = ProxyConfig {
        trusted_proxies: trusted
            .iter()
            .map(|net| crate::forward::client_ip::Cidr::parse(net).unwrap())
            .collect(),
        ..config()
    };
    let mut request = String::from("GET /a HTTP/1.1\r\nHost: h\r\n");
    for line in lines {
        request.push_str(&format!("X-Forwarded-For: {line}\r\n"));
    }
    request.push_str("\r\n");
    let (_, seen) = exchange(cfg, Mode::Answer(BLOCK), request.as_bytes()).await;
    assert_eq!(seen.len(), 1);
    seen[0].client
}

#[test]
fn the_inspection_is_told_the_client_that_a_trusted_peer_names_and_the_peer_otherwise() {
    run(async {
        let lines = ["203.0.113.1, 198.51.100.7", "127.0.0.9"];
        // A peer that is not trusted is the client: the lines are not read.
        for trusted in [&[][..], &["10.0.0.0/8"][..]] {
            let client = told_client(trusted, &lines).await;
            assert_eq!(client.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
            assert_ne!(client.port(), 0);
        }
        // A trusted peer: the first address from the right that is not trusted, and no port.
        let named = told_client(&["127.0.0.0/8"], &lines).await;
        assert_eq!(named, "198.51.100.7:0".parse().unwrap());
        // An entry that is not an address leaves the peer.
        let client = told_client(&["127.0.0.0/8"], &["198.51.100.7, nonsense"]).await;
        assert_eq!(client.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
        assert_ne!(client.port(), 0);
    });
}

/// A request for `path` on a rig where the table has the route `/static/`: the status of the answer, and what the
/// driver saw. `used_up` takes every inspection permit first.
async fn routed(mode: Mode, used_up: bool, path: &str) -> (u16, Vec<Seen>) {
    let rig = Rig::new(config(), mode).await;
    let table = Routes::new(vec![Route::new(None, "/static/").unwrap()]).unwrap();
    rig.ctx
        .shared
        .gates
        .of(Engine::Coraza)
        .routes
        .replace(table);
    let permits = u32::try_from(PERMITS).unwrap();
    let held = used_up.then(|| {
        rig.ctx
            .shared
            .gates
            .of(Engine::Coraza)
            .inspect
            .clone()
            .try_acquire_many_owned(permits)
            .unwrap()
    });
    let (client, task) = rig.connect().await;
    put(
        &client,
        format!("GET {path} HTTP/1.1\r\nHost: h\r\n\r\n").as_bytes(),
    )
    .await;
    let status = parse_response(&read_all(&client).await).status;
    drop(held);
    (status, rig.finish(task).await)
}

#[test]
fn a_request_under_a_route_goes_on_to_the_upstream_when_the_inspection_cannot_take_it() {
    run(async {
        // Nothing listens at the address of the upstream, so a request that goes on ends in 502 here. Under a
        // route it takes no permit, no budget and no place in the way to the driver, so it makes no ticket and
        // goes on whether the driver is gone, the way to it is full or every permit is taken. A request that is
        // not under a route is refused with 503.
        for (mode, used_up) in [
            (Mode::Gone, false),
            (Mode::Full, false),
            (Mode::Answer(BLOCK), true),
        ] {
            let (status, seen) = routed(mode, used_up, "/static/a").await;
            assert_eq!(status, 502, "under the route");
            assert!(seen.is_empty());
            let (status, seen) = routed(mode, used_up, "/dynamic").await;
            assert_eq!(status, 503, "not under the route");
            assert!(seen.is_empty());
        }
    });
}

/// A forwarding configuration with one group at an address where nothing listens, which only a request for the
/// host `h.test` is routed to.
pub(in crate::gateway::inbound) fn routed_to_h_test() -> ForwardConfig {
    let mut forward = ForwardConfig::of(&["127.0.0.1:2".parse().unwrap()]);
    let rule = Rule::forward(Some("h.test"), None).unwrap();
    forward.routes = Table::new(vec![(rule, RouteConfig::plain(0))]).unwrap();
    forward.default = None;
    forward
}

#[test]
fn a_request_that_no_route_holds_for_is_answered_with_404_and_is_not_inspected() {
    run(async {
        // The inspection answers every ticket with a block. A request for the routed host (in any case, with
        // any port) is inspected and blocked; one for another host is answered with 404 and makes no ticket.
        for (host, status, inspected) in [
            ("h.test", 403, 1),
            ("H.TEST:8080", 403, 1),
            ("other.test", 404, 0),
        ] {
            let rig = Rig::with(config(), Mode::Answer(BLOCK), &routed_to_h_test()).await;
            let (client, task) = rig.connect().await;
            let request = format!(
                "POST /a HTTP/1.1\r\nHost: {host}\r\nContent-Type: {FORM}\r\nContent-Length: 3\r\n\r\na=b"
            );
            put(&client, request.as_bytes()).await;
            let response = parse_response(&read_all(&client).await);
            drop(client);
            let seen = rig.finish(task).await;
            assert_eq!((response.status, seen.len()), (status, inspected), "{host}");
        }
    });
}

/// Names and values of the fields `form_post` makes, with the `Content-Length` of a 3 byte body.
fn form_post_field_bytes() -> usize {
    (4 + 12) + (12 + FORM.len()) + (14 + 1)
}

#[test]
fn the_byte_budget_covers_the_body_and_the_kernels_copy_of_it() {
    run(async {
        let request = form_post("Content-Length: 3\r\n\r\na=b");
        let needed = 3 + (3 + form_post_field_bytes());
        let mut cfg = config();
        cfg.max_buffered_bytes = needed;
        let (raw, seen) = exchange(cfg, Mode::Answer(BLOCK), &request).await;
        assert_eq!(parse_response(&raw).status, 403);
        assert_eq!(seen[0].body, b"a=b");
        // One byte less: the body is held and the copy is not.
        let mut cfg = config();
        cfg.max_buffered_bytes = needed - 1;
        let (raw, seen) = exchange(cfg, Mode::Answer(BLOCK), &request).await;
        assert_eq!(parse_response(&raw).status, 503);
        assert!(seen.is_empty());
    });
}

#[test]
fn the_wire_limit_is_exact_and_hypers_reads_after_the_body_do_not_trip_it() {
    run(async {
        // One chunk of 1024 bytes with an extension as long as it takes to bring the bytes after the head
        // to `max_body_wire` (4096): 4 + 3059 + 2 + 1024 + 2 + 5.
        let wire = |padding: usize| {
            let mut request = form_post("Transfer-Encoding: chunked\r\n\r\n");
            request.extend_from_slice(format!("400;{}\r\n", "e".repeat(padding)).as_bytes());
            request.extend_from_slice("a".repeat(1024).as_bytes());
            request.extend_from_slice(b"\r\n0\r\n\r\n");
            request
        };
        let head_len = form_post("Transfer-Encoding: chunked\r\n\r\n").len();
        assert_eq!(wire(3059).len() - head_len, 4096);
        for pause in [false, true] {
            for (padding, status) in [(3059, 403), (3060, 413)] {
                let rig = Rig::new(config(), Mode::Answer(BLOCK)).await;
                let (client, served) = rig.connect().await;
                let request = wire(padding);
                if pause {
                    // The head is served first and the rest of the bytes come afterwards.
                    put(&client, &request[..head_len]).await;
                    sleep(Duration::from_millis(100)).await;
                    put(&client, &request[head_len..]).await;
                } else {
                    put(&client, &request).await;
                }
                let response = parse_response(&read_all(&client).await);
                assert_eq!(response.status, status, "padding {padding}, pause {pause}");
                let seen = rig.finish(served).await;
                assert_eq!(seen.len(), usize::from(status == 403));
            }
        }
    });
}

#[test]
fn a_chunked_form_body_is_decoded_and_inspected_with_its_length() {
    run(async {
        let request =
            form_post("Transfer-Encoding: chunked\r\n\r\n3;ext=1\r\na=b\r\n2\r\n&c\r\n0\r\n\r\n");
        let (raw, seen) = exchange(config(), Mode::Answer(BLOCK), &request).await;
        assert_eq!(parse_response(&raw).status, 403);
        assert_eq!(seen[0].body, b"a=b&c");
        assert_eq!(
            seen[0].headers,
            [
                pair("Host", "example.test"),
                pair("Content-Type", FORM),
                pair("Content-Length", "5")
            ]
        );
    });
}

#[test]
fn a_chunked_body_of_another_type_is_415_but_an_empty_one_is_not() {
    run(async {
        let request = b"POST / HTTP/1.1\r\nHost: h\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n1\r\nx\r\n0\r\n\r\n";
        let (raw, seen) = exchange(config(), Mode::Answer(BLOCK), request).await;
        assert_eq!(parse_response(&raw).status, 415);
        assert!(seen.is_empty());
        let request = b"POST / HTTP/1.1\r\nHost: h\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        let (raw, seen) = exchange(config(), Mode::Answer(BLOCK), request).await;
        assert_eq!(parse_response(&raw).status, 403);
        assert_eq!(seen.len(), 1);
    });
}

#[test]
fn a_trailer_or_a_broken_chunk_is_400_and_nothing_is_inspected() {
    run(async {
        let trailer = form_post("Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX-T: 1\r\n\r\n");
        let broken = form_post("Transfer-Encoding: chunked\r\n\r\nzz\r\na\r\n0\r\n\r\n");
        for request in [trailer, broken] {
            let (raw, seen) = exchange(config(), Mode::Answer(BLOCK), &request).await;
            let response = parse_response(&raw);
            assert_eq!(response.status, 400);
            assert_eq!(response.all("content-length"), ["0"]);
            assert!(seen.is_empty());
        }
    });
}

#[test]
fn a_decoded_body_over_the_limit_is_413_and_one_at_the_limit_is_inspected() {
    run(async {
        let chunk = |len: usize| format!("{len:x}\r\n{}\r\n0\r\n\r\n", "a".repeat(len));
        let at = form_post(&format!(
            "Transfer-Encoding: chunked\r\n\r\n{}",
            chunk(1024)
        ));
        let (_, seen) = exchange(config(), Mode::Answer(BLOCK), &at).await;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].body.len(), 1024);
        let over = form_post(&format!(
            "Transfer-Encoding: chunked\r\n\r\n{}",
            chunk(1025)
        ));
        let (raw, seen) = exchange(config(), Mode::Answer(BLOCK), &over).await;
        assert_eq!(parse_response(&raw).status, 413);
        assert!(seen.is_empty());
        // Two chunks that are each within the limit and together over it.
        let two = form_post("Transfer-Encoding: chunked\r\n\r\n400\r\n");
        let mut two = two;
        two.extend_from_slice("a".repeat(1024).as_bytes());
        two.extend_from_slice(b"\r\n1\r\nb\r\n0\r\n\r\n");
        let (raw, seen) = exchange(config(), Mode::Answer(BLOCK), &two).await;
        assert_eq!(parse_response(&raw).status, 413);
        assert!(seen.is_empty());
    });
}

/// Whether `raw` is the fixed answer of `reject`, with a request number of the form that the proxy makes.
fn is_fixed(raw: &[u8], reject: Reject) -> bool {
    let text = String::from_utf8_lossy(raw);
    let Some(id) = text
        .split("\r\nX-Request-ID: ")
        .nth(1)
        .and_then(|rest| rest.split("\r\n").next())
    else {
        return false;
    };
    let shaped = id.split_once('-').is_some_and(|(random, count)| {
        random.len() == 16 && random.bytes().all(|b| b.is_ascii_hexdigit()) && !count.is_empty()
    });
    shaped && reject.response(id).as_deref() == Some(raw)
}

#[test]
fn a_length_over_the_limit_is_refused_with_the_fixed_answer_before_any_body() {
    run(async {
        let (raw, seen) = exchange(
            config(),
            Mode::Answer(BLOCK),
            &form_post("Content-Length: 1025\r\n\r\n"),
        )
        .await;
        assert!(is_fixed(&raw, Reject::ContentTooLarge), "{raw:?}");
        assert!(seen.is_empty());
    });
}

#[test]
fn a_refusal_reaches_a_client_that_is_still_sending() {
    run(async {
        let rig = Rig::new(config(), Mode::Answer(BLOCK)).await;
        let (client, task) = rig.connect().await;
        let mut request = form_post("Content-Length: 2000000\r\n\r\n");
        request.extend_from_slice(&vec![b'a'; 200_000]);
        put(&client, &request).await;
        let raw = read_all(&client).await;
        assert!(is_fixed(&raw, Reject::ContentTooLarge), "{raw:?}");
        assert!(rig.finish(task).await.is_empty());
    });
}

#[test]
fn a_peer_that_goes_away_during_the_body_gets_no_answer_and_leaves_nothing_held() {
    run(async {
        let rig = Rig::new(config(), Mode::Answer(BLOCK)).await;
        let (mut client, task) = rig.connect().await;
        put(&client, &form_post("Content-Length: 10\r\n\r\nabc")).await;
        sleep(Duration::from_millis(100)).await;
        finish_sending(&mut client).await;
        assert!(read_all(&client).await.is_empty());
        assert!(rig.finish(task).await.is_empty());
    });
}

#[test]
fn an_inspection_that_does_not_answer_is_503_and_the_ticket_is_abandoned() {
    run(async {
        let mut cfg = config();
        cfg.inspect_wait = Duration::from_millis(200);
        let rig = Rig::new(cfg, Mode::Hold).await;
        let (client, task) = rig.connect().await;
        put(&client, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").await;
        let start = std::time::Instant::now();
        let response = parse_response(&read_all(&client).await);
        assert_eq!(response.status, 503);
        assert!(start.elapsed() >= Duration::from_millis(190));
        let seen = rig.finish(task).await;
        assert_eq!(seen.len(), 1);
        assert!(seen[0].abandoned);
    });
}

#[test]
fn a_driver_that_is_gone_or_a_way_to_it_that_is_full_gives_503() {
    run(async {
        for mode in [Mode::Gone, Mode::Full] {
            let (raw, seen) = exchange(config(), mode, b"GET / HTTP/1.1\r\nHost: h\r\n\r\n").await;
            let response = parse_response(&raw);
            assert_eq!(response.status, 503);
            assert_eq!(response.all("content-length"), ["0"]);
            assert!(seen.is_empty());
        }
    });
}

/// A POST of the given type with the gzip coding whose body is `coded`, with its length.
fn gzip_post(content_type: &str, coded: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "POST /p?q=1 HTTP/1.1\r\nHost: example.test\r\nContent-Type: {content_type}\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        coded.len()
    )
    .into_bytes();
    request.extend_from_slice(coded);
    request
}

/// The same request chunked: `coded` is cut in two chunks.
fn gzip_chunked_post(content_type: &str, coded: &[u8]) -> Vec<u8> {
    let mut request = format!(
        "POST /p?q=1 HTTP/1.1\r\nHost: example.test\r\nContent-Type: {content_type}\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    let (first, second) = coded.split_at(coded.len() / 2);
    for chunk in [first, second] {
        if !chunk.is_empty() {
            request.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
            request.extend_from_slice(chunk);
            request.extend_from_slice(b"\r\n");
        }
    }
    request.extend_from_slice(b"0\r\n\r\n");
    request
}

#[test]
fn a_gzip_body_is_decoded_before_the_inspection() {
    run(async {
        let coded = gz(b"probe=block");
        for request in [gzip_post(FORM, &coded), gzip_chunked_post(FORM, &coded)] {
            let (raw, seen) = exchange(config(), Mode::Answer(BLOCK), &request).await;
            assert_eq!(parse_response(&raw).status, 403);
            assert_eq!(seen.len(), 1);
            assert_eq!(seen[0].body, b"probe=block");
            assert_eq!(
                seen[0].headers,
                [
                    pair("Host", "example.test"),
                    pair("Content-Type", FORM),
                    pair("Content-Length", "11")
                ]
            );
        }
    });
}

#[test]
fn a_decoded_gzip_body_over_the_limit_is_413_and_one_at_the_limit_is_inspected() {
    run(async {
        // `max_body` is 1024 here.
        let at = gz(&vec![b'a'; 1024]);
        let over = gz(&vec![b'a'; 1025]);
        let bomb = gz(&vec![0u8; 100_000]);
        assert!(over.len() < 1024 && bomb.len() < 1024);
        let (raw, seen) = exchange(config(), Mode::Answer(BLOCK), &gzip_post(FORM, &at)).await;
        assert_eq!(parse_response(&raw).status, 403);
        assert_eq!(seen[0].body.len(), 1024);
        for coded in [&over, &bomb] {
            let (raw, seen, reply) =
                exchange_with_reply(config(), Mode::Answer(BLOCK), &gzip_post(FORM, coded)).await;
            assert_eq!(parse_response(&raw).status, 413);
            assert!(seen.is_empty());
            assert_eq!(reply, Reply::rejected(413, "decoded body over the limit"));
        }
    });
}

#[test]
fn a_gzip_body_that_cannot_be_decoded_is_400_and_nothing_is_inspected() {
    run(async {
        let good = gz(b"probe=block");
        let mut flipped = good.clone();
        let last = flipped.len() - 8;
        flipped[last] ^= 0x01;
        let mut after = good.clone();
        after.push(0);
        let malformed = "malformed gzip body";
        let cases = [
            // The CRC of the trailer, cut after the header, not gzip at all.
            (flipped, malformed),
            // A byte after the member.
            (after, "data after the gzip member"),
        ];
        for (coded, reason) in &cases {
            for request in [gzip_post(FORM, coded), gzip_chunked_post(FORM, coded)] {
                let (raw, seen, reply) =
                    exchange_with_reply(config(), Mode::Answer(BLOCK), &request).await;
                assert_eq!(parse_response(&raw).status, 400, "{reason}: {coded:?}");
                assert!(seen.is_empty(), "{reason}: {coded:?}");
                assert_eq!(reply, Reply::rejected(400, reason), "{coded:?}");
            }
        }
    });
}

#[test]
fn an_empty_gzip_body_is_400_whatever_its_framing() {
    run(async {
        // A length of 0 is decided by the head check: the fixed answer.
        let (raw, seen) = exchange(
            config(),
            Mode::Answer(BLOCK),
            &form_post("Content-Encoding: gzip\r\nContent-Length: 0\r\n\r\n"),
        )
        .await;
        assert!(is_fixed(&raw, Reject::BadRequest), "{raw:?}");
        assert!(seen.is_empty());
        // A chunked body is empty only once it has been read.
        let (raw, seen, reply) = exchange_with_reply(
            config(),
            Mode::Answer(BLOCK),
            &form_post("Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"),
        )
        .await;
        assert_eq!(parse_response(&raw).status, 400);
        assert!(seen.is_empty());
        assert_eq!(reply, Reply::rejected(400, "empty gzip body"));
    });
}

use crate::forward::client_ip::{Access, Cidr};

/// A forwarding configuration whose one route holds for every request and has these access lists.
pub(in crate::gateway::inbound) fn guarded(deny: &[&str], allow: &[&str]) -> ForwardConfig {
    let nets = |list: &[&str]| list.iter().map(|net| Cidr::parse(net).unwrap()).collect();
    guarded_by(Access::new(nets(deny), nets(allow)))
}

/// The same, with this `access`.
fn guarded_by(access: Access) -> ForwardConfig {
    let route = RouteConfig {
        access,
        ..RouteConfig::plain(0)
    };
    let mut forward = ForwardConfig::of(&["127.0.0.1:2".parse().unwrap()]);
    forward.routes = Table::new(vec![(Rule::forward(None, None).unwrap(), route)]).unwrap();
    forward.default = None;
    forward
}

/// A POST from the loopback address to the route of `guarded(deny, allow)`, when `trusted` are the networks of
/// `trusted_proxies` and the request has the extra fields `extra`: the status of the answer, and the number of
/// tickets the driver got. The driver blocks every ticket with 403, so a request that is inspected is told from
/// one that is turned away by its ticket.
async fn guarded_post(
    deny: &[&str],
    allow: &[&str],
    trusted: &[&str],
    extra: &str,
) -> (u16, usize) {
    let cfg = ProxyConfig {
        trusted_proxies: trusted
            .iter()
            .map(|net| Cidr::parse(net).unwrap())
            .collect(),
        ..config()
    };
    let rig = Rig::with(cfg, Mode::Answer(BLOCK), &guarded(deny, allow)).await;
    let (client, task) = rig.connect().await;
    let request = form_post(&format!("{extra}Content-Length: 3\r\n\r\na=b"));
    put(&client, &request).await;
    let response = parse_response(&read_all(&client).await);
    drop(client);
    let seen = rig.finish(task).await;
    (response.status, seen.len())
}

#[test]
fn a_client_that_the_route_turns_away_gets_403_before_the_body_is_read_and_is_not_inspected() {
    run(async {
        assert_eq!(guarded_post(&["127.0.0.0/8"], &[], &[], "").await, (403, 0));
        assert_eq!(guarded_post(&[], &["10.0.0.0/8"], &[], "").await, (403, 0));
        // A client that is not turned away is inspected, and the driver blocks it (403 as well, with a ticket).
        assert_eq!(guarded_post(&["10.0.0.0/8"], &[], &[], "").await, (403, 1));
        assert_eq!(guarded_post(&[], &["127.0.0.0/8"], &[], "").await, (403, 1));
        // The address that a trusted peer names decides; one that a peer that is not trusted names does not.
        let named = "X-Forwarded-For: 10.1.2.3\r\n";
        let trusted = ["127.0.0.0/8"];
        assert_eq!(
            guarded_post(&["10.0.0.0/8"], &[], &trusted, named).await,
            (403, 0)
        );
        assert_eq!(
            guarded_post(&[], &["10.0.0.0/8"], &trusted, named).await,
            (403, 1)
        );
        assert_eq!(
            guarded_post(&["10.0.0.0/8"], &[], &[], named).await,
            (403, 1)
        );
    });
}

/// A forwarding configuration with a default route and these routes, each `(host, path, allow)` with the networks of
/// `allow` as its only access list.
fn with_access(routes: &[(Option<&str>, Option<&str>, &[&str])]) -> ForwardConfig {
    let entries = routes
        .iter()
        .map(|&(host, path, allow)| {
            let allow = allow.iter().map(|net| Cidr::parse(net).unwrap()).collect();
            let route = RouteConfig {
                access: Access::new(Vec::new(), allow),
                ..RouteConfig::plain(0)
            };
            (Rule::forward(host, path).unwrap(), route)
        })
        .collect();
    let mut forward = ForwardConfig::of(&["127.0.0.1:2".parse().unwrap()]);
    forward.routes = Table::new(entries).unwrap();
    forward
}

/// A GET from the loopback address with this `Host` for this target: the status of the answer, and the number of
/// tickets the driver got. The driver blocks every ticket with 403, so a request that is inspected is told from one
/// that is turned away by its ticket.
async fn spelled(forward: &ForwardConfig, host: &str, target: &str) -> (u16, usize) {
    let rig = Rig::with(config(), Mode::Answer(BLOCK), forward).await;
    let (client, task) = rig.connect().await;
    let request = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    put(&client, request.as_bytes()).await;
    let status = parse_response(&read_all(&client).await).status;
    drop(client);
    (status, rig.finish(task).await.len())
}

/// The status and the number of tickets of a GET for each target, in order.
async fn spelled_all(forward: &ForwardConfig, host: &str, targets: &[&str]) -> Vec<(u16, usize)> {
    let mut got = Vec::new();
    for target in targets {
        got.push(spelled(forward, host, target).await);
    }
    got
}

#[test]
fn a_request_has_to_pass_the_access_of_every_route_its_path_could_be_taken_for() {
    run(async {
        // The loopback client is outside the only network the route for `/private/` allows.
        let forward = with_access(&[
            (None, Some("/private/"), &["10.0.0.0/8"]),
            (None, Some("/public/"), &[]),
        ]);
        // Other ways to write the path of the route, the path just before it (an application may answer for
        // `/private` with what it has for `/private/`), and paths that cannot be told apart from any path.
        for target in [
            "/private/x",
            "/priv%61te/x",
            "/private/./x",
            "//private/x",
            "/private/%2e%2e/private/x",
            "/private",
            "/private?a=1",
            "/priv%61te",
            "/x/%2%65",
        ] {
            let got = spelled(&forward, "app.test", target).await;
            assert_eq!(got, (403, 0), "{target}");
        }
        // The paths of the other route, and the escapes that clients send (`%40`, `%20`, a Japanese letter), pass
        // the lists of their own route only: they are inspected. So is a path that the lists do not hold for in
        // another case of letters, which is another path.
        for target in [
            "/public/x",
            "/public/a%20b",
            "/public/%E3%81%82",
            "/public/%e3%81%82",
            "/api/users/a%40b.com",
            "/%E3%81%82/%20",
            "/other",
            "/PRIV%61TE/x",
        ] {
            let got = spelled(&forward, "app.test", target).await;
            assert_eq!(got, (403, 1), "{target}");
        }
    });
}

#[test]
fn a_client_inside_the_allow_list_is_not_turned_away_however_the_path_is_written() {
    run(async {
        let forward = with_access(&[
            (None, Some("/private/"), &["127.0.0.0/8"]),
            (None, Some("/public/"), &[]),
        ]);
        let targets = [
            "/private/x",
            "/priv%61te/x",
            "/private/./x",
            "//private/x",
            "/private",
            "/private?a=1",
            "/public/x",
            "/other",
        ];
        let got = spelled_all(&forward, "app.test", &targets).await;
        assert_eq!(got, vec![(403, 1); targets.len()]);
    });
}

#[test]
fn a_path_is_judged_by_the_most_exact_route_of_each_way_it_is_written() {
    run(async {
        // The route for `/` has an allow list that the loopback client is outside of, and the route for `/public/`
        // has none: `/public/x` is the business of the second only, and `/public` and every spelling of a path
        // that leaves `/public/` is the business of the first.
        let forward = with_access(&[
            (None, Some("/"), &["10.0.0.0/8"]),
            (None, Some("/public/"), &[]),
        ]);
        let got = spelled_all(&forward, "app.test", &["/public/x", "/public/%E3%81%82"]).await;
        assert_eq!(got, [(403, 1), (403, 1)]);
        let targets = ["/public", "/other", "/pub%6Cic/x", "/public/../x"];
        let got = spelled_all(&forward, "app.test", &targets).await;
        assert_eq!(got, vec![(403, 0); targets.len()]);
    });
}

#[test]
fn a_byte_that_a_route_path_writes_as_an_escape_meets_the_route_however_the_request_writes_it() {
    run(async {
        // A request may hold `[` as it is, and the path of a route can only hold its escape. The loopback client is
        // outside the only network the route allows.
        let targets = ["/a%5Bb/x", "/a[b/x", "/a%5bb/x"];
        let forward = with_access(&[(None, Some("/a%5Bb/"), &["10.0.0.0/8"])]);
        let got = spelled_all(&forward, "app.test", &targets).await;
        assert_eq!(got, vec![(403, 0); targets.len()]);
        // The same client inside the network is inspected, however the byte is written.
        let forward = with_access(&[(None, Some("/a%5Bb/"), &["127.0.0.0/8"])]);
        let got = spelled_all(&forward, "app.test", &targets).await;
        assert_eq!(got, vec![(403, 1); targets.len()]);
    });
}

#[test]
fn a_route_for_a_path_itself_is_not_judged_by_the_route_of_the_path_with_a_slash_after_it() {
    run(async {
        // The loopback client is outside the network that the route for `/` allows. The route for `/health` has no
        // list, so the path itself is open, and the paths next to it are the business of the route for `/`.
        let forward = with_access(&[
            (None, Some("/"), &["10.0.0.0/8"]),
            (None, Some("/health"), &[]),
        ]);
        for target in ["/health", "/health?a=1"] {
            let got = spelled(&forward, "app.test", target).await;
            assert_eq!(got, (403, 1), "{target}");
        }
        for target in ["/health/", "/health/x", "/healthz", "/he%61lth"] {
            let got = spelled(&forward, "app.test", target).await;
            assert_eq!(got, (403, 0), "{target}");
        }
        // The path just before a prefix is still judged by the route of the prefix when the route that the path goes
        // to as received is not for that path itself.
        let forward = with_access(&[
            (None, Some("/private/"), &["10.0.0.0/8"]),
            (None, Some("/health"), &[]),
        ]);
        assert_eq!(spelled(&forward, "app.test", "/private").await, (403, 0));
        assert_eq!(spelled(&forward, "app.test", "/health").await, (403, 1));
    });
}

#[test]
fn only_the_routes_the_host_could_mean_count_and_a_host_that_cannot_be_read_could_mean_any() {
    run(async {
        let forward = with_access(&[
            (Some("secure.test"), Some("/private/"), &["10.0.0.0/8"]),
            (Some("open.test"), None, &[]),
        ]);
        // A request for a host whose routes have no access list is not turned away, however its target is written.
        for target in ["//x", "/priv%61te/x", "/private/x"] {
            let got = spelled(&forward, "open.test", target).await;
            assert_eq!(got, (403, 1), "{target}");
        }
        for target in ["//x", "/private/x", "/priv%61te/x", "/private"] {
            let got = spelled(&forward, "secure.test", target).await;
            assert_eq!(got, (403, 0), "{target}");
        }
        // A `Host` with an empty label cannot be read: any route could be meant, whatever the path.
        for target in ["//x", "/private/x", "/x"] {
            let got = spelled(&forward, "open..test", target).await;
            assert_eq!(got, (403, 0), "{target}");
        }
    });
}

#[test]
fn a_request_is_not_judged_by_the_other_routes_when_no_route_has_an_access_list() {
    run(async {
        // The routes have lists that turn nobody away, so the loopback client is inspected whatever it writes.
        let forward = with_access(&[
            (None, Some("/private/"), &[]),
            (None, Some("/public/"), &[]),
        ]);
        let targets = ["/private/x", "//private/x", "/priv%61te/x", "/private"];
        let got = spelled_all(&forward, "app.test", &targets).await;
        assert_eq!(got, vec![(403, 1); targets.len()]);
        assert_eq!(spelled(&forward, "open..test", "/x").await, (403, 1));
    });
}

// ---- the policy of the configuration: the access and the rate limit ----

use crate::config::RateLimitConfig;
use crate::policy::Scopes;

impl Rig {
    /// The same rig, with this `access` and this `rate_limit` in force.
    pub(in crate::gateway::inbound) fn with_policy(
        self,
        access: Access,
        rate_limit: Option<RateLimit>,
    ) -> Rig {
        self.amended(|setup| setup.scopes = Scopes::of(access, rate_limit))
    }

    /// The same rig, with the policy of `config` in force.
    pub(in crate::gateway::inbound) fn with_scopes(self, config: PolicyConfig) -> Rig {
        self.amended(|setup| setup.scopes = Scopes::new(config, None))
    }
}

fn nets(list: &[&str]) -> Vec<Cidr> {
    list.iter().map(|net| Cidr::parse(net).unwrap()).collect()
}

/// A POST from the loopback address, when the `access` of the configuration has the networks `deny` and `allow`,
/// `trusted` are the networks of `trusted_proxies` and the request has the extra fields `extra`: the status of the
/// answer, and the number of tickets the driver got. The driver blocks every ticket with 403, so a request that is
/// inspected is told from one that is turned away by its ticket.
async fn policed_post(
    deny: &[&str],
    allow: &[&str],
    trusted: &[&str],
    extra: &str,
) -> (u16, usize) {
    let cfg = ProxyConfig {
        trusted_proxies: nets(trusted),
        ..config()
    };
    let access = Access::new(nets(deny), nets(allow));
    let rig = Rig::new(cfg, Mode::Answer(BLOCK))
        .await
        .with_policy(access, None);
    let (client, task) = rig.connect().await;
    put(
        &client,
        &form_post(&format!("{extra}Content-Length: 3\r\n\r\na=b")),
    )
    .await;
    let response = parse_response(&read_all(&client).await);
    drop(client);
    (response.status, rig.finish(task).await.len())
}

#[test]
fn a_client_that_the_access_of_the_configuration_turns_away_gets_403_before_the_body_is_read() {
    run(async {
        // In both lists, outside the allow list: turned away. In neither: inspected.
        assert_eq!(
            policed_post(&["127.0.0.0/8"], &["127.0.0.0/8"], &[], "").await,
            (403, 0)
        );
        assert_eq!(policed_post(&[], &["10.0.0.0/8"], &[], "").await, (403, 0));
        assert_eq!(
            policed_post(&["10.0.0.0/8"], &["127.0.0.0/8"], &[], "").await,
            (403, 1)
        );
        // The address that a trusted peer names decides; the one that a peer that is not trusted names does not.
        let named = "X-Forwarded-For: 10.1.2.3\r\n";
        let trusted = ["127.0.0.0/8"];
        assert_eq!(
            policed_post(&["10.0.0.0/8"], &[], &trusted, named).await,
            (403, 0)
        );
        assert_eq!(
            policed_post(&[], &["10.0.0.0/8"], &trusted, named).await,
            (403, 1)
        );
        assert_eq!(
            policed_post(&["10.0.0.0/8"], &[], &[], named).await,
            (403, 1)
        );
        assert_eq!(
            policed_post(&[], &["10.0.0.0/8"], &[], named).await,
            (403, 0)
        );
    });
}

#[test]
fn a_client_over_the_rate_limit_gets_429_with_retry_after_and_a_body_that_is_not_read_closes_the_connection()
 {
    run(async {
        // One request a second and none beyond it, from the one loopback client. Connections are kept, so that only
        // an unread body closes one.
        let cfg = ProxyConfig {
            keepalive_timeout: Duration::from_secs(5),
            ..config()
        };
        let limit = RateLimit::new(&RateLimitConfig {
            rate: 1,
            burst: 0,
            keys: 1024,
            exempt: Vec::new(),
        });
        let rig = Rig::new(cfg, Mode::Answer(BLOCK))
            .await
            .with_policy(Access::default(), Some(limit));
        let lines = rig.lines.clone();
        let get = b"GET /a HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";

        // The first request is inspected (and blocked by the driver of the test).
        let (client, first) = rig.connect().await;
        put(&client, get).await;
        assert_eq!(parse_response(&read_all(&client).await).status, 403);
        first.await.unwrap();

        // The second is turned away at once.
        let (client, second) = rig.connect().await;
        put(&client, get).await;
        let response = parse_response(&read_all(&client).await);
        assert_eq!(response.status, 429);
        assert_eq!(response.all("retry-after"), ["1"]);
        assert_eq!(response.all("content-length"), ["0"]);
        second.await.unwrap();

        // A request with a body is turned away before the body is read, and the connection is closed after the
        // answer, though the client does not close it.
        let (client, third) = rig.connect().await;
        put(&client, &form_post("Content-Length: 3\r\n\r\na=b")).await;
        let response = parse_response(&read_all(&client).await);
        assert_eq!(response.status, 429);
        assert_eq!(response.all("retry-after"), ["1"]);
        assert_eq!(response.all("connection"), ["close"]);

        let counters = &rig.ctx.shared.counters;
        assert_eq!(
            counters.policy_refusals.samples(),
            [("access", 0), ("rate_limit", 2), ("reputation", 0)]
        );
        assert_eq!(rig.ctx.setup.scopes.keys(), 1);
        let seen = rig.finish(third).await;
        assert_eq!(seen.len(), 1);
        let refused = lines
            .take()
            .into_iter()
            .filter(|record| record["status"] == 429)
            .map(|record| (record["class"].clone(), record["reason"].clone()))
            .collect::<Vec<_>>();
        let want = (
            serde_json::json!("rejected"),
            serde_json::json!("too many requests"),
        );
        assert_eq!(refused, [want.clone(), want]);
    });
}

#[test]
fn a_request_the_access_of_the_configuration_turns_away_is_recorded_as_rejected_and_counted() {
    run(async {
        let access = Access::new(nets(&["127.0.0.0/8"]), Vec::new());
        let rig = Rig::new(config(), Mode::Answer(BLOCK))
            .await
            .with_policy(access, None);
        let lines = rig.lines.clone();
        let ctx = rig.ctx.clone();
        let (client, task) = rig.connect().await;
        put(&client, b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n").await;
        assert_eq!(parse_response(&read_all(&client).await).status, 403);
        drop(client);
        assert!(rig.finish(task).await.is_empty());
        assert_eq!(
            ctx.shared.counters.policy_refusals.samples(),
            [("access", 1), ("rate_limit", 0), ("reputation", 0)]
        );
        let reasons: Vec<_> = lines
            .take()
            .into_iter()
            .filter(|record| record["type"] == "request")
            .map(|record| (record["class"].clone(), record["reason"].clone()))
            .collect();
        assert_eq!(
            reasons,
            [(
                serde_json::json!("rejected"),
                serde_json::json!("denied by access")
            )]
        );
    });
}

// ---- the list of the reputation store ----

use crate::config::{HostPolicyConfig, HostRateLimit, HostResponse};
use crate::policy::reputation::tests::reputation_of;

/// A rig whose trusted peer is the loopback address, so that the client of a request is the address that its
/// `X-Forwarded-For` names, with `reputation` on for every host but `off.test`, a rate limit of one request a second,
/// a body for the responses of a rule, and the list `20.0.0.0/8` with the exception `20.9.0.0/16`. The driver blocks
/// every request that it is asked about, so that one that is inspected is told from one that is turned away.
async fn with_a_list() -> Rig {
    let cfg = ProxyConfig {
        trusted_proxies: nets(&["127.0.0.0/8"]),
        ..config()
    };
    let off = HostPolicyConfig {
        name: "off".to_owned(),
        access: None,
        rate_limit: HostRateLimit::Inherited,
        expose_waf_debug_headers: None,
        block_response: HostResponse::Inherited,
        upstream_error_response: HostResponse::Inherited,
        reputation: Some(false),
    };
    let rule = Rule::forward(Some("off.test"), None).unwrap();
    let policy = PolicyConfig {
        rate_limit: Some(RateLimitConfig {
            rate: 1,
            burst: 0,
            keys: 1024,
            exempt: Vec::new(),
        }),
        host_policies: vec![off],
        by_host: Table::new(vec![(rule, 0)]).unwrap(),
        expose_waf_debug_headers: true,
        reputation: true,
        ..with_bodies(false)
    };
    let list = reputation_of(
        "20.0.0.0/8\n",
        &["20.9.0.0/16"],
        std::time::Duration::from_secs(3600),
        std::time::SystemTime::now(),
    );
    Rig::new(cfg, Mode::Answer(BLOCK))
        .await
        .with_scopes(policy)
        .with_reputation(list)
}

/// A GET for `host` that a trusted peer sends for the client `client`, and what came back, with the class and the
/// reason of its record.
async fn listed(rig: &Rig, host: &str, client: &str) -> (Parsed, Vec<(String, String)>) {
    let request = format!(
        "GET /a HTTP/1.1\r\nHost: {host}\r\nX-Forwarded-For: {client}\r\nConnection: close\r\n\r\n"
    );
    let response = answered_by(rig, request.as_bytes()).await;
    let records = rig
        .lines
        .take()
        .into_iter()
        .filter(|record| record["type"] == "request")
        .map(|record| {
            let text = |key: &str| record[key].as_str().unwrap_or_default().to_owned();
            (text("class"), text("reason"))
        })
        .collect();
    (response, records)
}

#[test]
fn a_client_in_the_list_of_the_reputation_store_gets_an_empty_403_and_is_not_counted_by_the_rate_limit()
 {
    run(async {
        let rig = with_a_list().await;
        let ctx = rig.ctx.clone();
        let (response, records) = listed(&rig, "a.test", "20.1.2.3").await;
        // The answer is the 403 of the access: no body of a rule, no field of the rules, and the number of the request.
        assert_eq!(response.status, 403);
        assert!(response.body.is_empty() && response.all("content-type").is_empty());
        assert_eq!(response.all("content-length"), ["0"]);
        assert!(response.all("x-waf-hit").is_empty() && response.all("x-waf-ruleids").is_empty());
        assert!(response.all("retry-after").is_empty());
        assert_eq!(response.all("x-request-id").len(), 1);
        assert_eq!(
            records,
            [("rejected".to_owned(), "denied by reputation".to_owned())]
        );
        // It was counted as the reputation's and by nothing else, and the rate limit did not see the client.
        assert_eq!(
            ctx.shared.counters.policy_refusals.samples(),
            [("access", 0), ("rate_limit", 0), ("reputation", 1)]
        );
        assert_eq!(ctx.setup.scopes.keys(), 0);
        // So the same client's one request a second is still there for a request that the list lets through, to a
        // host that has the list off (the table of the rate limit is the same): it is inspected (blocked by the
        // driver, as every request that is), and then the limit answers the next.
        let (response, records) = listed(&rig, "off.test", "20.1.2.3").await;
        assert_eq!(response.status, 403);
        assert_eq!(records[0].0, "blocked");
        assert_eq!(ctx.setup.scopes.keys(), 1);
        let (response, _) = listed(&rig, "off.test", "20.1.2.3").await;
        assert_eq!(response.status, 429);
        // Another client is told apart from it by the same rules.
        let (response, records) = listed(&rig, "a.test", "21.1.2.3").await;
        assert_eq!(response.status, 403);
        assert_eq!(records[0].0, "blocked");
        let (response, _) = listed(&rig, "a.test", "21.1.2.3").await;
        assert_eq!(response.status, 429);
        assert_eq!(
            ctx.shared.counters.policy_refusals.samples(),
            [("access", 0), ("rate_limit", 2), ("reputation", 1)]
        );
        rig.finish(tokio::spawn(async {})).await;
    });
}

#[test]
fn the_list_does_not_turn_away_an_exception_a_host_that_has_it_off_or_a_client_that_it_does_not_have()
 {
    run(async {
        let rig = with_a_list().await;
        let ctx = rig.ctx.clone();
        // The exception is inspected, as are the host that has `reputation` off and the client that is not in the list;
        // each by another client of the rate limit, which counts one request of each.
        for (host, client) in [
            ("a.test", "20.9.0.1"),
            ("off.test", "20.1.2.3"),
            ("Off.Test.", "20.1.2.4"),
            ("a.test", "21.0.0.1"),
        ] {
            let (response, records) = listed(&rig, host, client).await;
            assert_eq!(response.status, 403, "{host} {client}");
            assert_eq!(records[0].0, "blocked", "{host} {client}");
        }
        assert_eq!(ctx.setup.scopes.keys(), 4);
        // A `Host` that cannot be read is asked by every policy at once, and the list is on for the file and for all
        // the hosts but one, so it turns the client away whichever host the request names.
        let (response, records) = listed(&rig, "a.test:0443", "20.1.2.5").await;
        assert_eq!(response.status, 403);
        assert_eq!(records[0].1, "denied by reputation");
        let (_, records) = listed(&rig, "off.test:0443", "20.1.2.6").await;
        assert_eq!(records[0].1, "denied by reputation");
        assert_eq!(
            ctx.shared.counters.policy_refusals.samples(),
            [("access", 0), ("rate_limit", 0), ("reputation", 2)]
        );
        rig.finish(tokio::spawn(async {})).await;
    });
}

// ---- the countries of the access of the configuration and of a route ----

use crate::forward::client_ip::Country;
use crate::policy::country::Geo;
use crate::policy::mmdb::tests::{Record, database};

impl Rig {
    /// The same rig, with this country database.
    pub(in crate::gateway::inbound) fn with_countries(self, geo: Geo) -> Rig {
        self.amended(|setup| setup.country = Some(geo))
    }
}

/// A database in which 203.0.113.0/24 is in JP and 198.51.100.0/24 is in US. An address on the loopback is in neither,
/// and in no country.
pub(in crate::gateway::inbound) fn countries() -> Geo {
    let networks = [
        ("203.0.113.0/24", Record::Country("JP")),
        ("198.51.100.0/24", Record::Country("US")),
    ];
    Geo::open(database(true, 24, &networks)).unwrap()
}

/// An access with these countries and no networks.
pub(in crate::gateway::inbound) fn in_countries(deny: &[&str], allow: &[&str]) -> Access {
    let codes = |list: &[&str]| -> Vec<Country> {
        list.iter()
            .map(|code| Country::parse(code).unwrap())
            .collect()
    };
    Access::new(Vec::new(), Vec::new()).with_countries(codes(deny), codes(allow))
}

/// A POST from the loopback address to a proxy with the `countries` database, when the `access` of the configuration
/// is `global` and the one route has the access `route`, `trusted` are the networks of `trusted_proxies` and the
/// request has the extra fields `extra`: the status of the answer, the number of tickets the driver got and the reason
/// of the record. The driver blocks every ticket with 403, so a request that is inspected is told from one that is
/// turned away by its ticket.
async fn country_post(
    global: Access,
    route: Access,
    trusted: &[&str],
    extra: &str,
) -> (u16, usize, serde_json::Value) {
    let cfg = ProxyConfig {
        trusted_proxies: nets(trusted),
        ..config()
    };
    let rig = Rig::with(cfg, Mode::Answer(BLOCK), &guarded_by(route))
        .await
        .with_policy(global, None)
        .with_countries(countries());
    let lines = rig.lines.clone();
    let (client, task) = rig.connect().await;
    put(
        &client,
        &form_post(&format!("{extra}Content-Length: 3\r\n\r\na=b")),
    )
    .await;
    let response = parse_response(&read_all(&client).await);
    drop(client);
    let seen = rig.finish(task).await.len();
    let reasons: Vec<_> = lines
        .take()
        .into_iter()
        .filter(|record| record["type"] == "request")
        .map(|record| record["reason"].clone())
        .collect();
    assert_eq!(reasons.len(), 1);
    (response.status, seen, reasons[0].clone())
}

/// The same for an `access` of the configuration that has these countries: the status and the tickets.
async fn by_configuration(
    deny: &[&str],
    allow: &[&str],
    trusted: &[&str],
    extra: &str,
) -> (u16, usize) {
    let access = in_countries(deny, allow);
    let (status, seen, _) = country_post(access, Access::default(), trusted, extra).await;
    (status, seen)
}

/// The same for an `access` of the route, from a peer that is trusted.
async fn by_route(access: Access, extra: &str) -> (u16, usize) {
    let (status, seen, _) = country_post(Access::default(), access, &["127.0.0.0/8"], extra).await;
    (status, seen)
}

const JP: &str = "X-Forwarded-For: 203.0.113.9\r\n";
const US: &str = "X-Forwarded-For: 198.51.100.9\r\n";

#[test]
fn a_client_whose_country_the_access_of_the_configuration_turns_away_gets_403_before_the_body_is_read()
 {
    run(async {
        let trusted = ["127.0.0.0/8"];
        // The country of the address that a trusted peer names: a deny turns it away, and so does an allow list that
        // does not hold it. A client that is not turned away is inspected, and the driver blocks it.
        assert_eq!(by_configuration(&["JP"], &[], &trusted, JP).await, (403, 0));
        assert_eq!(by_configuration(&["US"], &[], &trusted, JP).await, (403, 1));
        assert_eq!(by_configuration(&[], &["US"], &trusted, JP).await, (403, 0));
        assert_eq!(by_configuration(&[], &["JP"], &trusted, JP).await, (403, 1));
        assert_eq!(
            by_configuration(&["JP"], &["JP", "US"], &trusted, JP).await,
            (403, 0)
        );
        assert_eq!(
            by_configuration(&[], &["JP", "US"], &trusted, US).await,
            (403, 1)
        );
        // The loopback address has no country: it is UNKNOWN, which the lists can name.
        assert_eq!(by_configuration(&[], &["JP"], &[], "").await, (403, 0));
        assert_eq!(by_configuration(&["UNKNOWN"], &[], &[], "").await, (403, 0));
        assert_eq!(by_configuration(&[], &["UNKNOWN"], &[], "").await, (403, 1));
        assert_eq!(by_configuration(&["JP"], &[], &[], "").await, (403, 1));
        // The country of the address that a peer that is not trusted names does not count.
        assert_eq!(by_configuration(&["JP"], &[], &[], JP).await, (403, 1));
        assert_eq!(by_configuration(&[], &["JP"], &[], JP).await, (403, 0));
    });
}

#[test]
fn a_client_whose_country_the_access_of_a_route_turns_away_gets_403_and_the_networks_are_asked_too()
{
    run(async {
        assert_eq!(by_route(in_countries(&["JP"], &[]), JP).await, (403, 0));
        assert_eq!(by_route(in_countries(&["US"], &[]), JP).await, (403, 1));
        assert_eq!(by_route(in_countries(&[], &["US"]), JP).await, (403, 0));
        assert_eq!(by_route(in_countries(&[], &["JP"]), JP).await, (403, 1));
        assert_eq!(
            by_route(in_countries(&[], &["UNKNOWN"]), "").await,
            (403, 1)
        );
        assert_eq!(by_route(in_countries(&[], &["JP"]), "").await, (403, 0));
        // Both kinds of allow list have to hold the client.
        let both = |net: &str| {
            Access::new(Vec::new(), nets(&[net]))
                .with_countries(Vec::new(), vec![Country::Known(*b"JP")])
        };
        assert_eq!(by_route(both("203.0.113.0/24"), JP).await, (403, 1));
        assert_eq!(by_route(both("198.51.100.0/24"), JP).await, (403, 0));
        assert_eq!(by_route(both("203.0.113.0/24"), US).await, (403, 0));
    });
}

#[test]
fn the_record_of_a_request_turned_away_by_country_says_whether_the_configuration_or_the_route_did_it()
 {
    run(async {
        let trusted = ["127.0.0.0/8"];
        let (status, seen, reason) =
            country_post(in_countries(&["JP"], &[]), Access::default(), &trusted, JP).await;
        assert_eq!((status, seen), (403, 0));
        assert_eq!(reason, "denied by access");
        let (status, seen, reason) =
            country_post(Access::default(), in_countries(&["JP"], &[]), &trusted, JP).await;
        assert_eq!((status, seen), (403, 0));
        assert_eq!(reason, "denied by route access");
        // Both turn the client away: the configuration is asked first.
        let both = country_post(
            in_countries(&["JP"], &[]),
            in_countries(&["JP"], &[]),
            &trusted,
            JP,
        )
        .await;
        assert_eq!(both.2, "denied by access");
    });
}

/// Two groups at an address where nothing listens: `main`, which Coraza inspects, takes every request but those for
/// the host `second.test`, which go to `second`, which ModSecurity inspects.
fn two_engines() -> ForwardConfig {
    let mut forward = ForwardConfig::of(&["127.0.0.1:2".parse().unwrap()]);
    let mut second = forward.groups[0].clone();
    second.name = "second".to_owned();
    second.engine = Engine::ModSecurity;
    forward.groups.push(second);
    let rule = Rule::forward(Some("second.test"), None).unwrap();
    forward.routes = Table::new(vec![(rule, RouteConfig::plain(1))]).unwrap();
    forward
}

/// The status of the answer to a request for `/path` with the host `host`, on its own connection.
async fn status_of(rig: &Rig, host: &str, path: &str) -> u16 {
    let (client, task) = rig.connect().await;
    put(
        &client,
        format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
    )
    .await;
    let status = parse_response(&read_all(&client).await).status;
    drop(client);
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    status
}

#[test]
fn a_request_is_inspected_by_the_engine_of_its_group_and_by_no_other() {
    run(async {
        // The two engines judge alike a request: one allows and the other blocks. The same request is let through to
        // the group of the one and stopped for the group of the other.
        let rig = Rig::with(config(), Mode::Split(ALLOW, BLOCK), &two_engines()).await;
        assert_eq!(status_of(&rig, "h.test", "/a").await, 502);
        assert_eq!(status_of(&rig, "second.test", "/a").await, 403);
        let seen = rig.finish_ctx().await;
        let engines: Vec<_> = seen.iter().map(|seen| seen.engine).collect();
        assert_eq!(engines, [Engine::Coraza, Engine::ModSecurity]);
    });
}

/// The status of the answer to a POST of `body` of the type `ctype` to `/a` with the host `host`, on its own
/// connection.
async fn post_status(rig: &Rig, host: &str, ctype: &str, body: &str) -> u16 {
    let (client, task) = rig.connect().await;
    put(
        &client,
        format!(
            "POST /a HTTP/1.1\r\nHost: {host}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .as_bytes(),
    )
    .await;
    let status = parse_response(&read_all(&client).await).status;
    drop(client);
    timeout(Duration::from_secs(30), task)
        .await
        .unwrap()
        .unwrap();
    status
}

#[test]
fn a_body_of_xml_is_inspected_for_the_engine_of_coraza_and_is_415_for_that_of_modsecurity() {
    run(async {
        // Every ticket is allowed, and nothing listens at the upstream (502). A type that Coraza reads goes to the
        // inspection of the group of Coraza; for the group of ModSecurity it is refused before any ticket is made.
        let rig = Rig::with(config(), Mode::Answer(ALLOW), &two_engines()).await;
        let xml = [
            "application/xml",
            "text/xml; charset=UTF-8",
            "application/soap+xml",
        ];
        for ctype in xml {
            assert_eq!(post_status(&rig, "h.test", ctype, "<a>1</a>").await, 502);
            assert_eq!(
                post_status(&rig, "second.test", ctype, "<a>1</a>").await,
                415
            );
        }
        // What both engines read is as it was: JSON, even when the name says XML as well.
        for ctype in ["application/json", "application/xml+json"] {
            assert_eq!(post_status(&rig, "second.test", ctype, "{}").await, 502);
        }
        // A type that the name of XML only resembles is not read by either.
        for ctype in [
            "application/xml-dtd",
            "application/json+xml",
            "image/svg+xml",
        ] {
            assert_eq!(post_status(&rig, "h.test", ctype, "<a/>").await, 415);
        }
        let seen = rig.finish_ctx().await;
        let engines: Vec<_> = seen.iter().map(|seen| seen.engine).collect();
        assert_eq!(
            engines,
            [
                Engine::Coraza,
                Engine::Coraza,
                Engine::Coraza,
                Engine::ModSecurity,
                Engine::ModSecurity
            ]
        );
    });
}

#[test]
fn the_routes_that_skip_the_inspection_are_those_of_the_engine_of_the_group() {
    run(async {
        // Every ticket is blocked. The table of ModSecurity has the route `/skip/` and the table of Coraza has none:
        // a request under it is blocked for the group of Coraza and goes on for the group of ModSecurity.
        let rig = Rig::with(config(), Mode::Answer(BLOCK), &two_engines()).await;
        let table = Routes::new(vec![Route::new(None, "/skip/").unwrap()]).unwrap();
        rig.ctx
            .shared
            .gates
            .of(Engine::ModSecurity)
            .routes
            .replace(table);
        assert_eq!(status_of(&rig, "h.test", "/skip/a").await, 403);
        assert_eq!(status_of(&rig, "second.test", "/skip/a").await, 502);
        // Nothing else is skipped: the other path is blocked for both.
        assert_eq!(status_of(&rig, "second.test", "/other").await, 403);
        assert_eq!(rig.finish_ctx().await.len(), 2);
    });
}

#[test]
fn the_inspection_permits_are_those_of_the_engine_and_the_other_engine_is_not_held_up() {
    run(async {
        let rig = Rig::with(config(), Mode::Answer(BLOCK), &two_engines()).await;
        let permits = u32::try_from(PERMITS).unwrap();
        // Every permit of ModSecurity is in use: its group is answered 503, and the group of Coraza is inspected.
        let held = rig
            .ctx
            .shared
            .gates
            .of(Engine::ModSecurity)
            .inspect
            .clone()
            .try_acquire_many_owned(permits)
            .unwrap();
        assert_eq!(status_of(&rig, "second.test", "/a").await, 503);
        assert_eq!(status_of(&rig, "h.test", "/a").await, 403);
        drop(held);
        // And the other way round.
        let held = rig
            .ctx
            .shared
            .gates
            .of(Engine::Coraza)
            .inspect
            .clone()
            .try_acquire_many_owned(permits)
            .unwrap();
        assert_eq!(status_of(&rig, "h.test", "/a").await, 503);
        assert_eq!(status_of(&rig, "second.test", "/a").await, 403);
        drop(held);
        assert_eq!(rig.finish_ctx().await.len(), 2);
    });
}

// ---- the bodies of the response of a rule and of a failure of the upstream ----

use crate::config::{ContentType, ResponseConfig};

fn body_of(content_type: ContentType, text: &str) -> ResponseConfig {
    ResponseConfig {
        content_type,
        body: Bytes::copy_from_slice(text.as_bytes()),
        id_at: text.find("::REQUEST_ID::"),
    }
}

/// The policy with a body for the response of a rule and one for the failure of the upstream, and the `access` that
/// turns the loopback address away if `deny` is true.
fn with_bodies(deny: bool) -> PolicyConfig {
    PolicyConfig {
        access: Access::new(
            if deny {
                nets(&["127.0.0.0/8"])
            } else {
                Vec::new()
            },
            Vec::new(),
        ),
        block_response: Some(body_of(ContentType::Html, "<p>No. ::REQUEST_ID::</p>")),
        upstream_error_response: Some(body_of(ContentType::Plain, "Down. ::REQUEST_ID::")),
        ..PolicyConfig::default()
    }
}

/// One request on a connection of `rig` and what came back.
async fn answered_by(rig: &Rig, request: &[u8]) -> Parsed {
    let (client, task) = rig.connect().await;
    put(&client, request).await;
    let response = parse_response(&read_all(&client).await);
    task.await.unwrap();
    response
}

#[test]
fn a_request_that_a_rule_blocked_has_the_body_and_one_that_the_policy_turned_away_has_none() {
    run(async {
        let get = b"GET /a HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
        let head = b"HEAD /a HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
        let block = |status| {
            Outcome::Verdict(Verdict::Block {
                phase: 2,
                rule_id: 9202,
                status,
            })
        };
        // An error status of a rule, 403, 429 and 502 alike, has the body with the number of the request in it.
        for status in [403, 429, 502] {
            let rig = Rig::new(config(), Mode::Answer(block(status)))
                .await
                .with_scopes(with_bodies(false));
            let response = answered_by(&rig, get).await;
            assert_eq!(response.status, status);
            let id = response.all("x-request-id")[0].to_owned();
            let text = format!("<p>No. {id}</p>");
            assert_eq!(response.body, text.as_bytes());
            assert_eq!(response.all("content-length"), [text.len().to_string()]);
            assert_eq!(response.all("content-type"), ["text/html; charset=utf-8"]);
            assert_eq!(response.all("x-content-type-options"), ["nosniff"]);
            assert_eq!(response.all("cache-control"), ["no-store"]);
            assert_eq!(response.all("connection"), ["close"]);
            assert!(response.all("retry-after").is_empty());
            assert!(response.all("x-waf-hit").is_empty());
            rig.finish(tokio::spawn(async {})).await;
        }
        // A `HEAD` has the fields and the length, and no body.
        let rig = Rig::new(config(), Mode::Answer(block(403)))
            .await
            .with_scopes(with_bodies(false));
        let response = answered_by(&rig, head).await;
        let id = response.all("x-request-id")[0].to_owned();
        assert_eq!(response.status, 403);
        assert!(response.body.is_empty());
        assert_eq!(
            response.all("content-length"),
            [format!("<p>No. {id}</p>").len().to_string()]
        );
        assert_eq!(response.all("content-type"), ["text/html; charset=utf-8"]);
        rig.finish(tokio::spawn(async {})).await;
        // A rule that blocks with a status that is no error is the empty answer, as it was: 204 and 304 have no length,
        // the others have 0.
        for (status, length) in [
            (200, Some("0")),
            (204, None),
            (205, Some("0")),
            (302, Some("0")),
            (304, None),
        ] {
            let rig = Rig::new(config(), Mode::Answer(block(status)))
                .await
                .with_scopes(with_bodies(false));
            let response = answered_by(&rig, get).await;
            assert_eq!(response.status, status);
            assert!(response.body.is_empty() && response.all("content-type").is_empty());
            assert_eq!(
                response.all("content-length"),
                length.as_slice(),
                "{status}"
            );
            rig.finish(tokio::spawn(async {})).await;
        }
        // The `access` of the configuration is not a rule: the same 403 is empty.
        let rig = Rig::new(config(), Mode::Answer(block(403)))
            .await
            .with_scopes(with_bodies(true));
        let response = answered_by(&rig, get).await;
        assert_eq!(response.status, 403);
        assert!(response.body.is_empty() && response.all("content-type").is_empty());
        assert_eq!(response.all("content-length"), ["0"]);
        assert!(rig.finish(tokio::spawn(async {})).await.is_empty());
        // The rate limit is not a rule either: its 429 is empty and has its `Retry-After`, while the 403 of the rule
        // that comes first has the body.
        let limit = RateLimitConfig {
            rate: 1,
            burst: 0,
            keys: 1024,
            exempt: Vec::new(),
        };
        let rig = Rig::new(config(), Mode::Answer(block(403)))
            .await
            .with_scopes(PolicyConfig {
                rate_limit: Some(limit),
                ..with_bodies(false)
            });
        assert_eq!(answered_by(&rig, get).await.status, 403);
        let response = answered_by(&rig, get).await;
        assert_eq!(response.status, 429);
        assert!(response.body.is_empty() && response.all("content-type").is_empty());
        assert_eq!(response.all("retry-after"), ["1"]);
        assert_eq!(response.all("content-length"), ["0"]);
        rig.finish(tokio::spawn(async {})).await;
    });
}

#[test]
fn a_failure_that_is_the_upstreams_has_its_body_and_no_other_answer_of_the_proxy_has() {
    run(async {
        let allow = Mode::Answer(Outcome::Verdict(Verdict::Allow));
        let get = b"GET /a HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
        // Nothing listens at the address of the server: the connection fails, which is the upstream's.
        let rig = Rig::new(config(), allow)
            .await
            .with_scopes(with_bodies(false));
        let response = answered_by(&rig, get).await;
        assert_eq!(response.status, 502);
        let id = response.all("x-request-id")[0].to_owned();
        assert_eq!(response.body, format!("Down. {id}").as_bytes());
        assert_eq!(response.all("content-type"), ["text/plain; charset=utf-8"]);
        // The same failure of a `HEAD`.
        let head = b"HEAD /a HTTP/1.1\r\nHost: h\r\nConnection: close\r\n\r\n";
        let response = answered_by(&rig, head).await;
        let id = response.all("x-request-id")[0].to_owned();
        assert_eq!(response.status, 502);
        assert!(response.body.is_empty());
        assert_eq!(
            response.all("content-length"),
            [format!("Down. {id}").len().to_string()]
        );
        rig.finish(tokio::spawn(async {})).await;
        // A request that no route holds for is the proxy's 404, and an inspection that is gone is the proxy's 503:
        // neither has a body.
        let rig = Rig::with(config(), allow, &routed_to_h_test())
            .await
            .with_scopes(with_bodies(false));
        let other = b"GET /a HTTP/1.1\r\nHost: other.test\r\nConnection: close\r\n\r\n";
        let response = answered_by(&rig, other).await;
        assert_eq!(response.status, 404);
        assert!(response.body.is_empty() && response.all("content-type").is_empty());
        rig.finish(tokio::spawn(async {})).await;
        let rig = Rig::new(config(), Mode::Gone)
            .await
            .with_scopes(with_bodies(false));
        let response = answered_by(&rig, get).await;
        assert_eq!(response.status, 503);
        assert!(response.body.is_empty() && response.all("content-type").is_empty());
        rig.finish(tokio::spawn(async {})).await;
    });
}

// ---- the copies of the requests that a rule judged ----

use serde_json::json;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::sync::atomic::{AtomicU32, Ordering};

/// A forwarding configuration whose one route holds for every request and has this `capture`.
fn capturing(capture: Option<CaptureMode>) -> ForwardConfig {
    let route = RouteConfig {
        capture,
        ..RouteConfig::plain(0)
    };
    let mut forward = ForwardConfig::of(&["127.0.0.1:2".parse().unwrap()]);
    forward.routes = Table::new(vec![(Rule::forward(None, None).unwrap(), route)]).unwrap();
    forward.default = None;
    forward
}

/// One request to a route with this `capture`, in a setup whose `capture.requests` is `requests`, that the driver
/// answers with `outcome`: the response, and the lines that the writer of the capture wrote.
async fn copied(
    requests: CaptureMode,
    route: Option<CaptureMode>,
    outcome: Outcome,
    request: &[u8],
) -> (Parsed, Vec<serde_json::Value>) {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tukuyomi-proxy-conn-capture-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let settings = Capture {
        dir: dir.clone(),
        file_bytes: 4 << 20,
        files: 2,
        queue_bytes: 1 << 20,
        body_bytes: 1024,
        sync_ms: None,
        requests,
        redact_headers: vec!["cookie".to_string()],
        redact_body_types: Vec::new(),
    };
    let captures = capture::start(&settings).unwrap();
    let rig = Rig::with(config(), Mode::Answer(outcome), &capturing(route))
        .await
        .amended(|setup| setup.capture = requests)
        .with_captures(captures.clone());
    let (client, task) = rig.connect().await;
    put(&client, request).await;
    let response = parse_response(&read_all(&client).await);
    drop(client);
    rig.finish(task).await;
    assert!(captures.flush(Duration::from_secs(10)));
    let text = std::fs::read_to_string(dir.join("capture.log")).unwrap_or_default();
    let lines = text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let _ = std::fs::remove_dir_all(&dir);
    (response, lines)
}

#[test]
fn a_request_that_a_rule_blocked_or_detected_is_copied_when_its_route_or_the_file_says_judged() {
    let request =
        b"POST /p?q=1 HTTP/1.1\r\nHost: h\r\nCookie: s=hidden\r\nContent-Type: application/json\r\n\
        Content-Length: 9\r\n\r\n{\"a\":\"b\"}";
    let detect = Outcome::Verdict(Verdict::Detected {
        rule_id: 9202,
        status: 403,
    });
    run(async {
        // The file says `judged`: a blocked request has its line, with the number that the response has.
        let (response, lines) = copied(CaptureMode::Judged, None, BLOCK, request).await;
        assert_eq!(lines.len(), 1, "{lines:?}");
        let line = &lines[0];
        assert_eq!(line["id"], response.all("x-request-id")[0]);
        assert_eq!(
            (
                &line["verdict"],
                &line["rule"],
                &line["proto"],
                &line["tls"]
            ),
            (&json!("block"), &json!(9202), &json!("h1"), &json!(false))
        );
        assert_eq!(
            (&line["method"], &line["target"]),
            (&json!("POST"), &json!("/p?q=1"))
        );
        assert_eq!(
            line["headers"],
            json!([
                ["Host", "h"],
                ["Cookie", "[REDACTED]"],
                ["Content-Type", "application/json"],
                ["Content-Length", "9"]
            ])
        );
        assert_eq!(line["body_base64"], "eyJhIjoiYiJ9");
        // A rule that only detects has a line too, with the verdict `detect`.
        let (_, lines) = copied(CaptureMode::Judged, None, detect, request).await;
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["verdict"], "detect");
        // A request that is allowed has none.
        let (_, lines) = copied(CaptureMode::Judged, None, ALLOW, request).await;
        assert!(lines.is_empty(), "{lines:?}");
        // The route says `off` under a file that says `judged`: none. The route says `judged` under a file that does not:
        // a line.
        let (_, lines) = copied(CaptureMode::Judged, Some(CaptureMode::Off), BLOCK, request).await;
        assert!(lines.is_empty(), "{lines:?}");
        let (_, lines) = copied(CaptureMode::Off, Some(CaptureMode::Judged), BLOCK, request).await;
        assert_eq!(lines.len(), 1, "{lines:?}");
        // Neither says it: none.
        let (_, lines) = copied(CaptureMode::Off, None, BLOCK, request).await;
        assert!(lines.is_empty(), "{lines:?}");
    });
}

#[test]
fn a_block_whose_status_is_out_of_range_is_copied_as_a_block_though_the_answer_is_a_failure() {
    let request = b"GET /a HTTP/1.1\r\nHost: h\r\n\r\n";
    // The rule blocks with a status that is no HTTP status: the answer is 500, and its class is not `blocked`, but the
    // verdict is the rule's, and it is that that decides whether the request is copied.
    let odd = Outcome::Verdict(Verdict::Block {
        phase: 2,
        rule_id: 9202,
        status: 700,
    });
    run(async {
        let (response, lines) = copied(CaptureMode::Judged, None, odd, request).await;
        assert_eq!(response.status, 500);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(
            (&lines[0]["verdict"], &lines[0]["rule"]),
            (&json!("block"), &json!(9202))
        );
    });
}
