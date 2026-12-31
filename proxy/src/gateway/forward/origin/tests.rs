use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant as StdInstant;

use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};
use http::header::HOST;
use http::response::Parts;
use http::{HeaderName, HeaderValue, Response};
use http_body_util::BodyExt;
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::runtime::Builder;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use super::handshake::Key;
use super::head::{check_head, check_switch};
use super::*;
use crate::acme::base64;
use crate::config::{CaptureMode, ForwardConfig, Keep, PolicyConfig, ProxyConfig};
use crate::forward::connect::connect_error;
use crate::forward::group::Secret;
use crate::inbound::conn::{Setup, Shared, SharedSetup};
use crate::inbound::session::RequestIds;
use crate::inbound::transport::tls::Tls;
use crate::inspect::driver::Ingress;
use crate::inspect::engines::Gates;
use crate::log::counters::Counters;
use crate::log::{Format, start_logger};

const BUDGET: usize = 4 << 20;
const PEER: &str = "203.0.113.9:5555";
/// The number of the request in these tests.
pub(in crate::gateway::forward) const ID: &str = "0123456789abcdef-1";

pub(in crate::gateway::forward) type Outcome = Result<Response<OriginBody>, OriginError>;

pub(in crate::gateway::forward) fn config() -> ProxyConfig {
    let secs = Duration::from_secs;
    ProxyConfig {
        listeners: Vec::new(),
        max_conns: 16,
        max_head_bytes: 8192,
        max_body: 1 << 20,
        inspect_body: 1 << 20,
        max_body_wire: 2 << 20,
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
        keepalive_timeout: secs(75),
        keepalive_requests: 1000,
        keepalive_time: secs(10),
        lingering_time: secs(10),
        lingering_timeout: secs(5),
        lingering_bytes: 262_144,
        trusted_proxies: Vec::new(),
        // A connection is not kept, unless a test turns it on.
        upstream_keepalive: 0,
        upstream_keepalive_timeout: secs(5),
        upstream_keepalive_requests: 1000,
        socket_activation: false,
        inspect_response_body: 1024,
        inspect_response_wait: Duration::from_secs(2),
    }
}

/// A context whose one group has one server, at `upstream`.
pub(in crate::gateway::forward) fn ctx(upstream: SocketAddr, cfg: ProxyConfig) -> Ctx {
    ctx_of(&ForwardConfig::of(&[upstream]), cfg)
}

pub(in crate::gateway::forward) fn ctx_of(forward: &ForwardConfig, cfg: ProxyConfig) -> Ctx {
    // The forwarding never reaches the driver: nobody receives on this channel.
    let (to_driver, _) = std::sync::mpsc::sync_channel(1);
    let shared = Arc::new(Shared {
        budget: Arc::new(Semaphore::new(cfg.max_buffered_bytes)),
        gates: Gates::new(1, 0, 1),
        log: start_logger(Format::Json).unwrap(),
        captures: None,
        ingress: Arc::new(Ingress::new(to_driver)),
        ids: RequestIds::new().unwrap(),
        counters: Counters::start(),
        setup: SharedSetup::new(Setup::new(
            cfg,
            [0; 32],
            forward,
            Tls::none(),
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
    Ctx {
        setup: shared.setup.current(),
        shared,
    }
}

/// Runs a test body; a body that hangs fails the test instead of the run.
pub(in crate::gateway::forward) fn run<F: Future>(body: F) -> F::Output {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            timeout(Duration::from_secs(60), body)
                .await
                .expect("the test hung")
        })
}

/// Forwards to the one group of `ctx`, and returns what came of it.
pub(in crate::gateway::forward) async fn send(f: Forward, ctx: &Ctx, by: Instant) -> Outcome {
    forward(
        f,
        ctx.setup.upstreams.group(0),
        &Rewrite::default(),
        ctx,
        by,
    )
    .await
    .result
}

/// Far enough away to play no part.
pub(in crate::gateway::forward) fn far() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn fields(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in pairs {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_bytes(value.as_bytes()).unwrap(),
        );
    }
    map
}

fn hold(ctx: &Ctx, bytes: &[u8]) -> Arc<BodyHold> {
    let permit = ctx
        .shared
        .budget
        .clone()
        .try_acquire_many_owned(u32::try_from(bytes.len()).unwrap())
        .unwrap();
    Arc::new(BodyHold::new(Bytes::copy_from_slice(bytes), permit))
}

pub(in crate::gateway::forward) fn request(
    ctx: &Ctx,
    method: &str,
    pairs: &[(&str, &str)],
    body: &[u8],
) -> Forward {
    Forward {
        method: method.parse().unwrap(),
        uri: "/p?q=1".parse().unwrap(),
        fields: fields(pairs),
        body: hold(ctx, body),
        upload: None,
        peer: PEER.parse().unwrap(),
        client: PEER.parse::<SocketAddr>().unwrap().ip(),
        https: false,
        websocket: None,
        identity: false,
        id: ID.to_string(),
    }
}

/// A request with a Host field and nothing else.
pub(in crate::gateway::forward) fn bare(ctx: &Ctx, method: &str) -> Forward {
    request(ctx, method, &[("Host", "h.test")], b"")
}

// ---- a raw upstream: a listener on 127.0.0.1 that serves one connection ----

pub(in crate::gateway::forward) async fn pull(
    sock: &TcpStream,
    buf: &mut [u8],
) -> io::Result<usize> {
    loop {
        sock.readable().await?;
        match sock.try_read(buf) {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            other => return other,
        }
    }
}

pub(in crate::gateway::forward) async fn put(sock: &TcpStream, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        sock.writable().await?;
        match sock.try_write(bytes) {
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// True when the peer closes within a few seconds.
async fn closed(sock: &TcpStream) -> bool {
    let mut buf = [0u8; 4096];
    timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(0) | Err(_) = pull(sock, &mut buf).await {
                return;
            }
        }
    })
    .await
    .is_ok()
}

async fn upstream<T, F, Fut>(serve: F) -> (SocketAddr, JoinHandle<T>)
where
    F: FnOnce(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        serve(sock).await
    });
    (addr, serving)
}

/// The request as the upstream read it.
pub(in crate::gateway::forward) struct Seen {
    pub(in crate::gateway::forward) line: String,
    pub(in crate::gateway::forward) fields: Vec<(String, String)>,
    pub(in crate::gateway::forward) body: Vec<u8>,
}

impl Seen {
    pub(in crate::gateway::forward) fn all(&self, name: &str) -> Vec<&str> {
        self.fields
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .fields
            .iter()
            .map(|(n, _)| n.to_ascii_lowercase())
            .collect();
        names.sort();
        names.dedup();
        names
    }
}

/// The next request on the connection, or `None` when the other side has closed before a byte of it came.
pub(in crate::gateway::forward) async fn next_request(sock: &TcpStream) -> Option<Seen> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 16384];
    let end = loop {
        if let Some(at) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break at + 4;
        }
        let n = pull(sock, &mut buf).await.unwrap_or(0);
        if n == 0 && raw.is_empty() {
            return None;
        }
        assert!(n > 0, "the request ended before its head did");
        raw.extend_from_slice(&buf[..n]);
    };
    let mut storage = [httparse::EMPTY_HEADER; 64];
    let mut parsed = httparse::Request::new(&mut storage);
    assert_eq!(
        parsed.parse(&raw[..end]).unwrap(),
        httparse::Status::Complete(end)
    );
    let line = format!(
        "{} {} HTTP/1.{}",
        parsed.method.unwrap(),
        parsed.path.unwrap(),
        parsed.version.unwrap()
    );
    let fields: Vec<(String, String)> = parsed
        .headers
        .iter()
        .map(|h| {
            (
                h.name.to_string(),
                String::from_utf8_lossy(h.value).into_owned(),
            )
        })
        .collect();
    let length: usize = fields
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("content-length"))
        .map_or(0, |(_, v)| v.parse().unwrap());
    let mut body = raw[end..].to_vec();
    while body.len() < length {
        let n = pull(sock, &mut buf).await.unwrap();
        assert!(n > 0, "the body ended early");
        body.extend_from_slice(&buf[..n]);
    }
    Some(Seen { line, fields, body })
}

pub(in crate::gateway::forward) async fn read_request(sock: &TcpStream) -> Seen {
    next_request(sock)
        .await
        .expect("the request ended before its head did")
}

/// Reads the request, sends `reply`, then (with `linger`) waits for the proxy to close the connection and
/// tells whether it did; without `linger` it closes at once.
async fn answering(sock: TcpStream, reply: Vec<u8>, linger: bool) -> bool {
    read_request(&sock).await;
    put(&sock, &reply).await.unwrap();
    !linger || closed(&sock).await
}

/// Forwards a request with no body to an upstream that answers with `reply`.
async fn ask(method: &str, reply: &[u8], linger: bool) -> (Outcome, JoinHandle<bool>) {
    let reply = reply.to_vec();
    let (addr, up) = upstream(move |sock| answering(sock, reply, linger)).await;
    let ctx = ctx(addr, config());
    let out = send(bare(&ctx, method), &ctx, far()).await;
    (out, up)
}

pub(in crate::gateway::forward) fn refused(out: Outcome) -> OriginError {
    match out {
        Ok(response) => panic!("passed on with status {}", response.status()),
        Err(e) => e,
    }
}

/// The data of a body and the number of trailer frames it gave.
pub(in crate::gateway::forward) async fn collect(mut body: OriginBody) -> (Vec<u8>, usize) {
    let mut data = Vec::new();
    let mut trailers = 0;
    while let Some(frame) = body.frame().await {
        match frame.unwrap().into_data() {
            Ok(chunk) => data.extend_from_slice(&chunk),
            Err(_) => trailers += 1,
        }
    }
    (data, trailers)
}

async fn budget_back(ctx: &Ctx) {
    timeout(Duration::from_secs(5), async {
        while ctx.shared.budget.available_permits() != ctx.setup.cfg.max_buffered_bytes {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the byte budget came back");
}

fn only<'a>(map: &'a HeaderMap, name: &str) -> Vec<&'a [u8]> {
    map.get_all(name)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect()
}

// ---- the request that leaves ----

#[test]
fn every_hop_by_hop_field_is_removed_from_the_request() {
    let peer: IpAddr = "203.0.113.9".parse().unwrap();
    for name in REQUEST_HOP {
        let sent = fields(&[("Host", "h.test"), (name, "x"), ("X-Keep", "1")]);
        let out = forwarded_fields(sent, peer, true, true, None, false, ID).unwrap();
        if name == "connection" {
            assert_eq!(only(&out, name), [b"close"], "{name}");
        } else {
            assert!(out.get(name).is_none(), "{name}");
        }
        assert_eq!(only(&out, "x-keep"), [b"1"], "{name}");
        assert_eq!(only(&out, "host"), [b"h.test"], "{name}");
    }
}

#[test]
fn the_number_of_the_request_replaces_every_line_the_client_sent_whoever_the_peer_is() {
    let peer: IpAddr = "203.0.113.9".parse().unwrap();
    for trusted in [true, false] {
        let sent = fields(&[
            ("Host", "h.test"),
            ("X-Request-ID", "client-1"),
            ("x-request-id", "client-2"),
            ("X-Keep", "k"),
        ]);
        let out = forwarded_fields(sent, peer, trusted, false, None, false, ID).unwrap();
        assert_eq!(only(&out, "x-request-id"), [ID.as_bytes()], "{trusted}");
        assert_eq!(only(&out, "x-keep"), [b"k"], "{trusted}");
    }
}

#[test]
fn the_names_are_collected_before_the_removal_and_the_additions_come_after_it() {
    let peer: IpAddr = "203.0.113.9".parse().unwrap();
    let sent = fields(&[
        ("Host", "h.test"),
        ("Connection", "X-Forwarded-For, x-forwarded-host"),
        ("Connection", " x-forwarded-proto ,\tX-Hop, Connection"),
        ("X-Forwarded-For", "198.51.100.1"),
        ("X-Forwarded-Host", "evil.test"),
        ("X-Forwarded-Proto", "https"),
        ("X-Hop", "1"),
        ("X-Keep", "k"),
    ]);
    let out = forwarded_fields(sent, peer, true, true, None, false, ID).unwrap();
    // The client's own lines are gone with the names it listed; ours come after, and listing a name does not
    // take ours away, not even for `Connection` itself.
    assert_eq!(only(&out, "x-forwarded-for"), [b"203.0.113.9"]);
    assert_eq!(only(&out, "x-forwarded-host"), [b"h.test"]);
    assert_eq!(only(&out, "x-forwarded-proto"), [b"http"]);
    assert_eq!(only(&out, "connection"), [b"close"]);
    assert!(out.get("x-hop").is_none());
    assert_eq!(only(&out, "x-keep"), [b"k"]);
    assert_eq!(only(&out, "host"), [b"h.test"]);
    assert_eq!(only(&out, "x-request-id"), [ID.as_bytes()]);
    assert_eq!(out.len(), 7);
}

#[test]
fn x_forwarded_for_joins_the_lines_in_order_and_ends_with_the_peer() {
    let v4: IpAddr = "203.0.113.9".parse().unwrap();
    let cases: [(&[&str], IpAddr, &[u8]); 4] = [
        (&[], v4, b"203.0.113.9"),
        (&["198.51.100.1"], v4, b"198.51.100.1, 203.0.113.9"),
        (
            &["198.51.100.1", "198.51.100.2, 198.51.100.3"],
            v4,
            b"198.51.100.1, 198.51.100.2, 198.51.100.3, 203.0.113.9",
        ),
        // The address of the peer is written in its canonical form.
        (&[], "::ffff:203.0.113.9".parse().unwrap(), b"203.0.113.9"),
    ];
    for (lines, peer, expected) in cases {
        let mut pairs = vec![("Host", "h.test")];
        pairs.extend(lines.iter().map(|line| ("X-Forwarded-For", *line)));
        let out = forwarded_fields(fields(&pairs), peer, true, true, None, false, ID).unwrap();
        assert_eq!(only(&out, "x-forwarded-for"), [expected], "{lines:?}");
    }
}

#[test]
fn the_scheme_of_the_listener_is_the_forwarded_proto_unless_a_trusted_peer_says_http_or_https() {
    let peer: IpAddr = "203.0.113.9".parse().unwrap();
    let proto = |pairs: &[(&str, &str)], trusted: bool, https: bool| {
        let out = forwarded_fields(fields(pairs), peer, trusted, false, None, https, ID).unwrap();
        only(&out, "x-forwarded-proto")
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect::<Vec<_>>()
    };
    // A peer that is not believed gets the scheme of the listener whatever it wrote.
    let lies = [("Host", "h.test"), ("X-Forwarded-Proto", "http")];
    assert_eq!(proto(&lies, false, true), [b"https"]);
    assert_eq!(proto(&lies, false, false), [b"http"]);
    // A trusted peer keeps its exact line; any other claim is replaced by the scheme of the listener.
    assert_eq!(proto(&lies, true, true), [b"http"]);
    let odd = [("Host", "h.test"), ("X-Forwarded-Proto", "ftp")];
    assert_eq!(proto(&odd, true, true), [b"https"]);
    assert_eq!(proto(&[("Host", "h.test")], true, false), [b"http"]);
}

#[test]
fn a_peer_that_is_not_trusted_cannot_tell_the_upstream_who_the_client_is() {
    let peer: IpAddr = "203.0.113.9".parse().unwrap();
    let sent = fields(&[
        ("Host", "h.test"),
        ("X-Forwarded-For", "198.51.100.1, 10.0.0.1"),
        ("X-Forwarded-For", "192.0.2.5"),
        ("X-Real-IP", "198.51.100.1"),
        ("Forwarded", "for=198.51.100.1;proto=https"),
        ("X-Forwarded-Proto", "https"),
        ("X-Forwarded-Host", "evil.test"),
        ("X-Keep", "k"),
    ]);
    let out = forwarded_fields(sent, peer, false, false, None, false, ID).unwrap();
    // The upstream gets the address of the peer alone, and our own scheme and host.
    assert_eq!(only(&out, "x-forwarded-for"), [b"203.0.113.9"]);
    assert_eq!(only(&out, "x-forwarded-proto"), [b"http"]);
    assert_eq!(only(&out, "x-forwarded-host"), [b"h.test"]);
    assert!(out.get("x-real-ip").is_none());
    assert!(out.get("forwarded").is_none());
    // Nothing else is touched, and the connection is not told to close when it is kept.
    assert_eq!(only(&out, "x-keep"), [b"k"]);
    assert!(out.get("connection").is_none());
    assert_eq!(out.len(), 6);
}

#[test]
fn a_trusted_peer_keeps_its_claims_and_the_scheme_is_http_or_https_only() {
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let sent = fields(&[
        ("Host", "h.test"),
        ("X-Forwarded-For", "198.51.100.1"),
        ("X-Real-IP", "198.51.100.1"),
        ("Forwarded", "for=198.51.100.1"),
        ("X-Forwarded-Proto", "https"),
    ]);
    let out = forwarded_fields(sent, peer, true, false, None, false, ID).unwrap();
    assert_eq!(only(&out, "x-forwarded-for"), [b"198.51.100.1, 10.0.0.2"]);
    assert_eq!(only(&out, "x-real-ip"), [b"198.51.100.1"]);
    assert_eq!(only(&out, "forwarded"), [b"for=198.51.100.1"]);
    assert_eq!(only(&out, "x-forwarded-proto"), [b"https"]);
    // Only these two values, byte for byte and on one line, are kept; anything else is our own.
    let proto = |lines: &[&str]| {
        let mut pairs = vec![("Host", "h.test")];
        pairs.extend(lines.iter().map(|line| ("X-Forwarded-Proto", *line)));
        let out = forwarded_fields(fields(&pairs), peer, true, false, None, false, ID).unwrap();
        only(&out, "x-forwarded-proto")
            .into_iter()
            .map(<[u8]>::to_vec)
            .collect::<Vec<_>>()
    };
    assert_eq!(proto(&["http"]), [b"http"]);
    assert_eq!(proto(&["https"]), [b"https"]);
    for lines in [
        &["HTTPS"][..],
        &["ftp"],
        &[""],
        &["https, http"],
        &[" https"],
        &["https", "https"],
        &[],
    ] {
        assert_eq!(proto(lines), [b"http"], "{lines:?}");
    }
}

#[test]
fn the_other_claims_about_the_client_are_kept_from_a_trusted_peer_and_dropped_from_any_other() {
    // `X-Forwarded-For` and `X-Forwarded-Proto` are made anew in both cases, and are looked at above.
    let claims = CLIENT_CLAIMS
        .into_iter()
        .filter(|name| !matches!(*name, "x-forwarded-for" | "x-forwarded-proto"));
    for name in claims {
        let sent = fields(&[("Host", "h.test"), (name, "198.51.100.1"), ("X-Keep", "k")]);
        let untrusted = forwarded_fields(
            sent.clone(),
            "203.0.113.9".parse().unwrap(),
            false,
            false,
            None,
            false,
            ID,
        );
        let untrusted = untrusted.unwrap();
        assert!(untrusted.get(name).is_none(), "{name}");
        assert_eq!(only(&untrusted, "x-keep"), [b"k"], "{name}");
        let trusted = forwarded_fields(
            sent,
            "10.0.0.2".parse().unwrap(),
            true,
            false,
            None,
            false,
            ID,
        )
        .unwrap();
        assert_eq!(only(&trusted, name), [b"198.51.100.1"], "{name}");
    }
}

// ---- the answer ----

fn parts(status: u16, lines: &[(&str, &str)]) -> Parts {
    let mut builder = Response::builder().status(status);
    for (name, value) in lines {
        builder = builder.header(*name, *value);
    }
    builder.body(()).unwrap().into_parts().0
}

fn checked(status: u16, lines: &[(&str, &str)]) -> Result<Parts, OriginError> {
    let mut head = parts(status, lines);
    check_head(&mut head, false).map(|()| head)
}

#[test]
fn only_200_to_599_is_passed_on() {
    for status in [100, 101, 102, 199, 600, 999] {
        assert_eq!(
            checked(status, &[]).err(),
            Some(OriginError::Invalid),
            "{status}"
        );
    }
    for status in [200, 204, 299, 304, 399, 400, 599] {
        assert!(checked(status, &[]).is_ok(), "{status}");
    }
}

#[test]
fn content_length_stays_for_head_and_304_and_goes_otherwise() {
    let kept = |status: u16, head_request: bool| {
        let mut head = parts(status, &[("Content-Length", "5")]);
        check_head(&mut head, head_request).unwrap();
        only(&head.headers, "content-length").len()
    };
    assert_eq!(kept(200, true), 1);
    assert_eq!(kept(304, false), 1);
    assert_eq!(kept(304, true), 1);
    assert_eq!(kept(200, false), 0);
    assert_eq!(kept(204, false), 0);
    assert_eq!(kept(404, false), 0);
}

#[test]
fn a_handshake_leaves_with_fixed_upgrade_fields_and_only_a_proper_101_comes_back() {
    let peer: IpAddr = "203.0.113.9".parse().unwrap();
    let sent = fields(&[
        ("Host", "h.test"),
        ("Upgrade", "WebSocket"),
        ("Connection", "keep-alive, Upgrade, X-Hop"),
        ("X-Hop", "1"),
        ("Sec-WebSocket-Key", "k"),
    ]);
    let out = forwarded_fields(
        sent,
        peer,
        false,
        true,
        Some(&Handshake::Upgrade),
        false,
        ID,
    )
    .unwrap();
    assert_eq!(only(&out, "connection"), [b"upgrade"]);
    assert_eq!(only(&out, "upgrade"), [b"websocket"]);
    assert_eq!(only(&out, "sec-websocket-key"), [b"k"]);
    assert!(out.get("x-hop").is_none());

    let switch = |lines: &[(&str, &str)]| {
        let mut head = parts(101, lines);
        check_switch(&mut head, &Handshake::Upgrade).map(|()| head)
    };
    let good = [
        ("Upgrade", "WebSocket"),
        ("Connection", "upgrade, X-Hop"),
        ("X-Hop", "1"),
        ("Content-Length", "3"),
        ("Sec-WebSocket-Accept", "a"),
    ];
    let head = switch(&good).unwrap();
    assert_eq!(head.status.as_u16(), 101);
    assert_eq!(only(&head.headers, "connection"), [b"upgrade"]);
    assert_eq!(only(&head.headers, "upgrade"), [b"websocket"]);
    assert_eq!(only(&head.headers, "sec-websocket-accept"), [b"a"]);
    assert!(head.headers.get("x-hop").is_none() && head.headers.get("content-length").is_none());
    let bad: [&[(&str, &str)]; 6] = [
        &[("Connection", "upgrade")],
        &[("Upgrade", "websocket")],
        &[
            ("Upgrade", "websocket"),
            ("Upgrade", "websocket"),
            ("Connection", "upgrade"),
        ],
        &[("Upgrade", "h2c"), ("Connection", "upgrade")],
        &[
            ("Upgrade", "websocket"),
            ("Connection", "upgrade, content-length"),
        ],
        &[("Upgrade", "websocket"), ("Connection", "upgrade, a b")],
    ];
    for lines in bad {
        assert_eq!(switch(lines).err(), Some(OriginError::Invalid), "{lines:?}");
    }
}

/// The example key of RFC 6455 (1.3) and the accept that it is answered with.
const KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";
const ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

#[test]
fn an_extended_connect_leaves_as_a_handshake_with_the_key_of_the_proxy_and_only_a_101_with_its_accept_comes_back()
 {
    let peer: IpAddr = "203.0.113.9".parse().unwrap();
    let handshake = Handshake::Connect(Key::of(KEY));
    let sent = fields(&[
        ("Host", "h.test"),
        ("Upgrade", "websocket"),
        ("Connection", "Upgrade"),
        ("Sec-WebSocket-Key", "from-the-client"),
        ("Sec-WebSocket-Accept", "from-the-client"),
        ("Sec-WebSocket-Version", "13"),
        ("Sec-WebSocket-Protocol", "chat"),
    ]);
    let out = forwarded_fields(sent, peer, false, true, Some(&handshake), false, ID).unwrap();
    assert_eq!(only(&out, "sec-websocket-key"), [KEY.as_bytes()]);
    assert!(out.get("sec-websocket-accept").is_none());
    assert_eq!(only(&out, "connection"), [b"upgrade"]);
    assert_eq!(only(&out, "upgrade"), [b"websocket"]);
    assert_eq!(only(&out, "sec-websocket-version"), [b"13"]);
    assert_eq!(only(&out, "sec-websocket-protocol"), [b"chat"]);

    let switch = |lines: &[(&str, &str)]| {
        let mut head = parts(101, lines);
        check_switch(&mut head, &handshake).map(|()| head)
    };
    // The client gets a 200 without the fields of the handshake, and the protocol and the extensions that the
    // upstream chose.
    let good = [
        ("Upgrade", "websocket"),
        ("Connection", "upgrade, X-Hop"),
        ("X-Hop", "1"),
        ("Content-Length", "3"),
        ("Sec-WebSocket-Accept", ACCEPT),
        ("Sec-WebSocket-Protocol", "chat"),
        ("Sec-WebSocket-Extensions", "permessage-deflate"),
    ];
    let head = switch(&good).unwrap();
    assert_eq!(head.status.as_u16(), 200);
    for name in [
        "connection",
        "upgrade",
        "sec-websocket-accept",
        "x-hop",
        "content-length",
    ] {
        assert!(head.headers.get(name).is_none(), "{name}");
    }
    assert_eq!(only(&head.headers, "sec-websocket-protocol"), [b"chat"]);
    assert_eq!(
        only(&head.headers, "sec-websocket-extensions"),
        [b"permessage-deflate"]
    );
    // An answer without the accept of the key (none, another, or two lines) is not one of the upstream.
    let base = [("Upgrade", "websocket"), ("Connection", "upgrade")];
    let accepts: [&[(&str, &str)]; 3] = [
        &[],
        &[("Sec-WebSocket-Accept", "YWNjZXB0ZWQ=")],
        &[
            ("Sec-WebSocket-Accept", ACCEPT),
            ("Sec-WebSocket-Accept", ACCEPT),
        ],
    ];
    for accept in accepts {
        let lines = [&base[..], accept].concat();
        assert_eq!(
            switch(&lines).err(),
            Some(OriginError::Invalid),
            "{accept:?}"
        );
    }
    // The rules for the 101 are those of the handshake of HTTP/1.1 as well.
    let lines = [
        ("Upgrade", "h2c"),
        ("Connection", "upgrade"),
        ("Sec-WebSocket-Accept", ACCEPT),
    ];
    assert_eq!(switch(&lines).err(), Some(OriginError::Invalid));
}

/// The accept that a server answers a key with.
fn accept_of(key: &str) -> String {
    let mut context = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    context.update(key.as_bytes());
    context.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    base64::standard(context.finish().as_ref())
}

#[test]
fn the_handshake_of_an_extended_connect_has_a_key_of_the_proxy_and_no_2xx_but_its_101_goes_to_the_client()
 {
    run(async {
        // A server that does the handshake: the accept is that of the key it was sent.
        let (addr, up) = upstream(|sock| async move {
            let seen = read_request(&sock).await;
            let accept = accept_of(seen.all("sec-websocket-key")[0]);
            let reply = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: chat\r\n\r\n"
            );
            put(&sock, reply.as_bytes()).await.unwrap();
            seen
        })
        .await;
        let ctx = ctx(addr, config());
        let pairs = [
            ("Host", "h.test"),
            ("Sec-WebSocket-Key", "from-the-client"),
            ("Sec-WebSocket-Version", "13"),
        ];
        let mut connect = request(&ctx, "GET", &pairs, b"");
        connect.websocket = Some(Websocket::Connect);
        let mut response = send(connect, &ctx, far()).await.unwrap();
        assert_eq!(response.status(), 200);
        assert!(response.headers().get("sec-websocket-accept").is_none());
        assert_eq!(
            response.headers().get("sec-websocket-protocol").unwrap(),
            "chat"
        );
        assert!(response.body_mut().take_switch().is_some());
        let seen = up.await.unwrap();
        let key = seen.all("sec-websocket-key");
        assert_eq!(key.len(), 1);
        assert_eq!(key[0].len(), 24);
        assert_ne!(key[0], "from-the-client");
        assert_eq!(seen.all("upgrade"), ["websocket"]);
        assert_eq!(seen.all("connection"), ["upgrade"]);
        assert_eq!(seen.all("sec-websocket-version"), ["13"]);
    });

    // No other 2xx answer to the handshake goes to the client, for hyper would make a tunnel of it. An answer that is
    // not a 2xx goes as it does for any request.
    for (reply, refused) in [
        ("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true),
        ("HTTP/1.1 204 No Content\r\n\r\n", true),
        ("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n", false),
    ] {
        run(async move {
            let (addr, _) =
                upstream(|sock| answering(sock, reply.as_bytes().to_vec(), false)).await;
            let ctx = ctx(addr, config());
            let mut connect = bare(&ctx, "GET");
            connect.websocket = Some(Websocket::Connect);
            match send(connect, &ctx, far()).await {
                Err(error) => assert!(refused && error == OriginError::Invalid, "{reply}"),
                Ok(response) => assert!(!refused && response.status() == 403, "{reply}"),
            }
        });
    }
}

#[test]
fn the_body_streams_and_its_trailers_are_dropped() {
    run(async {
        let (addr, up) = upstream(|sock| async move {
            read_request(&sock).await;
            put(
                &sock,
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\nX-A: b\r\n\r\n5\r\nhello\r\n",
            )
            .await
            .unwrap();
            sleep(Duration::from_millis(100)).await;
            put(&sock, b"5\r\nworld\r\n0\r\nX-T: 1\r\n\r\n").await.unwrap();
            closed(&sock).await
        })
        .await;
        let ctx = ctx(addr, config());
        let response = send(bare(&ctx, "GET"), &ctx, far()).await.unwrap();
        assert!(response.headers().get("transfer-encoding").is_none());
        assert!(response.headers().get("trailer").is_none());
        assert_eq!(response.headers().get("x-a").unwrap(), "b");
        let (data, trailers) = collect(response.into_body()).await;
        assert_eq!((data.as_slice(), trailers), (&b"helloworld"[..], 0));
        assert!(up.await.unwrap(), "the connection ended with the body");
    });
}

#[test]
fn dropping_the_body_ends_the_upstream_connection() {
    run(async {
        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc";
        let (out, up) = ask("GET", reply, true).await;
        let response = out.unwrap();
        assert_eq!(response.body().size_hint().exact(), Some(100));
        drop(response);
        assert!(up.await.unwrap(), "the upstream saw the connection close");
    });
}

// ---- limits and failures before the head ----

#[test]
fn the_bytes_up_to_the_final_head_are_capped_as_a_whole() {
    run(async {
        let mut reply = Vec::new();
        for _ in 0..60 {
            reply.extend_from_slice(b"HTTP/1.1 102 Processing\r\n\r\n");
        }
        reply.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        // The cap is exactly the bytes sent: nothing is over. One byte less and the last byte is.
        for (cap, passes) in [(reply.len(), true), (reply.len() - 1, false)] {
            let r = reply.clone();
            let (addr, up) = upstream(move |sock| answering(sock, r, true)).await;
            let mut cfg = config();
            cfg.upstream_head_wire = cap;
            let ctx = ctx(addr, cfg);
            let out = send(bare(&ctx, "GET"), &ctx, far()).await;
            if passes {
                let response = out.unwrap();
                assert_eq!(response.status(), 200);
                drop(response);
            } else {
                assert_eq!(refused(out), OriginError::Invalid);
            }
            assert!(
                up.await.unwrap(),
                "the upstream connection is closed (cap {cap})"
            );
        }
    });
}

#[test]
fn the_cap_is_lifted_once_the_head_is_here() {
    run(async {
        let head = b"HTTP/1.1 200 OK\r\nContent-Length: 3000\r\n\r\n";
        let (addr, up) = upstream(move |sock| async move {
            read_request(&sock).await;
            put(&sock, head).await.unwrap();
            sleep(Duration::from_millis(100)).await;
            put(&sock, &[b'x'; 3000]).await.unwrap();
            closed(&sock).await
        })
        .await;
        // The head fits and the body does not: only a cap that is lifted lets it through.
        let mut cfg = config();
        cfg.upstream_head_wire = head.len() + 1500;
        let ctx = ctx(addr, cfg);
        let response = send(bare(&ctx, "GET"), &ctx, far()).await.unwrap();
        let (data, _) = collect(response.into_body()).await;
        assert_eq!(data.len(), 3000);
        assert!(up.await.unwrap());
    });
}

#[test]
fn a_refused_connection_is_connect() {
    run(async {
        let addr = TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap();
        let ctx = ctx(addr, config());
        let out = send(bare(&ctx, "GET"), &ctx, far()).await;
        assert_eq!(refused(out), OriginError::Connect);
    });
}

#[test]
fn a_failure_is_send_before_an_answer_began_head_after_it_and_invalid_if_the_head_is_not_one() {
    run(async {
        // Nothing of an answer: the upstream closes after reading the request.
        let (out, _) = ask("GET", b"", false).await;
        assert_eq!(refused(out), OriginError::Send);
        // Part of a status line, then the end.
        let (out, _) = ask("GET", b"HTTP/1.1 20", false).await;
        assert_eq!(refused(out), OriginError::Head);
        // Bytes that are not an answer.
        let (out, _) = ask("GET", b"NOT HTTP\r\n\r\n", false).await;
        assert_eq!(refused(out), OriginError::Invalid);
        // A head that is longer than hyper takes.
        let mut long = b"HTTP/1.1 200 OK\r\nX-Long: ".to_vec();
        long.extend_from_slice(&[b'a'; 9000]);
        long.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let (out, _) = ask("GET", &long, false).await;
        assert_eq!(refused(out), OriginError::Invalid);
    });
}

#[test]
fn the_upstream_gets_the_inspected_request_with_the_listed_changes() {
    run(async {
        let (addr, up) = upstream(|sock| async move {
            let seen = read_request(&sock).await;
            put(&sock, b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            seen
        })
        .await;
        let ctx = ctx(addr, config());
        let f = request(
            &ctx,
            "POST",
            &[
                ("Host", "h.test"),
                ("Content-Type", "application/x-www-form-urlencoded"),
                ("Content-Length", "9"),
                ("Connection", "X-Forwarded-For, X-Hop"),
                ("X-Forwarded-For", "198.51.100.1"),
                ("X-Forwarded-Proto", "https"),
                ("X-Hop", "1"),
                ("X-Keep", "a"),
                ("Keep-Alive", "timeout=5"),
                ("Transfer-Encoding", "chunked"),
                ("Expect", "100-continue"),
            ],
            b"a=1&b=%00",
        );
        let response = send(f, &ctx, far()).await.unwrap();
        let (data, trailers) = collect(response.into_body()).await;
        assert_eq!((data.as_slice(), trailers), (&b"ok"[..], 0));
        let seen = up.await.unwrap();
        assert_eq!(seen.line, "POST /p?q=1 HTTP/1.1");
        assert_eq!(seen.body, b"a=1&b=%00");
        assert_eq!(
            seen.names(),
            [
                "connection",
                "content-length",
                "content-type",
                "host",
                "x-forwarded-for",
                "x-forwarded-host",
                "x-forwarded-proto",
                "x-keep",
                "x-request-id",
            ]
        );
        assert_eq!(seen.all("x-request-id"), [ID]);
        assert_eq!(seen.all("connection"), ["close"]);
        assert_eq!(seen.all("x-forwarded-for"), ["203.0.113.9"]);
        assert_eq!(seen.all("x-forwarded-proto"), ["http"]);
        budget_back(&ctx).await;
    });
}

#[test]
fn framing_must_be_one_chunked_line_or_one_line_of_digits() {
    let length = |value: &str| checked(200, &[("Content-Length", value)]).err();
    let coding = |value: &str| checked(200, &[("Transfer-Encoding", value)]).err();
    // Content-Length: the boundary of the digits and of 64 bits.
    for value in ["0", "007", "18446744073709551615"] {
        assert_eq!(length(value), None, "{value:?}");
    }
    for value in ["", "+5", "5,5", "0x5", "18446744073709551616"] {
        assert_eq!(length(value), Some(OriginError::Invalid), "{value:?}");
    }
    let twice = [("Content-Length", "5"), ("Content-Length", "5")];
    assert_eq!(checked(200, &twice).err(), Some(OriginError::Invalid));
    // Transfer-Encoding: exactly one line that says chunked, in any case, and no length.
    assert_eq!(coding("Chunked"), None);
    for value in ["gzip", "gzip, chunked"] {
        assert_eq!(coding(value), Some(OriginError::Invalid), "{value:?}");
    }
    let both = [("Transfer-Encoding", "chunked"), ("Content-Length", "5")];
    assert_eq!(checked(200, &both).err(), Some(OriginError::Invalid));
    // The same for the statuses that have no body, where hyper looks at no framing at all.
    assert_eq!(
        checked(304, &[("Content-Length", "x")]).err(),
        Some(OriginError::Invalid)
    );
}

#[test]
fn connection_lines_must_be_token_lists_that_name_nothing_the_answer_keeps() {
    let line = |value: &str| checked(200, &[("Connection", value)]).err();
    for value in ["close", " keep-alive ,\tX-Hop ", "x-content-length"] {
        assert_eq!(line(value), None, "{value:?}");
    }
    for value in [
        "",
        "a,,b",
        "a b",
        "content-length",
        "close, Content-Range",
        "x-hop,\tContent-Type ",
    ] {
        assert_eq!(line(value), Some(OriginError::Invalid), "{value:?}");
    }
    // Any line decides, not only the first.
    let second = [("Connection", "close"), ("Connection", "content-type")];
    assert_eq!(checked(200, &second).err(), Some(OriginError::Invalid));
    // A long list is read to its end: a name at the very end still decides.
    let last = format!("{}content-type", "a,".repeat(4000));
    assert_eq!(
        checked(200, &[("Connection", &last)]).err(),
        Some(OriginError::Invalid)
    );
}

#[test]
fn the_answer_loses_what_belongs_to_the_upstream_connection_and_keeps_the_rest() {
    let mut head = parts(
        200,
        &[
            ("Connection", "close, X-Hop"),
            ("X-Hop", "1"),
            ("Keep-Alive", "timeout=1"),
            ("TE", "trailers"),
            ("Upgrade", "h2c"),
            ("Transfer-Encoding", "chunked"),
            ("X-Keep", "a"),
            ("Set-Cookie", "c=1"),
            ("X-Keep", "b"),
            ("Set-Cookie", "d=2"),
        ],
    );
    check_head(&mut head, false).unwrap();
    assert_eq!(head.headers.len(), 4);
    assert_eq!(only(&head.headers, "x-keep"), [b"a", b"b"]);
    assert_eq!(only(&head.headers, "set-cookie"), [b"c=1", b"d=2"]);
}

#[test]
fn an_upstream_that_never_answers_ends_at_the_deadline_with_head() {
    run(async {
        let (addr, up) = upstream(|sock| async move {
            read_request(&sock).await;
            closed(&sock).await
        })
        .await;
        let mut cfg = config();
        cfg.upstream_header = Duration::from_millis(400);
        let ctx = ctx(addr, cfg);
        let start = StdInstant::now();
        let out = send(bare(&ctx, "GET"), &ctx, far()).await;
        let took = start.elapsed();
        assert_eq!(refused(out), OriginError::Head);
        assert!(took >= Duration::from_millis(350), "{took:?}");
        assert!(took < Duration::from_secs(5), "{took:?}");
        assert!(up.await.unwrap(), "the upstream connection was dropped");
    });
}

// ---- the next server of the group ----

const OK_REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

/// An address where nothing listens.
async fn nobody() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

/// A server that reads each request and closes the connection with no answer. It counts the connections.
async fn silent() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            next_request(&sock).await;
        }
    });
    (addr, count)
}

#[test]
fn a_connection_that_cannot_be_made_goes_on_to_the_next_server_for_any_method() {
    run(async {
        for method in ["GET", "POST"] {
            let dead = nobody().await;
            let (live, up) = upstream(|sock| answering(sock, OK_REPLY.to_vec(), false)).await;
            let ctx = ctx_of(&ForwardConfig::of(&[dead, live]), config());
            let sent = forward(
                bare(&ctx, method),
                ctx.setup.upstreams.group(0),
                &Rewrite::default(),
                &ctx,
                far(),
            )
            .await;
            assert_eq!(sent.server, Some(live), "{method}");
            assert_eq!(sent.result.unwrap().status(), 200, "{method}");
            up.await.unwrap();
        }
    });
}

#[test]
fn a_request_that_was_sent_goes_on_only_if_it_does_no_harm_when_sent_twice() {
    run(async {
        for (method, goes_on) in [("GET", true), ("POST", false)] {
            let (silent, seen) = silent().await;
            let (live, up) = upstream(|sock| answering(sock, OK_REPLY.to_vec(), false)).await;
            let ctx = ctx_of(&ForwardConfig::of(&[silent, live]), config());
            let sent = forward(
                bare(&ctx, method),
                ctx.setup.upstreams.group(0),
                &Rewrite::default(),
                &ctx,
                far(),
            )
            .await;
            assert_eq!(seen.load(Ordering::SeqCst), 1, "{method}");
            if goes_on {
                assert_eq!(sent.server, Some(live));
                assert_eq!(sent.result.unwrap().status(), 200);
                up.await.unwrap();
            } else {
                // It stops at the first server: the second one is not asked.
                assert_eq!(sent.server, Some(silent));
                assert_eq!(refused(sent.result), OriginError::Send);
                assert!(!up.is_finished());
                up.abort();
            }
        }
    });
}

#[test]
fn each_server_is_tried_once_and_a_group_with_none_to_try_is_unavailable() {
    run(async {
        let mut addresses = Vec::new();
        let mut counts = Vec::new();
        for _ in 0..3 {
            let (addr, seen) = silent().await;
            addresses.push(addr);
            counts.push(seen);
        }
        let ctx = ctx_of(&ForwardConfig::of(&addresses), config());
        let group = ctx.setup.upstreams.group(0);
        let tried = |counts: &[Arc<AtomicUsize>]| -> Vec<usize> {
            counts.iter().map(|c| c.load(Ordering::SeqCst)).collect()
        };
        let sent = forward(bare(&ctx, "GET"), group, &Rewrite::default(), &ctx, far()).await;
        assert_eq!(refused(sent.result), OriginError::Send);
        assert_eq!(tried(&counts), [1, 1, 1]);
        // Each one failed once, and one failure leaves a server out: the next request has none to try.
        let sent = forward(bare(&ctx, "GET"), group, &Rewrite::default(), &ctx, far()).await;
        assert_eq!(sent.server, None);
        assert_eq!(refused(sent.result), OriginError::Unavailable);
        assert_eq!(tried(&counts), [1, 1, 1]);
    });
}

/// A server that takes each connection and never answers. It counts the connections.
async fn mute() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            held.push(sock);
        }
    });
    (addr, count)
}

/// A server where a new connection stays pending: its queue of connections is full, and what is more is neither
/// taken nor refused. The listener and the connections that fill the queue are returned to be kept.
async fn stalled() -> (SocketAddr, (TcpListener, Vec<TcpStream>)) {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut filled = Vec::new();
    loop {
        match timeout(Duration::from_millis(200), TcpStream::connect(addr)).await {
            Ok(Ok(sock)) => filled.push(sock),
            Ok(Err(e)) => panic!("the connection failed: {e}"),
            Err(_) => break,
        }
        assert!(filled.len() < 64, "the queue of the listener does not fill");
    }
    (addr, (listener, filled))
}

/// The servers that the group gives over four choices, none tried.
fn gives(group: &Group) -> Vec<usize> {
    (0..4)
        .filter_map(|_| group.pick(Tried::default(), Instant::now(), None, None))
        .collect()
}

/// A GET to a group of `slow`, which holds up one stage, and a live server, with the request time ending at `by`.
/// `own`: the limit of the stage in `cfg` comes first, so the server failed. It is left out, and the request went
/// on to the live server. Otherwise the end of the request time comes first and no server is at fault: nothing is
/// counted, and the request ends there.
async fn held_up(slow: SocketAddr, cfg: ProxyConfig, by: Instant, own: bool) {
    let (live, up) = upstream(|sock| answering(sock, OK_REPLY.to_vec(), false)).await;
    let ctx = ctx_of(&ForwardConfig::of(&[slow, live]), cfg);
    let group = ctx.setup.upstreams.group(0);
    let sent = forward(bare(&ctx, "GET"), group, &Rewrite::default(), &ctx, by).await;
    if own {
        assert_eq!(sent.server, Some(live));
        assert_eq!(sent.result.unwrap().status(), 200);
        up.await.unwrap();
        assert!(!gives(group).contains(&0), "the server is left out");
    } else {
        assert_eq!(sent.server, Some(slow));
        assert_eq!(refused(sent.result), OriginError::Late);
        assert!(!up.is_finished(), "the live server was not asked");
        up.abort();
        assert!(gives(group).contains(&0), "the server is not left out");
    }
}

#[test]
fn a_head_wait_cut_short_by_the_request_time_is_not_the_fault_of_the_server() {
    run(async {
        for own in [true, false] {
            let (mute, seen) = mute().await;
            let mut cfg = config();
            // One failure leaves a server out. The wait for the head lasts 0.3 s or 5 s, and the request time
            // ends after 0.3 s or 30 s.
            cfg.upstream_header = Duration::from_millis(if own { 300 } else { 5000 });
            let by = Instant::now() + Duration::from_millis(if own { 30_000 } else { 300 });
            held_up(mute, cfg, by, own).await;
            assert_eq!(seen.load(Ordering::SeqCst), 1, "own: {own}");
        }
    });
}

#[test]
fn a_connect_cut_short_by_the_request_time_is_not_the_fault_of_the_server() {
    run(async {
        for own in [true, false] {
            let (stalled, _kept) = stalled().await;
            let mut cfg = config();
            cfg.upstream_connect = Duration::from_millis(if own { 300 } else { 5000 });
            let by = Instant::now() + Duration::from_millis(if own { 30_000 } else { 300 });
            held_up(stalled, cfg, by, own).await;
        }
    });
}

#[test]
fn a_request_time_that_is_used_up_before_the_first_try_asks_no_server_and_is_late() {
    run(async {
        let (mute, seen) = mute().await;
        let ctx = ctx_of(&ForwardConfig::of(&[mute]), config());
        let group = ctx.setup.upstreams.group(0);
        let sent = forward(
            bare(&ctx, "GET"),
            group,
            &Rewrite::default(),
            &ctx,
            Instant::now(),
        )
        .await;
        assert_eq!(sent.server, None);
        assert_eq!(refused(sent.result), OriginError::Late);
        sleep(Duration::from_millis(100)).await;
        assert_eq!(seen.load(Ordering::SeqCst), 0);
    });
}

#[test]
fn only_a_refusal_a_reset_or_an_unreachable_server_fails_a_connect_other_errors_are_local() {
    for kind in [
        io::ErrorKind::ConnectionRefused,
        io::ErrorKind::ConnectionReset,
        io::ErrorKind::HostUnreachable,
        io::ErrorKind::NetworkUnreachable,
        io::ErrorKind::TimedOut,
    ] {
        assert_eq!(
            connect_error(&io::Error::from(kind)),
            OriginError::Connect,
            "{kind:?}"
        );
    }
    // ENOMEM, ENFILE, EMFILE, ENOBUFS, EADDRNOTAVAIL, EPERM; and an error that has no number.
    for errno in [12, 23, 24, 105, 99, 1] {
        assert_eq!(
            connect_error(&io::Error::from_raw_os_error(errno)),
            OriginError::Local,
            "{errno}"
        );
    }
    assert_eq!(connect_error(&io::Error::other("x")), OriginError::Local);
    // Such an error and a time that ran out are counted against no server, and are not tried on another.
    for error in [OriginError::Local, OriginError::Late] {
        assert!(!failure_of_server(error), "{error:?}");
        assert!(
            !may_go_on(error, Payload::Held { again: true }),
            "{error:?}"
        );
    }
}

#[test]
fn a_body_that_is_read_from_the_client_as_it_is_sent_goes_on_to_another_server_only_if_nothing_was_sent()
 {
    assert!(may_go_on(OriginError::Connect, Payload::Streamed));
    for error in [OriginError::Send, OriginError::Head, OriginError::Body] {
        assert!(!may_go_on(error, Payload::Streamed), "{error:?}");
    }
    // A body that is held goes on after a failure on its way only if the method does no harm twice.
    for (again, want) in [(true, true), (false, false)] {
        assert_eq!(may_go_on(OriginError::Send, Payload::Held { again }), want);
        assert_eq!(may_go_on(OriginError::Head, Payload::Held { again }), want);
    }
}

/// A GET to a group of two servers: the first is served by `serve`, the other answers 200. Tells what came of it
/// (the status, or why there was none), whether it went on to the second server, and whether the first one is
/// left out of the group afterwards.
async fn first_of_two<T, F, Fut>(
    serve: F,
    cfg: ProxyConfig,
) -> (Result<u16, OriginError>, bool, bool)
where
    F: FnOnce(TcpStream) -> Fut + Send + 'static,
    Fut: Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let (first, _) = upstream(serve).await;
    let (second, _) = upstream(|sock| answering(sock, OK_REPLY.to_vec(), false)).await;
    let ctx = ctx_of(&ForwardConfig::of(&[first, second]), cfg);
    let group = ctx.setup.upstreams.group(0);
    let sent = forward(bare(&ctx, "GET"), group, &Rewrite::default(), &ctx, far()).await;
    let went_on = sent.server == Some(second);
    let result = sent.result.map(|response| response.status().as_u16());
    (result, went_on, !gives(group).contains(&0))
}

#[test]
fn a_head_over_a_limit_is_not_the_fault_of_the_server_and_is_not_tried_on_another() {
    run(async {
        // What the request alone can make an upstream say (a path, an `Origin` or a `Cookie` that it repeats into
        // a `Location` or a `Set-Cookie`): a field longer than hyper takes, more fields than it takes (64), and
        // more bytes up to the final head than the cap.
        let mut long = b"HTTP/1.1 200 OK\r\nX-Long: ".to_vec();
        long.extend_from_slice(&[b'a'; 9000]);
        long.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        let mut many = b"HTTP/1.1 200 OK\r\n".to_vec();
        for i in 0..65 {
            many.extend_from_slice(format!("X-{i}: a\r\n").as_bytes());
        }
        many.extend_from_slice(b"Content-Length: 0\r\n\r\n");
        let mut early = Vec::new();
        for _ in 0..60 {
            early.extend_from_slice(b"HTTP/1.1 102 Processing\r\n\r\n");
        }
        early.extend_from_slice(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let cap = early.len() - 1;
        for (name, reply, cap) in [
            ("long", long, 65536),
            ("many", many, 65536),
            ("early", early, cap),
        ] {
            let mut cfg = config();
            cfg.upstream_head_wire = cap;
            let (result, went_on, left_out) =
                first_of_two(move |sock| answering(sock, reply, false), cfg).await;
            assert_eq!(result, Err(OriginError::Invalid), "{name}");
            assert!(!went_on, "{name}: it was tried on the second server");
            assert!(!left_out, "{name}: the server is left out");
        }
    });
}

#[test]
fn a_connection_reset_in_the_middle_of_a_head_is_the_fault_of_the_server() {
    run(async {
        let (result, went_on, left_out) = first_of_two(
            |sock| async move {
                read_request(&sock).await;
                put(&sock, b"HTTP/1.1 20").await.unwrap();
                // Closing with a reset in place of the end of the stream.
                sock.set_zero_linger().unwrap();
            },
            config(),
        )
        .await;
        assert_eq!(result, Ok(200));
        assert!(went_on, "it was not tried on the second server");
        assert!(left_out, "the server is not left out");
    });
}

// ---- the edits of a route ----

use crate::forward::rewrite::{Headers, Query};

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_string()).collect()
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
        .collect()
}

/// The edits of a route for `/api/` that has every kind.
fn edits() -> Rewrite {
    let query = Query::new(
        strings(&["debug"]),
        vec![],
        pairs(&[("src", "edge")]),
        vec![],
    )
    .unwrap();
    let request = Headers::request(
        strings(&["x-drop"]),
        pairs(&[("x-set", "new")]),
        pairs(&[("x-added", "a")]),
    )
    .unwrap();
    let response = Headers::response(
        strings(&["x-up"]),
        vec![],
        pairs(&[("x-served-by", "edge")]),
    )
    .unwrap();
    Rewrite::new(
        Some("/api/"),
        Some("inner.test:8080"),
        Some("/v2/"),
        query,
        request,
        response,
    )
    .unwrap()
}

#[test]
fn the_forwarded_request_differs_from_the_inspected_one_only_by_the_edits_of_the_route() {
    let peer: IpAddr = "203.0.113.9".parse().unwrap();
    let inspected = fields(&[
        ("Host", "app.test"),
        ("Cookie", "c=1"),
        ("X-Keep", "k"),
        ("X-Drop", "d"),
        ("X-Set", "old"),
    ]);
    let plain = forwarded_fields(inspected, peer, false, false, None, false, ID).unwrap();
    let uri = "/api/x/y?debug=1&keep=%41".parse().unwrap();
    let (edited, uri) = edits().request(plain.clone(), uri).unwrap();
    // `X-Forwarded-Host` is made from the `Host` that the client sent, before the route sets another one.
    assert_eq!(only(&edited, "x-forwarded-host"), [b"app.test"]);
    let mut expected = plain;
    expected.insert(HOST, HeaderValue::from_static("inner.test:8080"));
    expected.remove("x-drop");
    expected.insert("x-set", HeaderValue::from_static("new"));
    expected.append("x-added", HeaderValue::from_static("a"));
    assert_eq!(edited, expected);
    assert_eq!(uri.to_string(), "/v2/x/y?keep=%41&src=edge");
}

#[test]
fn a_route_with_edits_sends_the_edited_request_and_edits_the_head_of_the_response() {
    run(async {
        let (addr, up) = upstream(|sock| async move {
            let seen = read_request(&sock).await;
            let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Up: 1\r\n\r\nok";
            put(&sock, reply).await.unwrap();
            seen
        })
        .await;
        let ctx = ctx(addr, config());
        let mut f = request(&ctx, "GET", &[("Host", "app.test"), ("X-Drop", "d")], b"");
        f.uri = "/api/x?debug=1&keep=1".parse().unwrap();
        let group = ctx.setup.upstreams.group(0);
        let sent = forward(f, group, &edits(), &ctx, far()).await;
        let response = sent.result.unwrap();
        assert_eq!(only(response.headers(), "x-served-by"), [b"edge"]);
        assert!(response.headers().get("x-up").is_none());
        let seen = up.await.unwrap();
        assert_eq!(seen.line, "GET /v2/x?keep=1&src=edge HTTP/1.1");
        assert_eq!(seen.all("host"), ["inner.test:8080"]);
        assert_eq!(seen.all("x-forwarded-host"), ["app.test"]);
        assert_eq!(seen.all("x-added"), ["a"]);
        assert!(seen.all("x-drop").is_empty());
    });
}

#[test]
fn a_request_whose_edits_cannot_be_made_is_not_sent_and_no_server_is_blamed() {
    run(async {
        let (dead, _) = silent().await;
        let ctx = ctx(dead, config());
        let value = pairs(&[("k", &"v".repeat(200))]);
        let query = Query::new(vec![], vec![], vec![], value).unwrap();
        let rewrite = Rewrite::new(
            None,
            None,
            None,
            query,
            Headers::default(),
            Headers::default(),
        )
        .unwrap();
        let mut f = bare(&ctx, "GET");
        f.uri = format!("/{}", "a".repeat(tukuyomi_kernel::limits::URI - 11))
            .parse()
            .unwrap();
        let group = ctx.setup.upstreams.group(0);
        let sent = forward(f, group, &rewrite, &ctx, far()).await;
        assert_eq!(sent.server, None);
        assert_eq!(refused(sent.result), OriginError::Send);
    });
}

#[test]
fn the_body_of_a_send_that_lost_the_rest_fails_and_does_not_end_as_if_it_were_whole() {
    run(async {
        let ctx = ctx_of(
            &ForwardConfig::of(&["127.0.0.1:2".parse().unwrap()]),
            config(),
        );
        let mut lost = Sent::new(hold(&ctx, b"ab"), None, true);
        assert!(lost.frame().await.expect("a frame").is_err());
        assert!(!lost.is_end_stream());
        // A body that is held whole gives its bytes and then its end.
        let mut whole = Sent::new(hold(&ctx, b"ab"), None, false);
        assert_eq!(
            whole.frame().await.unwrap().unwrap().into_data().unwrap(),
            "ab"
        );
        assert!(whole.frame().await.is_none());
    });
}

// ---- the requests that a server has ----

/// The requests that the first server of the first group of `ctx` has.
fn has(ctx: &Ctx, server: usize) -> u64 {
    ctx.setup.upstreams.group(0).server(server).in_use()
}

/// A GET that a server answers with `reply`: the context, the response and the server.
async fn got(reply: &[u8], linger: bool) -> (Ctx, Response<OriginBody>, JoinHandle<bool>) {
    let reply = reply.to_vec();
    let (addr, up) = upstream(move |sock| answering(sock, reply, linger)).await;
    let ctx = ctx(addr, config());
    let response = send(bare(&ctx, "GET"), &ctx, far()).await.unwrap();
    (ctx, response, up)
}

#[test]
fn a_request_is_counted_against_its_server_until_the_body_has_ended_or_is_dropped() {
    run(async {
        // From the choice until the end of the body, not until the body is dropped.
        let (ctx, response, up) =
            got(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false).await;
        let mut body = response.into_body();
        assert_eq!(has(&ctx, 0), 1);
        while let Some(frame) = body.frame().await {
            frame.unwrap();
        }
        assert_eq!(has(&ctx, 0), 0);
        drop(body);
        assert_eq!(has(&ctx, 0), 0);
        up.await.unwrap();

        // An answer without a body is over with its head.
        let (ctx, response, up) = got(b"HTTP/1.1 204 No Content\r\n\r\n", false).await;
        assert_eq!(has(&ctx, 0), 0);
        drop(response);
        up.await.unwrap();

        // A body that is dropped before its end, as when the client goes away or the answer fails after its head.
        let (ctx, response, up) =
            got(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nabc", true).await;
        assert_eq!(has(&ctx, 0), 1);
        drop(response);
        assert_eq!(has(&ctx, 0), 0);
        assert!(up.await.unwrap());
    });
}

#[test]
fn a_try_that_fails_does_not_stay_counted_and_the_server_that_answers_is_counted_once() {
    run(async {
        let dead = nobody().await;
        let ctx = ctx(dead, config());
        assert_eq!(
            refused(send(bare(&ctx, "GET"), &ctx, far()).await),
            OriginError::Connect
        );
        assert_eq!(has(&ctx, 0), 0);

        // The first server refuses the connection and the request goes on to the second.
        let (live, up) = upstream(|sock| answering(sock, OK_REPLY.to_vec(), false)).await;
        let ctx = ctx_of(&ForwardConfig::of(&[nobody().await, live]), config());
        let body = send(bare(&ctx, "GET"), &ctx, far())
            .await
            .unwrap()
            .into_body();
        assert_eq!((has(&ctx, 0), has(&ctx, 1)), (0, 1));
        collect(body).await;
        assert_eq!((has(&ctx, 0), has(&ctx, 1)), (0, 0));
        up.await.unwrap();
    });
}

/// A handshake of a WebSocket that a server answers with 101 and then closes: the group and the switch of the answer,
/// which has the request counted against the server.
async fn switched() -> (Ctx, Switch) {
    let reply =
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    let (addr, _) = upstream(|sock| answering(sock, reply.to_vec(), false)).await;
    let ctx = ctx(addr, config());
    let mut handshake = bare(&ctx, "GET");
    handshake.websocket = Some(Websocket::Upgrade);
    let mut response = send(handshake, &ctx, far()).await.unwrap();
    assert_eq!(response.status(), 101);
    let switch = response.body_mut().take_switch().unwrap();
    // The body of the 101 went with the response and the count stays with the switch.
    drop(response);
    assert_eq!(has(&ctx, 0), 1);
    (ctx, switch)
}

#[test]
fn the_count_of_a_handshake_stays_until_the_tunnel_is_over_is_given_up_or_never_made() {
    use crate::config::Stream;
    use crate::forward::tunnel::{HOLD, Record, Tunnel};

    let tunnel = |ctx: &Ctx, switch: Switch| {
        let stream = Stream {
            idle: Duration::from_secs(5),
            total: Duration::from_secs(10),
            websocket: true,
        };
        let hold = ctx
            .shared
            .budget
            .clone()
            .try_acquire_many_owned(u32::try_from(HOLD).unwrap())
            .unwrap();
        let record = Record {
            log: ctx.shared.log.clone(),
            id: ID.to_string(),
            conn: 1,
            client: "203.0.113.9".parse().unwrap(),
            upstream: None,
            server: None,
        };
        Tunnel::new(switch, stream, hold, record)
    };
    run(async {
        // The switch is dropped and no tunnel is made.
        let (ctx, switch) = switched().await;
        drop(switch);
        assert_eq!(has(&ctx, 0), 0);

        // The tunnel is given up before it runs.
        let (ctx, switch) = switched().await;
        tunnel(&ctx, switch).failed();
        assert_eq!(has(&ctx, 0), 0);

        // The tunnel runs: the count stays while it copies, and goes when both sides have ended.
        let (ctx, switch) = switched().await;
        let tunnel = tunnel(&ctx, switch);
        assert_eq!(has(&ctx, 0), 1);
        let (mut client, far_end) = tokio::io::duplex(1024);
        drop(far_end);
        tunnel.run(&mut client, Bytes::new(), &ctx.setup.cfg).await;
        assert_eq!(has(&ctx, 0), 0);
    });
}

// ---- the cookie of a group with `sticky` ----

/// The `sticky` of a group, with the cookie `sid`.
fn sticky() -> crate::config::Sticky {
    crate::config::Sticky {
        cookie: "sid".to_owned(),
        ttl: Duration::from_secs(3600),
        path: "/".to_owned(),
        domain: None,
        same_site: crate::config::SameSite::Lax,
        http_only: true,
    }
}

/// A server that answers each connection with `reply`.
async fn serving(reply: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            tokio::spawn(answering(sock, reply.to_vec(), false));
        }
    });
    addr
}

/// A GET to the first group of `ctx` with this `Cookie` line, if there is one.
async fn visit(ctx: &Ctx, cookie: Option<&str>) -> Dispatched {
    let mut pairs = vec![("Host", "h.test")];
    pairs.extend(cookie.map(|line| ("Cookie", line)));
    let request = request(ctx, "GET", &pairs, b"");
    let group = ctx.setup.upstreams.group(0);
    forward(request, group, &Rewrite::default(), ctx, far()).await
}

/// The `Set-Cookie` lines of a response head.
fn set_cookies(headers: &HeaderMap) -> Vec<&str> {
    headers
        .get_all("set-cookie")
        .iter()
        .map(|line| line.to_str().unwrap())
        .collect()
}

/// The `Cookie` line that answers the `Set-Cookie` that sets `sid` in a response head.
fn cookie_line(headers: &HeaderMap) -> String {
    let line = set_cookies(headers)
        .into_iter()
        .find(|line| line.starts_with("sid="))
        .expect("a cookie is set");
    line.split(';').next().unwrap().to_owned()
}

/// The server that the first try of a request with this `Cookie` line goes to in the first group of `ctx`, if the
/// cookie fits. A group that has not chosen yet begins with server 0, so a cookie that names server 1 is told from
/// a request that has no cookie.
fn goes_to(ctx: &Ctx, line: &str) -> Option<usize> {
    let mut sent = HeaderMap::new();
    sent.insert("cookie", HeaderValue::from_str(line).unwrap());
    let group = ctx.setup.upstreams.group(0);
    let pinned = group.pinned(&sent)?;
    group.pick(Tried::default(), Instant::now(), None, Some(&pinned))
}

#[test]
fn the_answer_of_a_sticky_group_names_the_server_that_answered_and_sets_the_cookie_only_when_it_is_due()
 {
    const REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=evil; Path=/\r\nset-cookie: other=1\r\nSet-Cookie:  sid =evil2\r\nContent-Length: 2\r\n\r\nok";
    run(async {
        let dead = nobody().await;
        let live = serving(REPLY).await;
        let mut settings = ForwardConfig::of(&[dead, live]);
        settings.groups[0].sticky = Some(sticky());
        let ctx = ctx_of(&settings, config());
        // A group of the same servers that has not met a failure: the cookie names the same server there, and its
        // servers can both be chosen.
        let fresh = ctx_of(&settings, config());

        // The first server refuses the connection and the second answers: the cookie names the second. The cookies
        // of the upstream with that name are gone, the others stay, and the cookie of the group comes last.
        let first = visit(&ctx, None).await;
        assert_eq!(first.server, Some(live));
        let headers = first.result.unwrap().headers().clone();
        let pair = cookie_line(&headers);
        assert_eq!(goes_to(&fresh, &pair), Some(1));
        let all = set_cookies(&headers);
        assert_eq!(all.len(), 2, "{all:?}");
        assert_eq!(all[0], "other=1");
        assert!(all[1].ends_with("; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax"));

        // The cookie fits and has its time: nothing is set, and the cookies of the upstream with the name are gone.
        let second = visit(&ctx, Some(&pair)).await;
        assert_eq!(second.server, Some(live));
        assert_eq!(set_cookies(second.result.unwrap().headers()), ["other=1"]);

        // The cookie names the server that is left out now: the answer names the server that answers.
        let mut asked = HeaderMap::new();
        ctx.setup
            .upstreams
            .group(0)
            .stick(&mut asked, 0, None, false);
        let third = visit(&ctx, Some(&cookie_line(&asked))).await;
        assert_eq!(third.server, Some(live));
        let headers = third.result.unwrap().headers().clone();
        assert_eq!(goes_to(&fresh, &cookie_line(&headers)), Some(1));
        assert_eq!(set_cookies(&headers).len(), 2);
    });
}

#[test]
fn the_cookie_is_set_on_the_answer_to_a_head_request_a_304_and_the_101_of_a_handshake_and_is_secure_with_tls()
 {
    const HEAD: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
    const NOT_MODIFIED: &[u8] = b"HTTP/1.1 304 Not Modified\r\n\r\n";
    const SWITCH: &[u8] =
        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    run(async {
        for (method, reply, status, websocket) in [
            ("HEAD", HEAD, 200, false),
            ("GET", NOT_MODIFIED, 304, false),
            ("GET", SWITCH, 101, true),
        ] {
            let live = serving(reply).await;
            let mut settings = ForwardConfig::of(&[live]);
            settings.groups[0].sticky = Some(sticky());
            let ctx = ctx_of(&settings, config());
            for https in [false, true] {
                let mut request = bare(&ctx, method);
                request.websocket = websocket.then_some(Websocket::Upgrade);
                request.https = https;
                let group = ctx.setup.upstreams.group(0);
                let sent = forward(request, group, &Rewrite::default(), &ctx, far()).await;
                let response = sent.result.unwrap();
                assert_eq!(response.status(), status, "{method} {status}");
                let all = set_cookies(response.headers());
                assert_eq!(all.len(), 1, "{status} {all:?}");
                assert!(all[0].starts_with("sid=v1."), "{status} {all:?}");
                assert_eq!(all[0].ends_with("; Secure"), https, "{status} {all:?}");
            }
        }
    });
}
