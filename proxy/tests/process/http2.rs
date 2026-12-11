//! HTTP/2 on a listener that ends TLS, in a real process.
//!
//! The certificates are made like those of `tls`. The client is the HTTP/2 client of hyper on a TLS connection that
//! offers `h2`, in a runtime of the test's own. It opens a WebSocket with an extended CONNECT, as a browser does on a
//! connection that it has to the host already.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use h2::{Ping, Reason};
use http::Request;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http2::{self, SendRequest};
use hyper::ext::Protocol;
use hyper::upgrade::Upgraded;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::runtime::{Builder, Runtime};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use crate::support::*;
use crate::tls::Pki;

/// Adds to the configuration in `root` a listener at `port` that ends TLS with the certificate `files` for `a.example`
/// and its subdomains, and speaks HTTP/2.
pub(crate) fn add_listener(root: &Path, port: u16, files: &(PathBuf, PathBuf)) {
    let (cert, key) = files;
    let path = root.join("config.json");
    let mut config: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    let listeners = config["proxy"]["listeners"].as_array_mut().unwrap();
    listeners.push(json!({
        "address": format!("127.0.0.1:{port}"),
        "tls": {
            "min_version": "1.2",
            "certificates": [{
                "cert_file": cert,
                "key_file": key,
                "hosts": ["a.example", "*.a.example"],
            }],
            "http2": {
                "max_streams": 128,
                "stream_window": 65535,
                "connection_window": 262_144,
                "max_header_list": 32768,
                "send_buffer": 16384,
            },
        },
    }));
    fs::write(&path, config.to_string()).unwrap();
}

/// The TLS connection of a client that offers `h2` to the listener at `port`.
async fn tls_stream(pki: &Pki, port: u16) -> TlsStream<TcpStream> {
    let mut config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(pki.roots())
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let name = ServerName::try_from("www.a.example".to_owned()).unwrap();
    let tls = TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .expect("the handshake");
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    tls
}

/// One connection of an HTTP/2 client, with the runtime that drives it.
pub(crate) struct Client {
    pub(crate) runtime: Runtime,
    pub(crate) send: SendRequest<Full<Bytes>>,
}

impl Client {
    pub(crate) fn connect(pki: &Pki, port: u16) -> Client {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let send = runtime.block_on(async {
            let tls = tls_stream(pki, port).await;
            let (send, conn) = http2::handshake(TokioExecutor::new(), TokioIo::new(tls))
                .await
                .expect("the HTTP/2 handshake");
            tokio::spawn(async move {
                let _ = conn.await;
            });
            send
        });
        Client { runtime, send }
    }

    /// The status and the body of the response to `request`.
    fn fetch(&mut self, request: Request<Full<Bytes>>) -> (u16, Vec<u8>) {
        let send = &mut self.send;
        self.runtime.block_on(async {
            send.ready().await.expect("the connection takes a request");
            let response = send.send_request(request).await.expect("a response");
            let status = response.status().as_u16();
            let body = response.into_body().collect().await.expect("the body");
            (status, body.to_bytes().to_vec())
        })
    }

    /// The status and the fields of the response to a GET of `path`.
    pub(crate) fn get_fields(&mut self, path: &str) -> (u16, http::HeaderMap) {
        let request = Request::get(format!("https://www.a.example{path}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        let send = &mut self.send;
        self.runtime.block_on(async {
            send.ready().await.expect("the connection takes a request");
            let response = send.send_request(request).await.expect("a response");
            let (parts, body) = response.into_parts();
            body.collect().await.expect("the body");
            (parts.status.as_u16(), parts.headers)
        })
    }

    /// Sends an extended CONNECT for a WebSocket at `path`: the status and the fields of the response, and, if the
    /// status is a 2xx, the client's side of the tunnel.
    fn open_websocket(&mut self, path: &str) -> (u16, http::HeaderMap, Option<TokioIo<Upgraded>>) {
        self.open_extended(path, "websocket")
    }

    /// The same for an extended CONNECT of the protocol `protocol`.
    fn open_extended(
        &mut self,
        path: &str,
        protocol: &'static str,
    ) -> (u16, http::HeaderMap, Option<TokioIo<Upgraded>>) {
        let request = Request::connect(format!("https://www.a.example{path}"))
            .extension(Protocol::from_static(protocol))
            .header("sec-websocket-version", "13")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let send = &mut self.send;
        self.runtime.block_on(async {
            send.ready().await.expect("the connection takes a request");
            let response = send.send_request(request).await.expect("a response");
            let (status, fields) = (response.status().as_u16(), response.headers().clone());
            let tunnel = if response.status().is_success() {
                let upgraded = hyper::upgrade::on(response).await;
                Some(TokioIo::new(
                    upgraded.expect("the client's side of the tunnel"),
                ))
            } else {
                None
            };
            (status, fields, tunnel)
        })
    }

    /// Writes `bytes` to the tunnel and reads as many bytes back.
    fn echo(&mut self, tunnel: &mut TokioIo<Upgraded>, bytes: &[u8]) -> Vec<u8> {
        self.runtime.block_on(async {
            tunnel
                .write_all(bytes)
                .await
                .expect("a write to the tunnel");
            let mut back = vec![0u8; bytes.len()];
            timeout(30 * SEC, tunnel.read_exact(&mut back))
                .await
                .expect("an echo came")
                .expect("a read from the tunnel");
            back
        })
    }

    /// Ends the client's side of the tunnel, which the proxy takes as the end of the stream.
    fn end(&mut self, tunnel: &mut TokioIo<Upgraded>) {
        self.runtime
            .block_on(tunnel.shutdown())
            .expect("the end of the tunnel");
    }

    fn get(&mut self, path: &str) -> (u16, Vec<u8>) {
        let request = Request::get(format!("https://www.a.example{path}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        self.fetch(request)
    }

    fn post_form(&mut self, path: &str, body: &[u8]) -> (u16, Vec<u8>) {
        let request = Request::post(format!("https://www.a.example{path}"))
            .header("content-type", URLENCODED)
            .body(Full::new(Bytes::copy_from_slice(body)))
            .unwrap();
        self.fetch(request)
    }
}

#[test]
#[ignore = "needs a built inspector"]
fn a_request_over_h2_is_inspected_and_reaches_the_upstream_as_http_1_1() {
    let mut pki = Pki::new("h2_forward");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let port = free_port();
    let knobs = Knobs {
        keepalive_timeout_ms: 5_000,
        ..Knobs::quick()
    };
    let proxy = Proxy::start_with("h2_forward", knobs, |root| add_listener(root, port, &files));
    let mut client = Client::connect(&pki, port);

    // A request that nothing blocks goes to the upstream, as a request of HTTP/1.1 with its target alone.
    let (status, body) = client.get("/ok?q=1");
    assert_eq!((status, body.as_slice()), (200, UPSTREAM_BODY.as_bytes()));
    let requests = proxy.upstream.requests();
    assert_eq!(requests.len(), 1);
    let seen = Message::parse(&requests[0]);
    assert_eq!(seen.start, "GET /ok?q=1 HTTP/1.1");
    assert_eq!(seen.values("host"), ["www.a.example"]);
    assert_eq!(seen.values("x-forwarded-proto"), ["https"]);

    // The rules see a request over h2 as any other: the one on the target, and the one on the body.
    assert_eq!(client.get("/block-probe").0, 403);
    assert_eq!(client.post_form("/p", b"probe=block").0, 403);

    // A body of half a MiB crosses the windows of the connection and reaches the upstream whole.
    let big = padded_form("fine", 512 * 1024);
    assert_eq!(client.post_form("/ok", &big).0, 200);
    let requests = proxy.upstream.requests();
    assert_eq!(requests.len(), 2);
    let seen = Message::parse(&requests[1]);
    let length = big.len().to_string();
    assert_eq!(seen.values("content-length"), [length.as_str()]);
    assert!(seen.body == big);

    drop(client);
    proxy.records.conns("the forwarded records", 2, |l| {
        is_answer(l, "forwarded", 200, "forwarded") && no(l, "rule")
    });
    proxy
        .records
        .conn("the block by the target", |l| blocked_by(l, 9201));
    proxy
        .records
        .conn("the block by the body", |l| blocked_by(l, 9202));
    proxy.finish(2);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_long_upload_over_h2_is_inspected_cut_and_streams_to_the_upstream_whole() {
    let mut pki = Pki::new("h2_upload");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let port = free_port();
    let knobs = Knobs {
        keepalive_timeout_ms: 5_000,
        ..Knobs::long_bodies()
    };
    let proxy = Proxy::start_with("h2_upload", knobs, |root| add_listener(root, port, &files));
    let mut client = Client::connect(&pki, port);
    // The attack is in the inspected bytes: 403.
    assert_eq!(
        client.post_form("/up", &padded_form("block", 100_000)).0,
        403
    );
    // 6 MiB cross the windows of the connection and reach the upstream whole, with the length the client gave.
    let big = padded_form("fine", 6 << 20);
    assert_eq!(client.post_form("/up", &big).0, 200);
    let requests = proxy.upstream.requests();
    assert_eq!(requests.len(), 1);
    let seen = Message::parse(&requests[0]);
    let length = big.len().to_string();
    assert_eq!(seen.values("content-length"), [length.as_str()]);
    assert!(seen.body == big);
    drop(client);
    proxy.records.conn("the cut record", |l| {
        is_answer(l, "forwarded", 200, "forwarded")
            && l["body"] == big.len()
            && l["inspected"] == 16384
    });
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_client_that_resets_its_stream_in_the_body_is_recorded_as_gone_and_gets_no_400() {
    let mut pki = Pki::new("h2_reset");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let port = free_port();
    // The connection stays open after the stream that is reset, for the request that follows it.
    let knobs = Knobs {
        keepalive_timeout_ms: 5_000,
        ..Knobs::quick()
    };
    let proxy = Proxy::start_with("h2_reset", knobs, |root| add_listener(root, port, &files));
    let runtime = Builder::new_current_thread().enable_all().build().unwrap();
    runtime.block_on(async {
        let (mut send, mut conn) = h2::client::handshake(tls_stream(&pki, port).await)
            .await
            .expect("the HTTP/2 handshake");
        let mut pings = conn.ping_pong().expect("the ping handle");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        // A form with no length whose body is not over: the proxy reads it whole before it inspects it.
        let post = Request::post("https://www.a.example/p")
            .header("content-type", URLENCODED)
            .body(())
            .unwrap();
        send = send.ready().await.expect("the connection takes a request");
        let (_, mut body) = send.send_request(post, false).expect("the stream");
        body.send_data(Bytes::from_static(b"probe=ok"), false)
            .expect("the first bytes of the body");
        // The pong comes after the proxy has read the head and the bytes of the stream, so the reset is after them.
        pings.ping(Ping::opaque()).await.expect("a pong");
        body.send_reset(Reason::CANCEL);
        // The connection goes on: a request after the reset is answered.
        let get = Request::get("https://www.a.example/ok").body(()).unwrap();
        send = send.ready().await.expect("the connection takes a request");
        let (response, _) = send.send_request(get, true).expect("the stream");
        let response = timeout(30 * SEC, response)
            .await
            .expect("an answer came")
            .expect("a response");
        assert_eq!(response.status(), 200);
    });
    drop(runtime);

    // The client is gone: the stream ends with no answer, as a client of HTTP/1.1 that closes in its body does.
    let line = proxy
        .records
        .conn("the record of the reset stream", |l| l["method"] == "POST");
    assert!(
        shows(&line, "closed", 0, "peer closed during the body"),
        "{line}"
    );
    // Only the second request reached the upstream.
    proxy.finish(1);
}

/// Sets `lingering_timeout_ms` of the configuration in `root`.
fn set_lingering(root: &Path, ms: u64) {
    let path = root.join("config.json");
    let mut config: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    config["proxy"]["lingering_timeout_ms"] = json!(ms);
    fs::write(&path, config.to_string()).unwrap();
}

#[test]
#[ignore = "needs a built inspector"]
fn an_extended_connect_opens_a_websocket_and_its_tunnel_goes_on_past_the_idle_times_of_the_connection()
 {
    let mut pki = Pki::new("h2_websocket");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let port = free_port();
    // With no other stream open, the connection would be wound down after 300 ms and dropped 300 ms later.
    let knobs = Knobs {
        forward: crate::websocket::open_route,
        keepalive_timeout_ms: 300,
        ..Knobs::quick()
    };
    let proxy = Proxy::start_with("h2_websocket", knobs, |root| {
        add_listener(root, port, &files);
        set_lingering(root, 300);
    });
    let mut client = Client::connect(&pki, port);
    let (status, fields, tunnel) = client.open_websocket("/chat");
    assert_eq!(status, 200);
    for name in [
        "connection",
        "upgrade",
        "sec-websocket-accept",
        "content-length",
    ] {
        assert!(fields.get(name).is_none(), "{name}");
    }
    let mut tunnel = tunnel.expect("a tunnel");

    // A round trip every 100 ms for 1.5 s, which is two and a half times what the connection waits for a stream.
    let began = Instant::now();
    let mut bytes = 0u64;
    while began.elapsed() < Duration::from_millis(1_500) {
        assert_eq!(client.echo(&mut tunnel, b"tick"), b"tick");
        bytes += 4;
        std::thread::sleep(100 * MS);
    }

    // The client ends its side, the upstream ends its own, and the proxy writes one line for the tunnel.
    client.end(&mut tunnel);
    proxy.records.conn("the record of the tunnel", |l| {
        l["type"] == "tunnel"
            && l["end"] == "closed"
            && l["upstream"] == "main"
            && l["to_upstream"] == bytes
            && l["from_upstream"] == bytes
    });
    // The record of the request is what the client was given, for the GET that the handshake was sent as.
    proxy.records.conn("the record of the request", |l| {
        is_answer(l, "forwarded", 200, "forwarded") && l["method"] == "GET" && l["proto"] == "h2"
    });
    drop(tunnel);
    drop(client);

    // The upstream was sent a handshake of HTTP/1.1 with a key of the proxy's own.
    let requests = proxy.upstream.requests();
    assert_eq!(requests.len(), 1);
    let seen = Message::parse(&requests[0]);
    assert_eq!(seen.start, "GET /chat HTTP/1.1");
    assert_eq!(seen.values("connection"), ["upgrade"]);
    assert_eq!(seen.values("upgrade"), ["websocket"]);
    assert_eq!(seen.values("sec-websocket-version"), ["13"]);
    assert_eq!(
        seen.values("sec-websocket-key").first().map(|k| k.len()),
        Some(24)
    );
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn an_extended_connect_is_400_on_a_route_that_has_no_websocket_and_502_when_the_accept_is_not_that_of_its_key()
 {
    let mut pki = Pki::new("h2_websocket_refused");
    let files = pki.issue("a", &["a.example", "*.a.example"]);

    // The default route has no `stream`: no tunnel, and the upstream is not asked.
    let port = free_port();
    let proxy = Proxy::start_with("h2_websocket_off", Knobs::quick(), |root| {
        add_listener(root, port, &files);
    });
    let mut client = Client::connect(&pki, port);
    let (status, _, tunnel) = client.open_websocket("/chat");
    assert_eq!((status, tunnel.is_none()), (400, true));
    drop(client);
    assert_eq!(proxy.upstream.connections(), 0);
    proxy.finish(0);

    // A route that lets a WebSocket through, and an upstream that answers with another accept.
    let port = free_port();
    let knobs = Knobs {
        forward: crate::websocket::open_route,
        ..Knobs::quick()
    };
    let proxy = Proxy::start_with("h2_websocket_accept", knobs, |root| {
        add_listener(root, port, &files);
    });
    proxy.upstream.answer_wrong_accept();
    let mut client = Client::connect(&pki, port);
    let (status, _, tunnel) = client.open_websocket("/chat");
    assert_eq!((status, tunnel.is_none()), (502, true));
    drop(client);
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn an_extended_connect_of_a_protocol_that_is_not_websocket_is_501_and_the_upstream_is_not_asked() {
    let mut pki = Pki::new("h2_websocket_other");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let port = free_port();
    let knobs = Knobs {
        forward: crate::websocket::open_route,
        ..Knobs::quick()
    };
    let proxy = Proxy::start_with("h2_websocket_other", knobs, |root| {
        add_listener(root, port, &files);
    });
    let mut client = Client::connect(&pki, port);
    let (status, _, tunnel) = client.open_extended("/chat", "other");
    assert_eq!((status, tunnel.is_none()), (501, true));
    drop(client);
    proxy.records.conn("the 501", |l| {
        is_answer(l, "rejected", 501, "protocol not supported")
    });
    assert_eq!(proxy.upstream.connections(), 0);
    proxy.finish(0);
}
