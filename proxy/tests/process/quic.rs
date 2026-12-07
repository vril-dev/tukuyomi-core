//! QUIC on a listener that ends TLS and has `http3`, in a real process.
//!
//! The certificates are made like those of `tls`. The client is quinn's, in a runtime of the test's own, and it offers
//! `h3`. The proxy takes the handshake and holds the connection: no request is read yet, so the tests look at the
//! handshake, the permits that bound it, the Retry, the refusal, the readings of the configuration file and the stop.
//! The counters are read from the status listener, which every proxy of these tests has.

use std::io;
use std::io::IoSliceMut;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use quinn::crypto::rustls::{HandshakeData, QuicClientConfig};
use quinn::udp::{RecvMeta, Transmit};
use quinn::{
    AsyncUdpSocket, ClientConfig as QuicConfig, Connecting, Connection, ConnectionError, Endpoint,
    EndpointConfig, Runtime as QuinnRuntime, TokioRuntime, UdpPoller,
};
use rustls::ClientConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::version;
use serde_json::{Value, json};
use tokio::runtime::{Builder, Runtime};
use tokio::time::{sleep, timeout};

use crate::reload::rewrite;
use crate::support::*;
use crate::tls::Pki;

/// The name that the certificate of these tests covers.
pub(crate) const NAME: &str = "www.a.example";

/// The `http3` object of a listener: the values of a small listener, and `unvalidated` handshakes of senders that are
/// not verified at most. Its `Alt-Svc` field has the age 60 s.
pub(crate) fn http3(unvalidated: u16) -> Value {
    json!({
        "max_streams": 128,
        "stream_window": 65535,
        "connection_window": 262_144,
        "max_header_list": 32768,
        "send_buffer": 16384,
        "idle_timeout_ms": 5000,
        "max_unvalidated_handshakes": unvalidated,
        "alt_svc_max_age_ms": 60_000,
    })
}

/// Adds to the configuration in `root` a listener at `port` (TCP and UDP) that ends TLS with the certificate `files`
/// for `a.example` and its subdomains, with `http3`, and the status listener at `status`.
pub(crate) fn add_listener(
    root: &Path,
    port: u16,
    files: &(PathBuf, PathBuf),
    unvalidated: u16,
    status: u16,
) {
    let (cert, key) = files;
    rewrite(root, |config| {
        config["proxy"]["listeners"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "address": format!("127.0.0.1:{port}"),
                "tls": {
                    "min_version": "1.3",
                    "certificates": [{
                        "cert_file": cert,
                        "key_file": key,
                        "hosts": ["a.example", "*.a.example"],
                    }],
                    "http3": http3(unvalidated),
                },
            }));
        config["status"] = json!({ "listen": format!("127.0.0.1:{status}") });
    });
}

/// Gives the listener at `port` `http3` if `on` is true, takes it away if not, and has the proxy read the file again.
pub(crate) fn http3_on(proxy: &Proxy, port: u16, on: bool) {
    let address = format!("127.0.0.1:{port}");
    rewrite(proxy.root(), |config| {
        for listener in config["proxy"]["listeners"].as_array_mut().unwrap() {
            if listener["address"] == address.as_str() {
                let tls = listener["tls"].as_object_mut().unwrap();
                if on {
                    tls.insert("http3".to_owned(), http3(8));
                } else {
                    tls.remove("http3");
                }
            }
        }
    });
    proxy.signal("HUP");
}

/// A number of the page of `/metrics` of the status listener at `status`: the sample that begins with `name` (with its
/// labels, if it has any).
pub(crate) fn metric(status: u16, name: &str) -> u64 {
    let page = exchange(status, &get("/metrics")).message();
    let page = String::from_utf8_lossy(&page.body).into_owned();
    page.lines()
        .find_map(|line| line.strip_prefix(&format!("{name} ")))
        .unwrap_or_else(|| panic!("no {name} in the page"))
        .parse()
        .expect("a number")
}

/// Waits until the number `name` of the page is `want`.
fn wait_metric(status: u16, name: &str, want: u64) {
    let deadline = Instant::now() + 10 * SEC;
    while metric(status, name) != want {
        assert!(Instant::now() < deadline, "{name} is not {want}");
        std::thread::sleep(20 * MS);
    }
}

/// A client of QUIC with the runtime that drives it, which trusts the authority of `pki`.
pub(crate) struct Quic {
    endpoint: Endpoint,
    config: QuicConfig,
    /// The last field: the tasks of the client end with it.
    pub(crate) runtime: Runtime,
}

impl Quic {
    pub(crate) fn new(pki: &Pki) -> Quic {
        Quic::trusting(pki.roots())
    }

    /// The same, for a client that trusts `roots`.
    pub(crate) fn trusting(roots: rustls::RootCertStore) -> Quic {
        let runtime = Builder::new_current_thread().enable_all().build().unwrap();
        let mut tls = ClientConfig::builder_with_provider(Arc::new(default_provider()))
            .with_protocol_versions(&[&version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let config = QuicConfig::new(Arc::new(QuicClientConfig::try_from(tls).unwrap()));
        let endpoint = runtime
            .block_on(async { Endpoint::client("127.0.0.1:0".parse().unwrap()) })
            .expect("a UDP socket of the client");
        Quic {
            endpoint,
            config,
            runtime,
        }
    }

    /// The connection to `port` for the server name `name`, or why there is none.
    pub(crate) fn connect(
        &self,
        port: u16,
        name: &str,
        within: Duration,
    ) -> Result<Connection, String> {
        self.runtime.block_on(async {
            let address = SocketAddr::from(([127, 0, 0, 1], port));
            let connecting = self
                .endpoint
                .connect_with(self.config.clone(), address, name)
                .map_err(|e| e.to_string())?;
            match timeout(within, connecting).await {
                Ok(Ok(connection)) => Ok(connection),
                Ok(Err(e)) => Err(e.to_string()),
                Err(_) => Err("the handshake did not end in time".to_owned()),
            }
        })
    }

    /// How `connection` ends, for at most `within`.
    fn ended(&self, connection: &Connection, within: Duration) -> ConnectionError {
        self.runtime
            .block_on(async { timeout(within, connection.closed()).await })
            .expect("the connection ends in time")
    }

    /// Closes `connection` from the client and lets the close go out.
    pub(crate) fn close(&self, connection: Connection) {
        self.runtime.block_on(async {
            connection.close(0u32.into(), b"");
            timeout(2 * SEC, self.endpoint.wait_idle()).await.ok();
        });
    }

    /// The runtime of the client runs for `time`, for what it sends and gets to happen.
    fn wait(&self, time: Duration) {
        self.runtime.block_on(async { sleep(time).await });
    }
}

/// The protocol that the handshake of `connection` chose.
fn protocol(connection: &Connection) -> Option<Vec<u8>> {
    connection
        .handshake_data()
        .and_then(|data| data.downcast::<HandshakeData>().ok())
        .and_then(|data| data.protocol)
}

/// A socket that sends and never receives: a client on it starts a handshake that it does not go on with.
#[derive(Debug)]
struct Deaf(Arc<dyn AsyncUdpSocket>);

impl AsyncUdpSocket for Deaf {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.0.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        self.0.try_send(transmit)
    }

    fn poll_recv(
        &self,
        _cx: &mut Context,
        _bufs: &mut [IoSliceMut<'_>],
        _meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

/// A handshake that starts and does not go on: `deaf` sends, and never reads what it is sent. The endpoint and the
/// attempt are returned, to be kept for as long as the handshake is to stay under way.
fn stuck(deaf: &Quic, port: u16) -> (Endpoint, Option<Connecting>) {
    let endpoint = deaf.runtime.block_on(async {
        let inner = TokioRuntime
            .wrap_udp_socket(UdpSocket::bind("127.0.0.1:0").unwrap())
            .unwrap();
        Endpoint::new_with_abstract_socket(
            EndpointConfig::default(),
            None,
            Arc::new(Deaf(inner)),
            Arc::new(TokioRuntime),
        )
        .unwrap()
    });
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    let attempt = deaf.runtime.block_on(async {
        Some(
            endpoint
                .connect_with(deaf.config.clone(), address, NAME)
                .expect("the attempt starts"),
        )
    });
    (endpoint, attempt)
}

/// Runs the client `quic` until the proxy counts `want` connections open: what a client sends reaches the proxy only
/// while its runtime runs.
fn wait_open(quic: &Quic, status: u16, want: u64) {
    let deadline = Instant::now() + 10 * SEC;
    while metric(status, "tukuyomi_connections_open") != want {
        assert!(Instant::now() < deadline, "{want} connections are not open");
        quic.wait(20 * MS);
    }
}

/// `knobs` for a client of QUIC that sends more than one request on a connection: a connection that waits for its next
/// request is closed after `keepalive_timeout_ms`, and with 0 it is wound down when its first request is taken (the
/// tests of TCP that read until the proxy closes need that).
pub(crate) fn lasting(knobs: Knobs) -> Knobs {
    Knobs {
        keepalive_timeout_ms: if knobs.keepalive_timeout_ms == 0 {
            60_000
        } else {
            knobs.keepalive_timeout_ms
        },
        ..knobs
    }
}

/// The records and the page of a proxy with a listener of QUIC at the port that is returned, and the port of its
/// status listener.
pub(crate) fn start(
    test: &str,
    knobs: Knobs,
    pki: &mut Pki,
    unvalidated: u16,
) -> (Proxy, u16, u16) {
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let (port, status) = (free_port(), free_port());
    let proxy = Proxy::start_with(test, lasting(knobs), |root| {
        add_listener(root, port, &files, unvalidated, status);
    });
    (proxy, port, status)
}

#[test]
#[ignore = "needs a built inspector"]
fn a_client_takes_the_handshake_with_h3_and_its_close_has_one_record() {
    let mut pki = Pki::new("quic_handshake");
    let (proxy, port, status) = start("quic_handshake", Knobs::quick(), &mut pki, 8);
    let quic = Quic::new(&pki);
    let connection = quic
        .connect(port, NAME, 10 * SEC)
        .expect("the handshake ends");
    assert_eq!(protocol(&connection), Some(b"h3".to_vec()));
    assert_eq!(metric(status, "tukuyomi_connections_open"), 1);
    quic.close(connection);
    let records = proxy.records.conns("the close of the client", 1, |l| {
        l["type"] == "connection" && l["reason"] == "quic closed by the client"
    });
    assert_eq!(records[0]["class"], "closed");
    // The sender was not verified, and the handshakes of such senders had room: no Retry, no refusal, no failure.
    for name in [
        "tukuyomi_quic_retries_total",
        "tukuyomi_quic_refusals_total",
        "tukuyomi_quic_handshake_failures_total",
    ] {
        assert_eq!(metric(status, name), 0, "{name}");
    }
    assert_eq!(metric(status, "tukuyomi_connections_accepted_total"), 1);
    // A name that no certificate has fails in the step that accepts the attempt. The sender was not verified, so the
    // failure is counted and no record is written for it.
    let quic = Quic::new(&pki);
    assert!(quic.connect(port, "other.example", 10 * SEC).is_err());
    wait_metric(status, "tukuyomi_quic_handshake_failures_total", 1);
    assert!(
        !proxy
            .records
            .all()
            .iter()
            .any(|r| r["reason"] == "quic handshake failed")
    );
    proxy.finish(0);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_name_that_no_certificate_has_fails_the_handshake_and_is_counted_and_recorded() {
    let mut pki = Pki::new("quic_name");
    // No room for senders that are not verified: the first attempt is sent a Retry, and the failure of the one that
    // comes back is recorded (the failure of an attempt of a sender that is not verified is only counted).
    let (proxy, port, status) = start("quic_name", Knobs::quick(), &mut pki, 0);
    let quic = Quic::new(&pki);
    assert!(quic.connect(port, "other.example", 10 * SEC).is_err());
    proxy.records.conns("the failed handshake", 1, |l| {
        l["type"] == "connection" && l["reason"] == "quic handshake failed"
    });
    assert_eq!(metric(status, "tukuyomi_quic_handshake_failures_total"), 1);
    // The listener takes the next client as before.
    let connection = quic.connect(port, NAME, 10 * SEC).expect("the handshake");
    quic.close(connection);
    proxy.finish(0);
}

#[test]
#[ignore = "needs a built inspector"]
fn with_no_room_for_unverified_senders_a_client_is_sent_a_retry_and_the_handshake_ends() {
    let mut pki = Pki::new("quic_retry");
    let (proxy, port, status) = start("quic_retry", Knobs::quick(), &mut pki, 0);
    let quic = Quic::new(&pki);
    let connection = quic.connect(port, NAME, 10 * SEC).expect("the handshake");
    assert_eq!(protocol(&connection), Some(b"h3".to_vec()));
    assert_eq!(metric(status, "tukuyomi_quic_retries_total"), 1);
    assert_eq!(metric(status, "tukuyomi_quic_refusals_total"), 0);
    // A Retry is a number and no record: nothing was written for the packet that was answered with it.
    quic.close(connection);
    proxy
        .records
        .conns("the close of the client", 1, |l| l["type"] == "connection");
    assert_eq!(
        proxy
            .records
            .all()
            .iter()
            .filter(|r| r["type"] == "connection")
            .count(),
        1
    );
    proxy.finish(0);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_handshake_that_does_not_end_holds_the_one_permit_and_the_next_client_is_sent_a_retry() {
    let mut pki = Pki::new("quic_permit");
    let knobs = Knobs {
        head_read_ms: 3_000,
        ..Knobs::quick()
    };
    let (proxy, port, status) = start("quic_permit", knobs, &mut pki, 1);
    let quic = Quic::new(&pki);
    // A client that never reads what it is sent: its handshake starts and does not end.
    let deaf = Quic::new(&pki);
    let (_endpoint, _attempt) = stuck(&deaf, port);
    wait_open(&deaf, status, 1);
    // The permit is taken: the next client is sent a Retry, comes back with its token, and the handshake ends.
    let connection = quic.connect(port, NAME, 10 * SEC).expect("the handshake");
    assert_eq!(metric(status, "tukuyomi_quic_retries_total"), 1);
    quic.close(connection);
    // The handshake that does not end ends at the time of the first head, with a record and a count, and its
    // permit goes back.
    proxy
        .records
        .conns("the handshake that did not end", 1, |l| {
            l["type"] == "connection" && l["reason"] == "quic handshake not finished in time"
        });
    assert_eq!(metric(status, "tukuyomi_quic_handshake_failures_total"), 1);
    let again = quic.connect(port, NAME, 10 * SEC).expect("the handshake");
    assert_eq!(metric(status, "tukuyomi_quic_retries_total"), 1);
    quic.close(again);
    proxy.finish(0);
}

#[test]
#[ignore = "needs a built inspector"]
fn with_every_permit_of_the_connections_taken_a_quic_client_is_refused_and_nothing_is_drained() {
    let mut pki = Pki::new("quic_refused");
    let knobs = Knobs {
        max_conns: 3,
        ..Knobs::quick()
    };
    let (proxy, port, status) = start("quic_refused", knobs, &mut pki, 0);
    // Connections of TCP that say nothing: they hold their permits until the time of the first head.
    let held: Vec<TcpStream> = (0..3).map(|_| connect(port)).collect();
    let deadline = Instant::now() + 10 * SEC;
    while metric(status, "tukuyomi_connections_open") < 3 {
        assert!(Instant::now() < deadline, "the permits are not all taken");
        std::thread::sleep(20 * MS);
    }
    let waits = metric(status, "tukuyomi_connection_permit_waits_total");
    let quic = Quic::new(&pki);
    let refused = quic.connect(port, NAME, 5 * SEC);
    assert!(refused.is_err(), "the attempt was not refused");
    assert_eq!(metric(status, "tukuyomi_quic_refusals_total"), 1);
    assert_eq!(metric(status, "tukuyomi_quic_retries_total"), 1);
    // The refusal is no wait for a permit, and no call to the connections to close.
    assert_eq!(
        metric(status, "tukuyomi_connection_permit_waits_total"),
        waits
    );
    drop(held);
    proxy.finish(0);
}

#[test]
#[ignore = "needs a built inspector"]
fn the_endpoint_follows_the_configuration_file_when_it_is_read_again() {
    let mut pki = Pki::new("quic_reload");
    let knobs = Knobs {
        head_read_ms: 3000,
        ..Knobs::quick()
    };
    let (proxy, port, status) = start("quic_reload", knobs, &mut pki, 8);
    let quic = Quic::new(&pki);
    let first = quic.connect(port, NAME, 10 * SEC).expect("the handshake");
    // A handshake that is under way when the endpoint leaves goes on, and ends when its time is over.
    let began = Instant::now();
    let deaf = Quic::new(&pki);
    let (_endpoint, _attempt) = stuck(&deaf, port);
    wait_open(&deaf, status, 2);
    // Without `http3` the endpoint leaves: the connection that it had ends with no error, and the attempts that come
    // after are refused (and not counted as the refusals for want of a permit are).
    http3_on(&proxy, port, false);
    proxy.records.wait_lines("the first reading", 1, |l| {
        l.starts_with("reload: configuration replaced")
    });
    match quic.ended(&first, 10 * SEC) {
        ConnectionError::ApplicationClosed(close) => {
            assert_eq!(u64::from(close.error_code), 0x0100)
        }
        other => panic!("the connection ended as {other}"),
    }
    proxy.records.conns("the close by the proxy", 1, |l| {
        l["type"] == "connection" && l["reason"] == "quic closed by the proxy"
    });
    assert!(quic.connect(port, NAME, 2 * SEC).is_err());
    assert_eq!(metric(status, "tukuyomi_quic_refusals_total"), 0);
    // The handshake that was under way was not cut: it ends as one that was not finished in time, which is `head_read_ms`
    // after it began, and is counted once.
    proxy
        .records
        .conns("the handshake that was not finished", 1, |l| {
            l["type"] == "connection" && l["reason"] == "quic handshake not finished in time"
        });
    assert!(
        began.elapsed() >= Duration::from_millis(3000),
        "the handshake ended after {:?}",
        began.elapsed()
    );
    assert_eq!(metric(status, "tukuyomi_quic_handshake_failures_total"), 1);
    // The socket of the endpoint goes when its connections are over and quinn's task for it ends, once they are
    // drained; a reading that binds the address before that is refused.
    let deadline = Instant::now() + 10 * SEC;
    while UdpSocket::bind(("127.0.0.1", port)).is_err() {
        assert!(Instant::now() < deadline, "the socket is not closed");
        std::thread::sleep(50 * MS);
    }
    // With it again, a new endpoint takes the client.
    http3_on(&proxy, port, true);
    proxy.records.wait_lines("the second reading", 2, |l| {
        l.starts_with("reload: configuration replaced")
    });
    let again = quic.connect(port, NAME, 10 * SEC).expect("the handshake");
    assert_eq!(protocol(&again), Some(b"h3".to_vec()));
    quic.close(again);
    proxy.finish(0);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_stop_closes_the_connection_with_no_error_and_records_it() {
    let mut pki = Pki::new("quic_stop");
    let (proxy, port, _status) = start("quic_stop", Knobs::quick(), &mut pki, 8);
    let quic = Quic::new(&pki);
    let connection = quic.connect(port, NAME, 10 * SEC).expect("the handshake");
    let since = proxy.term();
    match quic.ended(&connection, 10 * SEC) {
        ConnectionError::ApplicationClosed(close) => {
            assert_eq!(u64::from(close.error_code), 0x0100)
        }
        other => panic!("the connection ended as {other}"),
    }
    proxy.records.conns("the close by the proxy", 1, |l| {
        l["type"] == "connection" && l["reason"] == "quic closed by the proxy"
    });
    assert_eq!(proxy.finish_after_term(since, 0), [0, 0, 0]);
}

#[test]
#[ignore = "needs a built inspector"]
fn the_stop_of_an_endpoint_with_no_connection_is_not_held_up_to_the_end_of_the_wait() {
    let mut pki = Pki::new("quic_idle_stop");
    let knobs = Knobs {
        stop_wait_ms: 20_000,
        ..Knobs::quick()
    };
    let (mut proxy, _port, _status) = start("quic_idle_stop", knobs, &mut pki, 8);
    let since = proxy.term();
    let (status, took) = proxy.wait_exit(since, 60 * SEC);
    assert_eq!(status.code(), Some(0));
    assert!(
        took < 10 * SEC,
        "the stop took {took:?}; its records: {:#?}",
        proxy.records.lines()
    );
    assert!(
        !proxy
            .records
            .lines()
            .iter()
            .any(|l| l == "stop: the remaining connections are aborted"),
        "{:#?}",
        proxy.records.lines()
    );
}
