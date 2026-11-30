//! A listener with `proxy_protocol` in a real process: the header of the PROXY protocol that a load balancer sends
//! first.
//!
//! The load balancer is the test: it writes the header bytes itself, from the loopback address, so a listener that
//! trusts `127.0.0.0/8` reads the header and one that trusts another network does not. The status listener is at a
//! free loopback port, where the test reads the counts at `/metrics`.

use std::io::{self, Read, Write};
use std::net::Ipv6Addr;
use std::path::Path;
use std::time::Instant;

use serde_json::{Value, json};

use crate::reload::rewrite;
use crate::support::*;
use crate::tls::Pki;

/// The header of version 2 for a connection of `source` at `port`, over IPv6.
fn v2_header(source: Ipv6Addr, port: u16) -> Vec<u8> {
    let mut header = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    // The version 2 and the command PROXY, TCP over IPv6, and 36 bytes after these.
    header.extend([0x21, 0x21, 0, 36]);
    header.extend(source.octets());
    header.extend(Ipv6Addr::LOCALHOST.octets());
    header.extend(port.to_be_bytes());
    header.extend(443u16.to_be_bytes());
    header
}

/// The header of version 1 for a connection of `source` at `port`, over IPv4.
fn v1_header(source: &str, port: u16) -> Vec<u8> {
    format!("PROXY TCP4 {source} 192.0.2.1 {port} 443\r\n").into_bytes()
}

/// Adds the status listener to the configuration in `root`, and `listeners` after the first listener, and gives
/// the first listener the `proxy_protocol` that trusts `trusted`.
fn behind_balancer(root: &Path, status: u16, trusted: &[&str], listeners: Vec<Value>) {
    add_object(
        root,
        "status",
        json!({ "listen": format!("127.0.0.1:{status}") }),
    );
    rewrite(root, |config| {
        let all = config["proxy"]["listeners"].as_array_mut().unwrap();
        all[0]["proxy_protocol"] = json!({ "trusted_cidrs": trusted });
        all.extend(listeners);
    });
}

/// The page at `/metrics`.
fn metrics(port: u16) -> String {
    let reply = exchange(port, &get("/metrics"));
    assert_eq!(reply.status(), 200, "answer: {:?}", reply.text());
    String::from_utf8(reply.message().body).expect("the page is text")
}

/// The line of `/metrics` that counts the connections closed for `reason` as `count`.
fn refused(reason: &str, count: u64) -> String {
    format!("tukuyomi_proxy_protocol_refusals_total{{reason=\"{reason}\"}} {count}")
}

fn assert_line(page: &str, line: &str) {
    assert!(page.lines().any(|have| have == line), "{line} in {page}");
}

/// `bytes` on a new connection to `port` are closed without a byte of an answer: the end of the stream, or a reset.
fn assert_closed_without_an_answer(port: u16, bytes: &[u8]) {
    let mut sock = connect(port);
    // The write may fail with the reset as well; that is no answer either.
    let _ = sock.write_all(bytes);
    sock.set_read_timeout(Some(30 * SEC))
        .expect("set the read timeout");
    let mut chunk = [0u8; 4096];
    match sock.read(&mut chunk) {
        Ok(0) => {}
        Ok(n) => panic!(
            "the connection got an answer: {:?}",
            String::from_utf8_lossy(&chunk[..n])
        ),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
            ) => {}
        Err(e) => panic!("the connection neither closed nor reset: {e}"),
    }
}

#[test]
#[ignore = "needs a built inspector"]
fn a_trusted_peer_gives_the_client_its_header_names_and_a_peer_that_is_not_trusted_is_closed_unread()
 {
    let (status, other) = (free_port(), free_port());
    // The second listener trusts a network that the loopback address is not in.
    let second = json!({
        "address": format!("127.0.0.1:{other}"),
        "proxy_protocol": {"trusted_cidrs": ["10.0.0.0/8"]},
    });
    let proxy = Proxy::start_with("proxy_protocol_client", Knobs::quick(), |root| {
        behind_balancer(root, status, &["127.0.0.0/8"], vec![second])
    });

    // Version 2 over IPv6, and version 1 over IPv4: the client is the source, in the record and in the field that
    // the upstream is sent.
    let source = "2001:db8::7".parse().unwrap();
    let first = exchange(
        proxy.port,
        &[&v2_header(source, 4000)[..], &get("/ok")].concat(),
    );
    assert_eq!(first.status(), 200, "answer: {:?}", first.text());
    let second_reply = exchange(
        proxy.port,
        &[&v1_header("203.0.113.9", 51000)[..], &get("/ok")].concat(),
    );
    assert_eq!(
        second_reply.status(),
        200,
        "answer: {:?}",
        second_reply.text()
    );
    let requests = proxy.upstream.requests();
    assert_eq!(requests.len(), 2);
    for (request, address) in requests.iter().zip(["2001:db8::7", "203.0.113.9"]) {
        let seen = Message::parse(request);
        assert_eq!(seen.values("x-forwarded-for"), [address]);
    }
    for address in ["2001:db8::7", "203.0.113.9"] {
        proxy.records.conn("the forwarded record", |l| {
            is_answer(l, "forwarded", 200, "forwarded") && l["client"] == address
        });
    }

    // A peer that is not in the networks of its listener is closed with nothing read, and it is counted.
    assert_closed_without_an_answer(
        other,
        &[&v1_header("203.0.113.9", 51000)[..], &get("/ok")].concat(),
    );
    proxy.records.conn("the record of the refusal", |l| {
        l["type"] == "connection"
            && l["reason"] == "proxy protocol from an untrusted address"
            && l["client"] == "127.0.0.1"
    });
    let page = metrics(status);
    for (reason, count) in [
        ("untrusted", 1),
        ("invalid", 0),
        ("timeout", 0),
        ("closed", 0),
    ] {
        assert_line(&page, &refused(reason, count));
    }
    proxy.finish(2);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_header_that_does_not_come_in_time_closes_the_connection_and_is_counted() {
    let status = free_port();
    let knobs = Knobs {
        head_read_ms: 500,
        ..Knobs::quick()
    };
    let proxy = Proxy::start_with("proxy_protocol_late", knobs, |root| {
        behind_balancer(root, status, &["127.0.0.0/8"], Vec::new())
    });
    // The peer says nothing: the time that the first head has is the time of the header.
    let start = Instant::now();
    let mut sock = connect(proxy.port);
    assert!(read_to_close(&mut sock).is_empty());
    assert!(start.elapsed() >= 450 * MS && start.elapsed() < 30 * SEC);
    proxy.records.conn("the record of the refusal", |l| {
        l["type"] == "connection"
            && l["reason"] == "proxy protocol header not finished in time"
            && l["client"] == "127.0.0.1"
    });
    assert_line(&metrics(status), &refused("timeout", 1));
    proxy.finish(0);
}

#[test]
#[ignore = "needs a built inspector"]
fn the_handshake_of_tls_goes_on_after_the_header_and_the_client_is_the_source() {
    let mut pki = Pki::new("proxy_protocol_tls");
    let (cert, key) = pki.issue("a", &["a.example"]);
    let tls = free_port();
    let proxy = Proxy::start_with("proxy_protocol_tls", Knobs::quick(), |root| {
        rewrite(root, |config| {
            config["proxy"]["listeners"].as_array_mut().unwrap().push(json!({
                "address": format!("127.0.0.1:{tls}"),
                "tls": {
                    "min_version": "1.2",
                    "certificates": [{"cert_file": cert, "key_file": key, "hosts": ["a.example"]}],
                },
                "proxy_protocol": {"trusted_cidrs": ["127.0.0.0/8"]},
            }));
        })
    });
    // The header goes out first, on the plain socket, and the handshake after it, as the load balancer's own
    // connection to the proxy would be.
    let mut stream = pki.client("a.example", tls);
    stream
        .sock
        .write_all(&v2_header("2001:db8::7".parse().unwrap(), 4000))
        .expect("send the header");
    stream
        .write_all(b"GET /ok HTTP/1.1\r\nHost: a.example\r\n\r\n")
        .expect("send the request");
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .expect("the proxy ended the connection with the closing alert");
    assert_eq!(Message::parse(&raw).status(), 200);
    let requests = proxy.upstream.requests();
    assert_eq!(requests.len(), 1);
    let seen = Message::parse(&requests[0]);
    assert_eq!(seen.values("x-forwarded-for"), ["2001:db8::7"]);
    assert_eq!(seen.values("x-forwarded-proto"), ["https"]);
    proxy.records.conn("the forwarded record", |l| {
        is_answer(l, "forwarded", 200, "forwarded") && l["client"] == "2001:db8::7"
    });
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_proxy_protocol_that_the_file_gets_when_it_is_read_again_is_in_force_for_the_new_connections() {
    let status = free_port();
    let proxy = Proxy::start_with("proxy_protocol_reload", Knobs::quick(), |root| {
        add_object(
            root,
            "status",
            json!({ "listen": format!("127.0.0.1:{status}") }),
        );
    });
    // Without the key the listener takes the bytes of the header for the start of a request.
    let sent = [&v1_header("203.0.113.9", 51000)[..], &get("/ok")].concat();
    assert_eq!(exchange(proxy.port, &sent).status(), 400);

    rewrite(proxy.root(), |config| {
        config["proxy"]["listeners"][0]["proxy_protocol"] =
            json!({ "trusted_cidrs": ["127.0.0.0/8"] });
    });
    proxy.signal("HUP");
    proxy.records.wait_lines("the replacement", 1, |l| {
        l.starts_with("reload: configuration replaced ")
    });
    // The same address is served, now with the header, and a request without it is closed.
    let reply = exchange(proxy.port, &sent);
    assert_eq!(reply.status(), 200, "answer: {:?}", reply.text());
    proxy.records.conn("the forwarded record", |l| {
        is_answer(l, "forwarded", 200, "forwarded") && l["client"] == "203.0.113.9"
    });
    assert_closed_without_an_answer(proxy.port, &get("/ok"));
    assert_line(&metrics(status), &refused("invalid", 1));
    proxy.finish(1);
}
