//! The sockets of a socket unit (`proxy.socket_activation`), in a real process.
//!
//! The test gives the proxy the socket the way a socket unit does (see `Passing`): `LISTEN_PID` is the process, `LISTEN_FDS`
//! is 1, and the listener of the test is the descriptor 3, which is not close-on-exec. The test keeps its own descriptor
//! of the socket, as systemd keeps its own, so the socket outlives the proxy: what a client sees at it after the proxy
//! has ended or has refused to start is a connection that waits, never a refusal.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;

use serde_json::json;

use crate::reload::rewrite;
use crate::support::*;

fn passing(passing: Passing) -> Knobs {
    Knobs {
        passing,
        ..Knobs::quick()
    }
}

/// Writes `socket_activation` as `value` in the configuration of the test root.
fn key(value: bool) -> impl FnOnce(&Path) {
    move |root| {
        rewrite(root, |config| {
            config["proxy"]["socket_activation"] = json!(value)
        })
    }
}

/// The refusal of a start: the proxy writes `line`, exits with 1, and has not started its inspector. The socket that was
/// passed still listens.
fn assert_refused(mut proxy: Proxy, line: &str) {
    proxy
        .records
        .wait_lines("the refusal", 1, |text| text == line);
    let (status, _) = proxy.wait_exit(proxy.started, 30 * SEC);
    assert_eq!(
        status.code(),
        Some(1),
        "records: {:#?}",
        proxy.records.lines()
    );
    let lines = proxy.records.lines();
    assert!(
        !lines
            .iter()
            .any(|text| text == "start: the kernel is ready"),
        "the proxy went on after the refusal: {lines:#?}"
    );
    assert!(proxy.inspectors.is_empty());
    if let Some(listener) = &proxy.passed {
        assert_waits(listener.local_addr().expect("the local address"));
    }
}

/// A connection to `address` is taken into the queue of the socket, and gets no answer: it is neither refused nor reset.
fn assert_waits(address: SocketAddr) {
    let mut sock = TcpStream::connect_timeout(&address, 10 * SEC)
        .expect("the socket of the test is not refusing connections");
    sock.set_read_timeout(Some(300 * MS))
        .expect("set the read timeout");
    // The write goes into the buffer of the socket whether or not anyone will read it.
    sock.write_all(&get("/waits")).expect("send a request");
    let mut chunk = [0u8; 64];
    match sock.read(&mut chunk) {
        Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
        other => panic!("a client at a socket that nobody serves got {other:?}"),
    }
}

#[test]
#[ignore = "needs a built inspector"]
fn a_socket_that_is_passed_serves_and_stays_open_when_the_proxy_has_ended() {
    let proxy = Proxy::start_with("passed_serves", passing(Passing::Listener), key(true));
    let kept = proxy
        .passed
        .as_ref()
        .expect("a socket was passed")
        .try_clone()
        .expect("copy the descriptor");
    assert_eq!(exchange(proxy.port, &get("/x")).status(), 200);
    // The passed descriptor is close-on-exec: no inspector process holds the socket.
    let socket =
        fs::read_link(format!("/proc/{}/fd/3", proxy.pid)).expect("the proxy has a descriptor 3");
    assert!(socket.to_string_lossy().starts_with("socket:["));
    for &inspector in &proxy.inspectors {
        for entry in
            fs::read_dir(format!("/proc/{inspector}/fd")).expect("list the inspector's descriptors")
        {
            let link = fs::read_link(entry.expect("an entry").path());
            assert!(
                link.is_ok_and(|link| link != socket),
                "the inspector holds the passed socket"
            );
        }
    }
    let address = kept.local_addr().expect("the local address");
    proxy.finish(1);
    assert_waits(address);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_listener_without_a_socket_and_a_socket_without_a_listener_are_refused_with_their_addresses() {
    let extra = free_port();
    let proxy = Proxy::spawn_with("passed_missing", passing(Passing::Listener), |root| {
        rewrite(root, |config| {
            config["proxy"]["socket_activation"] = json!(true);
            config["proxy"]["listeners"]
                .as_array_mut()
                .expect("the listeners")
                .push(json!({"address": format!("127.0.0.1:{extra}")}));
        });
    });
    assert_refused(
        proxy,
        &format!(
            "start: passed sockets refused: the listener 127.0.0.1:{extra} has no passed socket"
        ),
    );

    let proxy = Proxy::spawn_with("passed_unknown", passing(Passing::Listener), |root| {
        rewrite(root, |config| {
            config["proxy"]["socket_activation"] = json!(true);
            config["proxy"]["listeners"] = json!([{"address": format!("127.0.0.1:{extra}")}]);
        });
    });
    let port = proxy.port;
    assert_refused(
        proxy,
        &format!(
            "start: passed sockets refused: a passed socket is bound to 127.0.0.1:{port}, which no listener has"
        ),
    );
}

#[test]
#[ignore = "needs a built inspector"]
fn a_socket_that_is_passed_where_the_key_is_off_or_left_out_is_refused() {
    let line = "start: passed sockets refused: sockets are passed, and proxy.socket_activation is not true";
    assert_refused(
        Proxy::spawn("passed_key_left_out", passing(Passing::Listener)),
        line,
    );
    assert_refused(
        Proxy::spawn_with("passed_key_false", passing(Passing::Listener), key(false)),
        line,
    );
}

#[test]
#[ignore = "needs a built inspector"]
fn the_key_without_a_socket_is_refused_and_variables_without_the_key_change_nothing() {
    // The key is true and nothing is passed, or the variables say 1 and there is no descriptor 3.
    assert_refused(
        Proxy::spawn_with("passed_none", passing(Passing::No), key(true)),
        "start: passed sockets refused: proxy.socket_activation is true, and no socket is passed",
    );
    assert_refused(
        Proxy::spawn_with(
            "passed_no_descriptor",
            passing(Passing::NoDescriptor),
            key(true),
        ),
        "start: passed sockets refused: descriptor 3 is not open",
    );
    // The key is left out: the proxy starts as it did before there was a key, and binds its own listener.
    let proxy = Proxy::start("passed_variables_only", passing(Passing::NoDescriptor));
    assert_eq!(exchange(proxy.port, &get("/x")).status(), 200);
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_reload_that_adds_a_listener_is_refused_and_a_reload_of_another_value_is_not() {
    let proxy = Proxy::start_with("passed_reload", passing(Passing::Listener), key(true));
    let extra = free_port();
    rewrite(proxy.root(), |config| {
        config["proxy"]["listeners"]
            .as_array_mut()
            .expect("the listeners")
            .push(json!({"address": format!("127.0.0.1:{extra}")}));
    });
    proxy.signal("HUP");
    proxy.records.wait_lines("the refusal", 1, |line| {
        line == "reload: configuration refused: proxy.listeners cannot change while running"
    });
    // Nothing was bound at the new address, and the passed socket still serves.
    assert_turned_away(extra);
    assert_eq!(exchange(proxy.port, &get("/still")).status(), 200);

    rewrite(proxy.root(), |config| {
        config["proxy"]["listeners"]
            .as_array_mut()
            .expect("the listeners")
            .pop();
        config["proxy"]["keepalive_requests"] = json!(999);
    });
    proxy.signal("HUP");
    proxy.records.wait_lines("the replacement", 1, |line| {
        line.starts_with("reload: configuration replaced ")
    });
    assert_eq!(exchange(proxy.port, &get("/after")).status(), 200);
    proxy.finish(2);
}
