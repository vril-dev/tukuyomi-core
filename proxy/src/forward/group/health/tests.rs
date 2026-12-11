use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::sync::atomic::AtomicU16;
use std::time::Duration;

use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore, version};
use tokio::net::TcpListener;
use tokio::time::sleep;

use super::*;
use crate::config::ForwardConfig;
use crate::forward::origin::tests::{Seen, config, ctx_of, next_request, put, run};
use crate::forward::select::Secret;
use crate::forward::tls::{Client, Trust, dns_name};

fn health(fails: u32, passes: u32) -> Health {
    Health {
        path: "/healthz".to_owned(),
        host: None,
        interval: Duration::from_millis(300),
        // Long, so that a check that the busy host delays is not a failure of the server.
        timeout: Duration::from_secs(5),
        fails,
        passes,
        status: 200..=399,
    }
}

fn pass() -> Checked {
    Checked {
        reason: Reason::Ok,
        status: Some(200),
    }
}

fn fail() -> Checked {
    Checked {
        reason: Reason::Status,
        status: Some(500),
    }
}

#[test]
fn a_server_is_found_unhealthy_after_fails_failures_in_a_row_and_healthy_after_passes_passes_in_a_row()
 {
    for (fails, passes) in [(1, 1), (3, 2), (100, 100)] {
        let health = health(fails, passes);
        let active = ActiveHealth::default();
        // A server that was not checked is healthy, and the state says it was not checked.
        assert!(!active.down());
        assert_eq!(
            active.state(10),
            HealthState {
                down: false,
                streak: 0,
                status: None,
                reason: None,
                checked_ms: None
            }
        );
        // `fails` - 1 failures do not find it unhealthy, and a pass in between begins the count again.
        for _ in 1..fails {
            active.record(fail(), &health, 1);
            assert!(!active.down());
        }
        assert_eq!(active.state(1).streak, fails - 1);
        active.record(pass(), &health, 2);
        assert_eq!(active.state(2).streak, 0);
        for _ in 1..fails {
            active.record(fail(), &health, 3);
        }
        assert!(!active.down());
        active.record(fail(), &health, 4);
        assert!(active.down());
        // The count is of the passes now, and a failure begins it again.
        assert_eq!(active.state(4).streak, 0);
        for _ in 1..passes {
            active.record(pass(), &health, 5);
            assert!(active.down());
        }
        active.record(fail(), &health, 6);
        for _ in 1..passes {
            active.record(pass(), &health, 7);
        }
        assert!(active.down());
        active.record(pass(), &health, 8);
        assert!(!active.down());
        assert_eq!(active.state(8).streak, 0);
    }
}

#[test]
fn the_state_tells_how_the_last_check_went_and_how_long_ago_it_ended() {
    let health = health(1, 1);
    let active = ActiveHealth::default();
    active.record(fail(), &health, 1_000);
    assert_eq!(
        active.state(1_250),
        HealthState {
            down: true,
            streak: 0,
            status: Some(500),
            reason: Some("status"),
            checked_ms: Some(250),
        }
    );
    // A check that got no status leaves none, and the time is that of the last check.
    let refused = Checked {
        reason: Reason::Connect,
        status: None,
    };
    active.record(refused, &health, 2_000);
    let state = active.state(2_000);
    assert_eq!(
        (state.status, state.reason, state.checked_ms),
        (None, Some("connect"), Some(0))
    );
    assert_eq!(active.checked(), Some(2_000));
    // The words of the reasons.
    let words: Vec<&str> = Reason::ALL.iter().map(|reason| reason.word()).collect();
    assert_eq!(
        words,
        [
            "ok", "status", "connect", "send", "head", "invalid", "timeout"
        ]
    );
}

#[test]
fn a_check_that_the_proxy_could_not_make_counts_for_nothing_and_a_check_that_ran_out_of_time_is_a_failure()
 {
    let statuses = 200..=299;
    let judged = |made| judge(made, &statuses);
    assert_eq!(judged(Ok(299)), Some(pass_with(299)));
    // A redirect is a status like another: with 3xx not among those of a pass, it is a failure of `status`.
    assert_eq!(
        judged(Ok(302)),
        Some(Checked {
            reason: Reason::Status,
            status: Some(302)
        })
    );
    assert_eq!(judged(Ok(199)).map(|c| c.reason), Some(Reason::Status));
    for (error, reason) in [
        (OriginError::Connect, Reason::Connect),
        (OriginError::Send, Reason::Send),
        (OriginError::Head, Reason::Head),
        (OriginError::Invalid, Reason::Invalid),
        (OriginError::Late, Reason::Timeout),
    ] {
        assert_eq!(
            judged(Err(error)),
            Some(Checked {
                reason,
                status: None
            }),
            "{error:?}"
        );
    }
    for error in [
        OriginError::Local,
        OriginError::Unavailable,
        OriginError::Body,
    ] {
        assert_eq!(judged(Err(error)), None, "{error:?}");
    }
}

fn pass_with(status: u16) -> Checked {
    Checked {
        reason: Reason::Ok,
        status: Some(status),
    }
}

#[test]
fn a_status_that_hyper_reads_but_that_is_not_100_to_599_is_an_invalid_head_with_no_status() {
    let statuses = 200..=299;
    // 599 is a status, and a failure of `status` here; 600 is the first that is not, and 999 the last that hyper reads.
    assert_eq!(
        judge(Ok(599), &statuses),
        Some(Checked {
            reason: Reason::Status,
            status: Some(599)
        })
    );
    for status in [600, 999] {
        assert_eq!(
            judge(Ok(status), &statuses),
            Some(Checked {
                reason: Reason::Invalid,
                status: None
            }),
            "{status}"
        );
    }
}

#[test]
fn a_server_that_was_checked_before_the_configuration_was_read_again_is_checked_an_interval_after_its_last_check()
 {
    let health = health(1, 1);
    let addresses = [
        SocketAddr::from(([127, 0, 0, 1], 9000)),
        SocketAddr::from(([127, 0, 0, 1], 9001)),
    ];
    let mut forward = ForwardConfig::of(&addresses);
    forward.groups[0].health = Some(health.clone());
    let earlier = Upstreams::new(&forward, &config(), &Secret::fixed());
    earlier
        .group(0)
        .server(0)
        .active()
        .record(pass(), &health, 7);
    // The later groups begin after the earlier ones: their times are those of the earlier start, not of their own.
    std::thread::sleep(Duration::from_millis(2));
    let later = Upstreams::following(&forward, &config(), &Secret::fixed(), &earlier);
    let group = later.group(0);
    assert_eq!(
        group.first_check(0, group.server(0), &health),
        earlier.group(0).born + Duration::from_millis(7) + health.interval
    );
    // A server that was not checked has the time of `delay`: from now up to an interval from now.
    let before = Instant::now();
    let first = group.first_check(1, group.server(1), &health);
    assert!(first >= before && first < Instant::now() + health.interval);
}

#[test]
fn a_check_names_the_host_the_group_writes_else_the_name_the_server_is_checked_for_else_its_address()
 {
    let address = |text: &str| text.parse::<SocketAddr>().unwrap();
    let hosts = |forward: &ForwardConfig, health: &Health| {
        let upstreams = Upstreams::new(forward, &config(), &Secret::fixed());
        let group = upstreams.group(0);
        (0..group.servers.len())
            .map(|index| host(group.server(index), health))
            .collect::<Vec<_>>()
    };
    // Without TLS and without a `host`: the address of the server with its port, an IPv6 address in brackets.
    let plain = ForwardConfig::of(&[address("127.0.0.1:9000"), address("[2001:db8::1]:9001")]);
    assert_eq!(
        hosts(&plain, &health(1, 1)),
        ["127.0.0.1:9000", "[2001:db8::1]:9001"]
    );
    // The `host` of the group, whichever the server is.
    let mut written = health(1, 1);
    written.host = Some("app.example:8080".to_owned());
    assert_eq!(
        hosts(&plain, &written),
        ["app.example:8080", "app.example:8080"]
    );
    // With TLS: the name that the server is checked for, with no port; an IPv6 address in brackets, as a `Host` has it.
    let mut secured = ForwardConfig::of(&[
        address("127.0.0.1:9000"),
        address("127.0.0.1:9001"),
        address("127.0.0.1:9002"),
    ]);
    let ip = |text: &str| ServerName::IpAddress(text.parse::<std::net::IpAddr>().unwrap().into());
    let client = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_protocol_versions(&[&version::TLS13])
        .unwrap()
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth();
    let trust = Trust {
        config: Arc::new(client),
        sha256: [0; 32],
    };
    let names = vec![
        dns_name("app.test").unwrap(),
        ip("192.0.2.1"),
        ip("2001:db8::1"),
    ];
    secured.groups[0].tls = Some(Client::new(trust, names));
    assert_eq!(
        hosts(&secured, &health(1, 1)),
        ["app.test", "192.0.2.1", "[2001:db8::1]"]
    );
    assert_eq!(hosts(&secured, &written), ["app.example:8080"; 3]);
}

#[test]
fn the_first_check_of_a_server_is_at_a_time_that_its_group_and_place_decide() {
    let at = |nth: usize| place(SocketAddr::from(([127, 0, 0, 1], 9000)), nth);
    let five = Duration::from_secs(5);
    // The same value each time, for the same group and place.
    assert_eq!(delay("main", &at(0), five), Duration::from_millis(1546));
    assert_eq!(delay("main", &at(1), five), Duration::from_millis(758));
    assert_eq!(delay("other", &at(0), five), Duration::from_millis(2685));
    // Never as long as the interval, and the servers of a group at one address are not all asked together.
    let delays: BTreeSet<Duration> = (0..64).map(|nth| delay("main", &at(nth), five)).collect();
    assert!(delays.iter().all(|wait| *wait < five));
    assert!(delays.len() >= 32, "{} different times", delays.len());
}

#[test]
fn a_check_takes_no_permit_of_the_byte_budget_of_the_requests() {
    let hold = no_body().expect("a body of no bytes and no permit");
    assert!(hold.bytes.is_empty());
}

/// A server that answers every request with the status in `status`, and keeps what it read.
async fn serve(status: Arc<AtomicU16>, seen: Arc<Mutex<Vec<Seen>>>) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((sock, _)) = listener.accept().await {
            let (status, seen) = (status.clone(), seen.clone());
            tokio::spawn(async move {
                let Some(request) = next_request(&sock).await else {
                    return;
                };
                seen.lock().unwrap().push(request);
                let reply = format!(
                    "HTTP/1.1 {} Answer\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    status.load(Ordering::SeqCst)
                );
                let _ = put(&sock, reply.as_bytes()).await;
            });
        }
    });
    address
}

/// Waits until `done` is true, or fails.
async fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..1000 {
        if done() {
            return;
        }
        sleep(Duration::from_millis(10)).await;
    }
    panic!("no {what} in 10 s");
}

#[test]
fn the_tasks_find_a_server_unhealthy_and_healthy_again_by_what_it_answers_and_end_with_their_owner()
{
    run(async {
        let (bad, good) = (Arc::new(AtomicU16::new(500)), Arc::new(AtomicU16::new(200)));
        let (bad_seen, good_seen) = (
            Arc::new(Mutex::new(Vec::new())),
            Arc::new(Mutex::new(Vec::new())),
        );
        let bad_at = serve(bad.clone(), bad_seen.clone()).await;
        let good_at = serve(good.clone(), good_seen.clone()).await;
        let mut forward = ForwardConfig::of(&[bad_at, good_at]);
        forward.groups[0].health = Some(health(1, 1));
        let ctx = ctx_of(&forward, config());
        let servers = || {
            ctx.setup
                .upstreams
                .state_of("main", Instant::now())
                .expect("the group")
                .servers
        };
        // Before the tasks start both servers are healthy and none was checked.
        assert!(servers().iter().all(|s| s.usable));
        assert!(
            servers()
                .iter()
                .all(|s| s.health.as_ref().unwrap().reason.is_none())
        );

        let probes = Probes::start(&ctx.setup);
        until("unhealthy server", || {
            servers()[0].health.as_ref().unwrap().down
        })
        .await;
        let state = servers();
        let found = state[0].health.as_ref().unwrap();
        assert_eq!(
            (found.status, found.reason, state[0].usable),
            (Some(500), Some("status"), false)
        );
        until("check of the other server", || {
            servers()[1].health.as_ref().unwrap().reason == Some("ok")
        })
        .await;
        assert!(!servers()[1].health.as_ref().unwrap().down);
        // What a check asks: the request line, the host of the server, `Connection: close`, and nothing else.
        {
            let seen = bad_seen.lock().unwrap();
            let request = &seen[0];
            assert_eq!(request.line, "GET /healthz HTTP/1.1");
            assert_eq!(request.all("host"), [bad_at.to_string().as_str()]);
            let mut names: Vec<String> = request
                .fields
                .iter()
                .map(|(name, _)| name.to_ascii_lowercase())
                .collect();
            names.sort();
            assert_eq!(names, ["connection", "host"]);
            assert_eq!(request.all("connection"), ["close"]);
            assert!(request.body.is_empty());
        }

        // The server answers well again, and is healthy again.
        bad.store(200, Ordering::SeqCst);
        until("healthy server", || {
            !servers()[0].health.as_ref().unwrap().down
        })
        .await;
        assert!(servers()[0].usable);

        // The tasks end with the owner: no check is made after it is dropped.
        drop(probes);
        sleep(Duration::from_millis(200)).await;
        let counted = (
            bad_seen.lock().unwrap().len(),
            good_seen.lock().unwrap().len(),
        );
        sleep(Duration::from_millis(400)).await;
        assert_eq!(
            counted,
            (
                bad_seen.lock().unwrap().len(),
                good_seen.lock().unwrap().len()
            )
        );
    });
}
