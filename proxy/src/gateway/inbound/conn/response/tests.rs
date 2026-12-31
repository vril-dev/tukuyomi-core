use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};
use tukuyomi_kernel::{Engine, Matched, Reason, Refused, Verdict};

use super::*;
use crate::config::{ForwardConfig, ProxyConfig, RouteConfig, RouteKeep};
use crate::inbound::conn::Ctx;
use crate::inbound::conn::tests::{BLOCK, Mode, Rig, config, parse_response, put, read_all, run};
use crate::inspect::driver::Outcome;
use crate::route::{Rule, Table};

const HTML: &str = "text/html; charset=utf-8";
/// The bytes of the response that the tests inspect: `config()` says 1 KiB.
const HELD: usize = 1024;

/// An upstream that reads one request head and answers with `response`, as it is written to the wire, and then lets the
/// connection go. It gives back the head that it read.
async fn upstream(response: Vec<u8>) -> (SocketAddr, JoinHandle<String>) {
    paced(vec![(Duration::ZERO, response)]).await
}

/// The same, with the answer in parts: each is written after the time before it, counted from the end of the one
/// before.
async fn paced(parts: Vec<(Duration, Vec<u8>)>) -> (SocketAddr, JoinHandle<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let raw = read_head(&mut sock).await;
        for (pause, part) in parts {
            sleep(pause).await;
            let _ = sock.write_all(&part).await;
            let _ = sock.flush().await;
        }
        let _ = sock.shutdown().await;
        raw
    });
    (addr, task)
}

/// The head of the request that an upstream reads.
async fn read_head(sock: &mut tokio::net::TcpStream) -> String {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
        match timeout(Duration::from_secs(10), sock.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => raw.extend_from_slice(&buf[..n]),
            _ => break,
        }
    }
    String::from_utf8_lossy(&raw).into_owned()
}

/// The response of a status and a type with a body that has a length.
fn with_length(status: &str, content_type: &str, extra: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// A forwarding configuration whose one route holds for every request and inspects the responses as `mode` says.
fn inspected(addr: SocketAddr, mode: ResponseMode) -> ForwardConfig {
    inspected_keeping(addr, mode, None)
}

/// The same, with the `records` of the route.
fn inspected_keeping(
    addr: SocketAddr,
    mode: ResponseMode,
    records: Option<RouteKeep>,
) -> ForwardConfig {
    let route = RouteConfig {
        inspect_response: mode,
        records,
        ..RouteConfig::plain(0)
    };
    let mut forward = ForwardConfig::of(&[addr]);
    forward.routes = Table::new(vec![(Rule::forward(None, None).unwrap(), route)]).unwrap();
    forward.default = None;
    forward
}

fn get(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: example.test\r\nAccept-Encoding: gzip, br\r\nConnection: close\r\n\r\n")
        .into_bytes()
}

/// What a request came to: the answer, what the driver got, the lines of the record, the counters and the head that
/// the upstream read.
struct Done {
    parsed: crate::inbound::conn::tests::Parsed,
    seen: Vec<crate::inbound::conn::tests::Seen>,
    lines: Vec<serde_json::Value>,
    ctx: Arc<Ctx>,
    head: String,
}

async fn through(
    cfg: ProxyConfig,
    mode: Mode,
    route: ResponseMode,
    response: Vec<u8>,
    request: &[u8],
) -> Done {
    let (addr, upstream) = upstream(response).await;
    through_to(addr, upstream, cfg, mode, route, request).await
}

/// The same, to an upstream that is already there.
async fn through_to(
    addr: SocketAddr,
    upstream: JoinHandle<String>,
    cfg: ProxyConfig,
    mode: Mode,
    route: ResponseMode,
    request: &[u8],
) -> Done {
    let rig = Rig::with(cfg, mode, &inspected(addr, route)).await;
    let (client, task) = rig.connect().await;
    put(&client, request).await;
    let raw = read_all(&client).await;
    drop(client);
    let lines = rig.lines.clone();
    let ctx = rig.ctx.clone();
    let seen = rig.finish(task).await;
    Done {
        parsed: parse_response(&raw),
        seen,
        lines: lines.take(),
        ctx,
        head: upstream.await.unwrap(),
    }
}

/// The body of a chunked response, with the framing taken off.
fn unchunked(wire: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = wire;
    while let Some(end) = rest.windows(2).position(|pair| pair == b"\r\n") {
        let size = usize::from_str_radix(std::str::from_utf8(&rest[..end]).unwrap(), 16).unwrap();
        rest = &rest[end + 2..];
        if size == 0 {
            break;
        }
        out.extend_from_slice(&rest[..size]);
        rest = &rest[size + 2..];
    }
    out
}

fn count(done: &Done, result: &str) -> u64 {
    done.ctx.shared.counters.responses.get(result)
}

fn record<'a>(done: &'a Done, reason: &str) -> &'a serde_json::Value {
    done.lines
        .iter()
        .find(|line| line["type"] == "request" && line["reason"] == reason)
        .unwrap_or_else(|| panic!("no record with {reason}: {:?}", done.lines))
}

const LEAK: &[u8] = b"<html>You have an error in your SQL syntax</html>";

fn stopped(rule: i64) -> Outcome {
    Outcome::Verdict(Verdict::Block {
        phase: 4,
        rule_id: rule,
        status: 403,
    })
}

#[test]
fn a_response_that_a_rule_stops_is_not_sent_and_is_answered_with_the_status_of_the_rule() {
    run(async {
        let done = through(
            config(),
            Mode::Respond(Outcome::Verdict(Verdict::Allow), stopped(959100)),
            ResponseMode::Block,
            with_length("200 OK", HTML, "", LEAK),
            &get("/leak?x=secret"),
        )
        .await;
        assert_eq!(done.parsed.status, 403);
        assert!(done.parsed.body.is_empty(), "{:?}", done.parsed.body);
        // The upstream was asked for an answer that is not coded, and was told no query to the inspector.
        assert!(
            done.head
                .to_lowercase()
                .contains("accept-encoding: identity"),
            "{}",
            done.head
        );
        assert!(!done.head.to_lowercase().contains("gzip"), "{}", done.head);
        assert_eq!(done.seen.len(), 2);
        let response = &done.seen[1];
        assert_eq!(
            (response.method.as_str(), response.uri.as_str()),
            ("RESPONSE 200", "/leak")
        );
        assert_eq!(response.body, LEAK);
        assert!(!response.cut);
        let line = record(&done, "response blocked by a rule");
        assert_eq!(
            (&line["class"], &line["rule"]),
            (&"blocked".into(), &959100.into())
        );
        assert_eq!(count(&done, "blocked"), 1);
        assert_eq!(count(&done, "allowed"), 0);
    });
}

#[test]
fn an_allowed_response_goes_on_whole_and_one_longer_than_the_held_bytes_is_cut_for_the_inspection_only()
 {
    run(async {
        let body: Vec<u8> = (0..5000u32).map(|i| b'a' + (i % 26) as u8).collect();
        let done = through(
            config(),
            Mode::Respond(
                Outcome::Verdict(Verdict::Allow),
                Outcome::Verdict(Verdict::Allow),
            ),
            ResponseMode::Block,
            with_length("200 OK", HTML, "X-App: 1\r\n", &body),
            &get("/long"),
        )
        .await;
        assert_eq!(done.parsed.status, 200);
        assert_eq!(done.parsed.body, body);
        let response = &done.seen[1];
        assert_eq!(response.body, body[..HELD]);
        assert!(response.cut);
        assert!(
            response
                .headers
                .iter()
                .any(|(n, v)| n == "x-app" && v == "1")
        );
        assert_eq!(count(&done, "allowed"), 1);
        assert_eq!(done.ctx.shared.counters.responses_cut.get(), 1);
        // A response that is shorter than the held bytes is whole.
        let done = through(
            config(),
            Mode::Respond(
                Outcome::Verdict(Verdict::Allow),
                Outcome::Verdict(Verdict::Allow),
            ),
            ResponseMode::Block,
            with_length("200 OK", HTML, "", &body[..100]),
            &get("/short"),
        )
        .await;
        assert_eq!(done.parsed.body, body[..100]);
        assert!(!done.seen[1].cut);
    });
}

#[test]
fn a_chunked_response_is_held_and_passed_on_chunked_and_whole() {
    run(async {
        let mut wire = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        let mut body = Vec::new();
        for piece in 0..8u8 {
            let part = vec![b'a' + piece; 600];
            wire.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            wire.extend_from_slice(&part);
            wire.extend_from_slice(b"\r\n");
            body.extend_from_slice(&part);
        }
        wire.extend_from_slice(b"0\r\n\r\n");
        let done = through(
            config(),
            Mode::Respond(
                Outcome::Verdict(Verdict::Allow),
                Outcome::Verdict(Verdict::Allow),
            ),
            ResponseMode::Block,
            wire,
            &get("/chunks"),
        )
        .await;
        assert_eq!(done.parsed.status, 200);
        assert_eq!(unchunked(&done.parsed.body), body);
        assert_eq!(done.seen[1].body, body[..HELD]);
        assert!(done.seen[1].cut);
    });
}

#[test]
fn a_route_that_only_detects_passes_a_response_that_a_rule_stops_and_one_that_could_not_be_inspected()
 {
    run(async {
        let done = through(
            config(),
            Mode::Respond(Outcome::Verdict(Verdict::Allow), stopped(959100)),
            ResponseMode::Detect,
            with_length("200 OK", HTML, "", LEAK),
            &get("/leak"),
        )
        .await;
        assert_eq!(done.parsed.status, 200);
        assert_eq!(done.parsed.body, LEAK);
        let line = record(&done, "response detected by a rule");
        assert_eq!(
            (&line["class"], &line["rule"]),
            (&"forwarded".into(), &959100.into())
        );
        assert_eq!(count(&done, "detected"), 1);
        // The inspection failed: the answer is the response, and the record says that it was not inspected.
        let done = through(
            config(),
            Mode::Respond(
                Outcome::Verdict(Verdict::Allow),
                Outcome::Verdict(Verdict::Uninspectable(Reason::InspectorLost)),
            ),
            ResponseMode::Detect,
            with_length("200 OK", HTML, "", LEAK),
            &get("/leak"),
        )
        .await;
        assert_eq!(done.parsed.status, 200);
        assert_eq!(done.parsed.body, LEAK);
        assert_eq!(
            record(&done, "response inspection failed")["class"],
            "forwarded"
        );
        assert_eq!(count(&done, "failed"), 1);
        assert_eq!(
            done.ctx
                .shared
                .counters
                .response_uninspectable
                .get("inspector_lost"),
            1
        );
    });
}

#[test]
fn a_response_that_could_not_be_inspected_is_503_on_a_route_that_blocks() {
    run(async {
        for outcome in [
            Outcome::Verdict(Verdict::Uninspectable(Reason::InspectorLost)),
            Outcome::Verdict(Verdict::Uninspectable(Reason::QueueFull)),
            Outcome::Unavailable,
        ] {
            let done = through(
                config(),
                Mode::Respond(Outcome::Verdict(Verdict::Allow), outcome),
                ResponseMode::Block,
                with_length("200 OK", HTML, "", b"<html>fine</html>"),
                &get("/x"),
            )
            .await;
            assert_eq!(done.parsed.status, 503, "{outcome:?}");
            assert!(done.parsed.body.is_empty());
            record(&done, "response inspection failed");
            assert_eq!(count(&done, "failed"), 1);
        }
    });
}

#[test]
fn a_response_that_is_not_to_be_inspected_goes_on_as_it_is_and_is_counted_by_the_reason() {
    run(async {
        let cases: [(&str, Vec<u8>, &str, &str); 5] = [
            (
                "/png",
                with_length("200 OK", "image/png", "", b"\x89PNG"),
                "skipped_type",
                "",
            ),
            (
                "/none",
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi".to_vec(),
                "skipped_type",
                "",
            ),
            (
                "/gz",
                with_length("200 OK", HTML, "Content-Encoding: gzip\r\n", b"\x1f\x8b"),
                "skipped_encoding",
                "",
            ),
            (
                "/empty",
                with_length("200 OK", HTML, "", b""),
                "skipped_empty",
                "",
            ),
            (
                "/head",
                with_length("200 OK", HTML, "", b""),
                "skipped_status",
                "HEAD",
            ),
        ];
        for (path, response, result, method) in cases {
            let request = if method.is_empty() {
                get(path)
            } else {
                format!(
                    "{method} {path} HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n"
                )
                .into_bytes()
            };
            let done = through(
                config(),
                Mode::Respond(Outcome::Verdict(Verdict::Allow), BLOCK),
                ResponseMode::Block,
                response,
                &request,
            )
            .await;
            assert_eq!(done.parsed.status, 200, "{path}");
            // Only the request was inspected.
            assert_eq!(done.seen.len(), 1, "{path}");
            assert_eq!(count(&done, result), 1, "{path}");
        }
    });
}

#[test]
fn a_response_judged_late_still_has_its_bytes_and_the_place_of_the_queue_goes_back_with_the_verdict()
 {
    run(async {
        // A body that goes on far past the held bytes, to a client that does not read: after the verdict nothing of the
        // queue is held, the bytes that are held are, until they are handed on.
        let body = vec![b'x'; 300_000];
        let (addr, _upstream) = upstream(with_length("200 OK", HTML, "", &body)).await;
        let rig = Rig::with(
            config(),
            Mode::Respond(
                Outcome::Verdict(Verdict::Allow),
                Outcome::Verdict(Verdict::Allow),
            ),
            &inspected(addr, ResponseMode::Block),
        )
        .await;
        let (mut client, task) = rig.connect().await;
        put(&client, &get("/big")).await;
        // The head and the first bytes have come.
        let mut first = [0u8; 600];
        timeout(Duration::from_secs(10), client.read_exact(&mut first))
            .await
            .unwrap()
            .unwrap();
        let gate = rig.ctx.shared.gates.of(Engine::Coraza).response.clone();
        assert_eq!(
            gate.available_permits(),
            4,
            "the place of the queue is back"
        );
        // The rest is read to its end.
        let mut rest = Vec::new();
        client.read_to_end(&mut rest).await.unwrap();
        assert!(first.len() + rest.len() > body.len());
        drop(client);
        rig.finish(task).await;
    });
}

#[test]
fn no_place_in_the_queue_is_503_before_the_upstream_is_asked_and_a_route_that_detects_goes_on() {
    run(async {
        for (mode, status) in [(ResponseMode::Block, 503), (ResponseMode::Detect, 200)] {
            let (addr, upstream) =
                upstream(with_length("200 OK", HTML, "", b"<html>fine</html>")).await;
            let rig = Rig::with(
                config(),
                Mode::Respond(
                    Outcome::Verdict(Verdict::Allow),
                    Outcome::Verdict(Verdict::Allow),
                ),
                &inspected(addr, mode),
            )
            .await;
            let gate = rig.ctx.shared.gates.of(Engine::Coraza).response.clone();
            let all = gate.clone().acquire_many_owned(4).await.unwrap();
            let (client, task) = rig.connect().await;
            put(&client, &get("/x")).await;
            let parsed = parse_response(&read_all(&client).await);
            drop(client);
            assert_eq!(parsed.status, status);
            if status == 503 {
                // The upstream was never asked.
                assert!(!upstream.is_finished());
                upstream.abort();
            } else {
                upstream.await.unwrap();
            }
            drop(all);
            let skipped = rig.ctx.shared.counters.responses.get("skipped_busy");
            rig.finish(task).await;
            assert_eq!(skipped, u64::from(status == 200));
        }
    });
}

#[test]
fn the_default_route_and_a_route_that_is_off_never_hold_a_response() {
    run(async {
        let (addr, _upstream) = upstream(with_length("200 OK", HTML, "", LEAK)).await;
        let done = {
            let rig = Rig::with(
                config(),
                Mode::Respond(Outcome::Verdict(Verdict::Allow), BLOCK),
                &inspected(addr, ResponseMode::Off),
            )
            .await;
            let (client, task) = rig.connect().await;
            put(&client, &get("/leak")).await;
            let parsed = parse_response(&read_all(&client).await);
            drop(client);
            let seen = rig.finish(task).await;
            (parsed, seen)
        };
        assert_eq!(done.0.status, 200);
        assert_eq!(done.0.body, LEAK);
        assert_eq!(done.1.len(), 1);
    });
}

#[test]
fn the_rules_of_a_request_and_of_its_response_are_listed_together_and_the_response_decides() {
    let judge = |verdict, ids: &[i64], severity, score| {
        let mut all = [0; 16];
        all[..ids.len()].copy_from_slice(ids);
        Some(crate::inspect::driver::Judge {
            generation: crate::rules::bundle::Fingerprint::from_hex(&[b'7'; 64]).unwrap(),
            engine: Engine::Coraza,
            mode: crate::rules::bundle::Mode::Block,
            verdict,
            matched: Matched {
                count: ids.len() as u8,
                ids: all,
                more: false,
                severity,
                score,
            },
        })
    };
    let detected = Verdict::Detected {
        rule_id: 949110,
        status: 403,
    };
    let blocked = Verdict::Block {
        phase: 4,
        rule_id: 959100,
        status: 403,
    };
    // The request was detected; the response was stopped: both lists, the request's deciding rule among its own.
    let merged = crate::inbound::answer::merged(
        judge(detected, &[942100], 2, 10),
        judge(blocked, &[951230], 3, 5),
        Some(959100),
    );
    assert_eq!(merged.ids(), [942100, 949110, 951230]);
    assert_eq!((merged.severity, merged.score), (2, 5));
    // A response that matched and was let through: the request's score stays.
    let merged = crate::inbound::answer::merged(
        judge(detected, &[942100], 2, 10),
        judge(Verdict::Allow, &[951230], 3, 3),
        Some(949110),
    );
    assert_eq!(merged.ids(), [942100, 951230]);
    assert_eq!(merged.score, 10);
    // Sixteen at the most, and the rest is told.
    let many: Vec<i64> = (1..=16).collect();
    let merged = crate::inbound::answer::merged(
        judge(Verdict::Allow, &many, 2, 4),
        judge(blocked, &[951230], 3, 5),
        Some(959100),
    );
    assert_eq!((merged.ids().len(), merged.more), (16, true));
    // A response that could not be judged adds nothing.
    let merged = crate::inbound::answer::merged(
        judge(Verdict::Allow, &[7], 2, 4),
        judge(Verdict::Uninspectable(Reason::InspectorLost), &[], 255, -1),
        None,
    );
    assert_eq!(merged.ids(), [7]);
}

#[test]
fn a_partial_response_an_identity_coding_and_a_type_of_a_structured_syntax_are_inspected() {
    run(async {
        let cases = [
            with_length(
                "206 Partial Content",
                HTML,
                "Content-Range: bytes 0-48/1000\r\n",
                LEAK,
            ),
            with_length("200 OK", HTML, "Content-Encoding: identity\r\n", LEAK),
            with_length("200 OK", "application/problem+json", "", LEAK),
            with_length("200 OK", "image/SVG+XML; charset=utf-8", "", LEAK),
        ];
        for response in cases {
            let done = through(
                config(),
                Mode::Respond(Outcome::Verdict(Verdict::Allow), stopped(959100)),
                ResponseMode::Block,
                response.clone(),
                &get("/x"),
            )
            .await;
            let text = String::from_utf8_lossy(&response).into_owned();
            assert_eq!(done.parsed.status, 403, "{text}");
            assert!(done.parsed.body.is_empty());
            assert_eq!(done.seen.len(), 2, "{text}");
            assert_eq!(count(&done, "blocked"), 1, "{text}");
        }
    });
}

#[test]
fn a_route_that_inspects_asks_for_a_whole_answer_that_is_not_coded_and_a_route_that_does_not_leaves_the_request_alone()
 {
    run(async {
        let request = b"GET /x HTTP/1.1\r\nHost: example.test\r\nRange: bytes=0-9\r\nIf-Range: \"abc\"\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n";
        for (route, inspected) in [(ResponseMode::Block, true), (ResponseMode::Off, false)] {
            let done = through(
                config(),
                Mode::Respond(Outcome::Verdict(Verdict::Allow), BLOCK),
                route,
                with_length("200 OK", HTML, "", b"<html>fine</html>"),
                request,
            )
            .await;
            let head = done.head.to_ascii_lowercase();
            assert_eq!(head.contains("range:"), !inspected, "{head}");
            assert_eq!(head.contains("if-range:"), !inspected, "{head}");
            assert_eq!(
                head.contains("accept-encoding: identity"),
                inspected,
                "{head}"
            );
            assert_eq!(head.contains("accept-encoding: gzip"), !inspected, "{head}");
        }
    });
}

#[test]
fn a_route_that_blocks_waits_for_the_first_byte_of_the_body_and_one_that_detects_does_not() {
    run(async {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {HTML}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            LEAK.len()
        )
        .into_bytes();
        let mut cfg = config();
        cfg.inspect_response_wait = Duration::from_millis(100);
        // The body comes after the time that the inspection waits for it, and within the time of the request.
        let late = vec![
            (Duration::ZERO, head.clone()),
            (Duration::from_millis(400), LEAK.to_vec()),
        ];
        for (mode, status, result) in [
            (ResponseMode::Block, 403, "blocked"),
            (ResponseMode::Detect, 200, "skipped_wait"),
        ] {
            let (addr, upstream) = paced(late.clone()).await;
            let done = through_to(
                addr,
                upstream,
                cfg.clone(),
                Mode::Respond(Outcome::Verdict(Verdict::Allow), stopped(959100)),
                mode,
                &get("/x"),
            )
            .await;
            assert_eq!(done.parsed.status, status, "{mode:?}");
            assert_eq!(count(&done, result), 1, "{mode:?}");
            // A response that was not read is the response of the upstream, as it was.
            if status == 200 {
                assert_eq!(done.parsed.body, LEAK);
                assert_eq!(done.seen.len(), 1);
            }
        }
        // A body that does not come before the time of the request is up is no response that can be let through.
        cfg.request_total = Duration::from_millis(800);
        let (addr, upstream) = paced(vec![
            (Duration::ZERO, head),
            (Duration::from_secs(30), LEAK.to_vec()),
        ])
        .await;
        let done = through_to(
            addr,
            upstream,
            cfg,
            Mode::Respond(Outcome::Verdict(Verdict::Allow), BLOCK),
            ResponseMode::Block,
            &get("/x"),
        )
        .await;
        assert_eq!(done.parsed.status, 503);
        assert_eq!(count(&done, "failed"), 1);
        assert_eq!(
            done.ctx
                .shared
                .counters
                .response_uninspectable
                .get("body_wait"),
            1
        );
    });
}

#[test]
fn a_head_that_is_larger_than_the_inspector_takes_is_cut_for_it_and_the_client_gets_it_whole() {
    run(async {
        let mut extra = String::from("X-Long: ");
        extra.push_str(&"l".repeat(5000));
        extra.push_str("\r\n");
        for i in 0..8 {
            extra.push_str(&format!("X-Pad-{i}: {}\r\n", "p".repeat(4000)));
        }
        let mut cfg = config();
        cfg.upstream_max_head_bytes = 65536;
        cfg.upstream_head_wire = 131_072;
        let done = through(
            cfg,
            Mode::Respond(Outcome::Verdict(Verdict::Allow), stopped(959100)),
            ResponseMode::Block,
            with_length("200 OK", HTML, &extra, LEAK),
            &get("/x"),
        )
        .await;
        // The response was inspected all the same, with a head of the size that the inspector takes.
        assert_eq!(done.parsed.status, 403);
        assert_eq!(done.seen.len(), 2);
        let seen = &done.seen[1].headers;
        let total: usize = seen
            .iter()
            .map(|(name, value)| name.len() + value.len())
            .sum();
        assert!(total <= 24 * 1024, "{total}");
        assert!(seen.iter().all(|(_, value)| value.len() <= 4096));
        assert!(
            seen.iter()
                .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        );
        assert!(
            seen.iter()
                .any(|(name, value)| name == "x-long" && value.len() == 4096)
        );
        assert_eq!(done.ctx.shared.counters.responses_head_cut.get(), 1);
        assert_eq!(count(&done, "blocked"), 1);
        // A head that fits is not counted.
        let done = through(
            config(),
            Mode::Respond(Outcome::Verdict(Verdict::Allow), stopped(959100)),
            ResponseMode::Block,
            with_length("200 OK", HTML, "", LEAK),
            &get("/x"),
        )
        .await;
        assert_eq!(done.ctx.shared.counters.responses_head_cut.get(), 0);
    });
}

#[test]
fn a_refusal_and_a_missing_answer_are_counted_by_their_reasons() {
    run(async {
        for (outcome, reason) in [
            (
                Outcome::Refused(Refused::Unsupported("content-type")),
                "refused",
            ),
            (Outcome::Unavailable, "unavailable"),
            (
                Outcome::Verdict(Verdict::Uninspectable(Reason::QueueFull)),
                "queue_full",
            ),
        ] {
            let done = through(
                config(),
                Mode::Respond(Outcome::Verdict(Verdict::Allow), outcome),
                ResponseMode::Block,
                with_length("200 OK", HTML, "", b"<html>fine</html>"),
                &get("/x"),
            )
            .await;
            assert_eq!(done.parsed.status, 503, "{reason}");
            assert_eq!(
                done.ctx.shared.counters.response_uninspectable.get(reason),
                1,
                "{reason}"
            );
        }
    });
}

#[test]
fn a_route_that_keeps_only_security_records_keeps_the_request_whose_response_could_not_be_inspected()
 {
    run(async {
        let fine = with_length("200 OK", HTML, "", b"<html>fine</html>");
        for (route, outcome, status, kept) in [
            (ResponseMode::Block, Outcome::Unavailable, 503, true),
            (ResponseMode::Detect, Outcome::Unavailable, 200, true),
            (
                ResponseMode::Block,
                Outcome::Verdict(Verdict::Allow),
                200,
                false,
            ),
        ] {
            let (addr, _upstream) = upstream(fine.clone()).await;
            let rig = Rig::with(
                config(),
                Mode::Respond(Outcome::Verdict(Verdict::Allow), outcome),
                &inspected_keeping(addr, route, Some(RouteKeep::Security)),
            )
            .await;
            let lines = rig.lines.clone();
            let (client, task) = rig.connect().await;
            put(&client, &get("/x")).await;
            let parsed = parse_response(&read_all(&client).await);
            drop(client);
            rig.finish(task).await;
            let written = lines.take();
            let requests = written
                .iter()
                .filter(|line| line["type"] == "request")
                .count();
            assert_eq!(parsed.status, status, "{route:?} {outcome:?}");
            assert_eq!(
                requests,
                usize::from(kept),
                "{route:?} {outcome:?}: {written:?}"
            );
        }
    });
}

#[test]
fn the_budget_of_the_held_bytes_goes_back_with_the_last_of_them_and_not_with_the_hold() {
    let budget = Arc::new(tokio::sync::Semaphore::new(10));
    let permit = budget.clone().try_acquire_many_owned(10).unwrap();
    let hold = Arc::new(BodyHold::counted(Bytes::from_owner(Counted {
        bytes: BytesMut::from(&b"abc"[..]),
        _budget: permit,
    })));
    // The piece that is handed on, and the hold that is let go of.
    let piece = hold.bytes.clone();
    drop(hold);
    assert_eq!(budget.available_permits(), 0);
    drop(piece);
    assert_eq!(budget.available_permits(), 10);
}

/// A response is judged and sent whatever the stage it is in when a stop begins: the way to the driver for its ticket
/// was taken before.
#[test]
fn a_stop_that_begins_while_a_response_is_under_way_does_not_turn_it_away() {
    run(async {
        // The body is longer than the bytes that are held, so that the third stage has a verdict before its end.
        let mut body = LEAK.to_vec();
        body.resize(3000, b' ');
        for stage in ["waiting for the upstream", "held", "judged"] {
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: {HTML}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            )
            .into_bytes();
            let (addr, upstream) = {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let (reached, reached_rx) = oneshot::channel::<()>();
                let (go, go_rx) = oneshot::channel::<()>();
                let (head, body) = (head.clone(), body.clone());
                let task = tokio::spawn(async move {
                    let (mut sock, _) = listener.accept().await.unwrap();
                    let raw = read_head(&mut sock).await;
                    // What is sent before the stop: nothing, a part of the first bytes, or more than the first bytes.
                    let before = match stage {
                        "waiting for the upstream" => 0,
                        "held" => 20,
                        _ => 2000,
                    };
                    let _ = sock
                        .write_all(&[head.as_slice(), &body[..before]].concat())
                        .await;
                    let _ = sock.flush().await;
                    let _ = reached.send(());
                    let _ = go_rx.await;
                    let _ = sock.write_all(&body[before..]).await;
                    let _ = sock.shutdown().await;
                    raw
                });
                (addr, (task, reached_rx, go))
            };
            let (task, reached, go) = upstream;
            let verdict = if stage == "judged" {
                Outcome::Verdict(Verdict::Allow)
            } else {
                stopped(959100)
            };
            let rig = Rig::with(
                config(),
                Mode::Respond(Outcome::Verdict(Verdict::Allow), verdict),
                &inspected(addr, ResponseMode::Block),
            )
            .await;
            let (mut client, served) = rig.connect().await;
            put(&client, &get("/x")).await;
            let _ = reached.await;
            let mut first = Vec::new();
            if stage == "judged" {
                // The verdict is there when the first bytes reach the client.
                first = vec![0u8; 600];
                timeout(Duration::from_secs(10), client.read_exact(&mut first))
                    .await
                    .unwrap()
                    .unwrap();
            }
            // The stop: no connection gets a way to the driver from now on.
            rig.ctx.shared.ingress.close();
            let _ = go.send(());
            let mut rest = Vec::new();
            client.read_to_end(&mut rest).await.unwrap();
            drop(client);
            let raw = [first, rest].concat();
            let parsed = parse_response(&raw);
            if stage == "judged" {
                assert_eq!(
                    (parsed.status, parsed.body.len()),
                    (200, body.len()),
                    "{stage}"
                );
            } else {
                assert_eq!(parsed.status, 403, "{stage}");
                assert!(parsed.body.is_empty(), "{stage}");
            }
            let _ = task.await;
            rig.finish(served).await;
        }
    });
}
