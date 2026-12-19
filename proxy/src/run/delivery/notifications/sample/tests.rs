use std::collections::HashMap;

use tokio::net::TcpListener;

use super::*;
use crate::run::signals::tests::runtime;

fn answer(status: &str, fields: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\n{fields}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

fn page(status: &str, body: &str) -> Vec<u8> {
    answer(status, "", body.as_bytes())
}

/// The text of `/metrics` of a proxy, with the counted samples and the others that the page has.
fn metrics(
    start: u64,
    up: u8,
    block: u64,
    access: u64,
    rate: u64,
    reputation: Option<u64>,
) -> String {
    let mut text = format!(
        "# HELP tukuyomi_requests_total Answers.\n# TYPE tukuyomi_requests_total counter\n\
         tukuyomi_requests_total{{class=\"forwarded\"}} 9\n\
         tukuyomi_waf_rule_hits_total{{decision=\"detect\"}} 77\n\
         tukuyomi_waf_rule_hits_total{{decision=\"block\"}} {block}\n\
         tukuyomi_policy_refusals_total{{policy=\"access\"}} {access}\n\
         tukuyomi_policy_refusals_total{{policy=\"rate_limit\"}} {rate}\n\
         tukuyomi_inspector_up_total 5\n\
         tukuyomi_inspector_up {up}\n"
    );
    if let Some(count) = reputation {
        text.push_str(&format!(
            "tukuyomi_policy_refusals_total{{policy=\"reputation\"}} {count}\n"
        ));
    }
    text.push_str(&format!("tukuyomi_start_time_seconds {start}\n"));
    text
}

/// A listener that answers `/readyz` and `/metrics` with these bytes, to every connection, and closes.
async fn serve(pages: &[(&'static str, Vec<u8>)]) -> SocketAddr {
    let pages: HashMap<&'static str, Vec<u8>> = pages.iter().cloned().collect();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let pages = pages.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                assert!(head.starts_with("GET "), "{head}");
                assert!(
                    head.contains("\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
                    "{head}"
                );
                let path = head.split(' ').nth(1).unwrap().to_owned();
                if let Some(bytes) = pages.get(path.as_str()) {
                    let _ = stream.write_all(bytes).await;
                    let _ = stream.shutdown().await;
                }
            });
        }
    });
    address
}

fn observed(ready: Vec<u8>, metrics: Vec<u8>) -> Observed {
    runtime().block_on(async {
        let listen = serve(&[("/readyz", ready), ("/metrics", metrics)]).await;
        observe(listen).await
    })
}

fn counters(block: u64, access: u64, rate_limit: u64, reputation: Option<u64>) -> Counters {
    Counters {
        block,
        access,
        rate_limit,
        reputation,
    }
}

#[test]
fn the_two_pages_that_agree_are_one_observation_and_the_others_are_not() {
    let ok = |text: String| page("200 OK", &text);
    let m = |up| ok(metrics(1_800_000_000, up, 5, 6, 7, None));
    assert_eq!(
        observed(page("200 OK", "ready"), m(1)),
        Observed::Normal {
            start: 1_800_000_000,
            up: true,
            counters: counters(5, 6, 7, None)
        }
    );
    assert_eq!(
        observed(page("503 Service Unavailable", "inspector down"), m(0)),
        Observed::Normal {
            start: 1_800_000_000,
            up: false,
            counters: counters(5, 6, 7, None)
        }
    );
    // The reputation counter is there or not.
    let with = ok(metrics(1, 1, 5, 6, 7, Some(8)));
    assert!(matches!(
        observed(page("200 OK", "ready"), with),
        Observed::Normal {
            counters: Counters {
                reputation: Some(8),
                ..
            },
            ..
        }
    ));
    // The proxy says that it starts or stops, and the metrics read.
    assert_eq!(
        observed(page("503 Service Unavailable", "starting"), m(0)),
        Observed::Starting
    );
    assert_eq!(
        observed(page("503 Service Unavailable", "stopping"), m(1)),
        Observed::Stopping
    );
    // The two do not agree, or one is not read, or the proxy says what is not known.
    for (ready, metrics) in [
        (page("200 OK", "ready"), m(0)),
        (page("503 Service Unavailable", "inspector down"), m(1)),
        (
            page("503 Service Unavailable", "starting"),
            page("500 Oops", ""),
        ),
        (
            page("503 Service Unavailable", "stopping"),
            page("200 OK", "tukuyomi_inspector_up 0\n"),
        ),
        (
            page("200 OK", "ready"),
            page("503 Service Unavailable", &metrics(1, 1, 5, 6, 7, None)),
        ),
        (page("200 OK", "Ready"), m(1)),
        (page("200 OK", "ready\n"), m(1)),
        (page("503 Service Unavailable", "ready"), m(1)),
        (page("200 OK", "starting"), m(0)),
        (page("500 Oops", "ready"), m(1)),
        (page("404 Not Found", ""), m(1)),
    ] {
        assert_eq!(observed(ready, metrics), Observed::Unreadable);
    }
}

#[test]
fn a_port_with_nothing_or_a_page_that_is_not_there_is_not_read() {
    runtime().block_on(async {
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap()
        };
        assert_eq!(observe(closed).await, Observed::Unreadable);
        // Only one of the pages is there.
        let listen = serve(&[("/metrics", page("200 OK", &metrics(1, 1, 5, 6, 7, None)))]).await;
        assert_eq!(observe(listen).await, Observed::Unreadable);
        let listen = serve(&[("/readyz", page("200 OK", "ready"))]).await;
        assert_eq!(observe(listen).await, Observed::Unreadable);
    });
}

fn read_metrics(text: &str) -> Option<Metrics> {
    parse(text.as_bytes())
}

#[test]
fn only_the_counted_samples_are_read_and_one_that_is_broken_is_not_skipped() {
    let good = metrics(1_800_000_000, 1, 5, 6, 7, None);
    let found = read_metrics(&good).unwrap();
    assert_eq!(found.start, 1_800_000_000);
    assert!(found.up);
    assert_eq!(found.counters, counters(5, 6, 7, None));
    // The largest number, and the longest digits that are too many.
    assert!(read_metrics(&metrics(1, 1, u64::MAX, 0, 0, None)).is_some());
    let big = metrics(1, 1, 0, 0, 0, None).replace("block\"} 0", "block\"} 18446744073709551616");
    assert!(read_metrics(&big).is_none());
    for bad in [
        "+5",
        "-5",
        "5.0",
        "5e3",
        "0x5",
        "1_0",
        "",
        " 5",
        "5 ",
        "123456789012345678901",
    ] {
        let text = metrics(1, 1, 0, 0, 0, None).replace("block\"} 0", &format!("block\"}} {bad}"));
        assert!(read_metrics(&text).is_none(), "{bad:?}");
    }
    // A value after the value, a label more, a label that is not the one, a quote that is not closed.
    for (from, to) in [
        ("block\"} 5", "block\"} 5 1700000000"),
        ("{decision=\"block\"}", "{decision=\"block\",x=\"y\"}"),
        ("{decision=\"block\"}", "{other=\"block\"}"),
        ("{decision=\"block\"}", "{decision=\"block}"),
        ("{decision=\"block\"}", "{decision=\"b\\\"lock\"}"),
        ("{decision=\"block\"} 5", "{decision=\"block\"}5"),
        (
            "tukuyomi_start_time_seconds 1",
            "tukuyomi_start_time_seconds",
        ),
        ("tukuyomi_inspector_up 1", "tukuyomi_inspector_up 2"),
    ] {
        let text = metrics(1, 1, 5, 6, 7, None).replace(from, to);
        assert!(read_metrics(&text).is_none(), "{to}");
    }
    // A sample twice, or one that is not there, but for the reputation, which may not be there.
    let twice = format!("{good}tukuyomi_policy_refusals_total{{policy=\"access\"}} 1\n");
    assert!(read_metrics(&twice).is_none());
    for name in [
        "tukuyomi_start_time_seconds",
        "tukuyomi_inspector_up ",
        "decision=\"block\"",
        "policy=\"access\"",
        "policy=\"rate_limit\"",
    ] {
        let kept: Vec<&str> = good.lines().filter(|line| !line.contains(name)).collect();
        assert!(read_metrics(&kept.join("\n")).is_none(), "{name}");
    }
    // Samples of the others, and of a family whose name is longer, are not counted and are not looked at.
    let others = format!(
        "{good}tukuyomi_waf_rule_hits_total{{decision=\"other\"}} x\ntukuyomi_policy_refusals_total{{policy=\"new\"}} 1\nunknown 5 6\n"
    );
    assert_eq!(read_metrics(&others), Some(found));
    // Text that is not UTF-8 is not read.
    let mut bytes = good.into_bytes();
    bytes.extend_from_slice(&[0xff, b'\n']);
    assert!(parse(&bytes).is_none());
}

#[test]
fn the_text_of_metrics_has_lines_of_at_most_1024_bytes_and_at_most_32768_of_them() {
    let good = metrics(1, 1, 5, 6, 7, None);
    let lines = good.lines().count();
    let comments = |n: usize, width: usize| format!("#{}\n", "x".repeat(width - 1)).repeat(n);
    // The 32,768th line is read, the 32,769th is not.
    assert!(read_metrics(&format!("{good}{}", comments(LINES_MOST - lines, 5))).is_some());
    assert!(read_metrics(&format!("{good}{}", comments(LINES_MOST - lines + 1, 5))).is_none());
    // A line of 1,024 bytes is read, and one of 1,025 is not.
    assert!(read_metrics(&format!("{good}{}", comments(1, 1024))).is_some());
    assert!(read_metrics(&format!("{good}{}", comments(1, 1025))).is_none());
}

#[test]
fn a_page_has_one_length_and_no_coding_and_is_what_the_length_says_and_no_more() {
    let m = || page("200 OK", &metrics(1, 1, 5, 6, 7, None));
    let ready = || page("200 OK", "ready");
    let metrics_text = metrics(1, 1, 5, 6, 7, None);
    let raw = |head: &str, body: &str| {
        let mut out = format!("HTTP/1.1 200 OK\r\n{head}Connection: close\r\n\r\n").into_bytes();
        out.extend_from_slice(body.as_bytes());
        out
    };
    let length = format!("Content-Length: {}\r\n", metrics_text.len());
    for bad in [
        // Two lengths, none, a coding, a length that is not a number.
        raw(&format!("{length}{length}"), &metrics_text),
        raw("", &metrics_text),
        raw(
            &format!("{length}Transfer-Encoding: chunked\r\n"),
            &metrics_text,
        ),
        raw(
            &format!("{length}Content-Encoding: gzip\r\n"),
            &metrics_text,
        ),
        raw("Content-Length: +5\r\n", "ready"),
        raw("Content-Length: \r\n", ""),
        // The body goes on past the length, or stops short, and HTTP/1.0.
        raw(
            &format!("Content-Length: {}\r\n", metrics_text.len() - 1),
            &metrics_text,
        ),
        raw(
            &format!("Content-Length: {}\r\n", metrics_text.len() + 1),
            &metrics_text,
        ),
        raw(&length, &metrics_text)
            .iter()
            .copied()
            .take(30)
            .collect(),
        http10(raw(&length, &metrics_text)),
    ] {
        assert_eq!(observed(ready(), bad), Observed::Unreadable);
    }
    assert!(matches!(observed(ready(), m()), Observed::Normal { .. }));
    // A head of 32 fields (the two of the answer among them) is read and one of 33 is not; the head is at most 8 KiB.
    let fields = |n: usize| (0..n).map(|i| format!("X-F{i}: v\r\n")).collect::<String>();
    let with = |extra: String| raw(&format!("{extra}{length}"), &metrics_text);
    assert!(matches!(
        observed(ready(), with(fields(30))),
        Observed::Normal { .. }
    ));
    assert_eq!(observed(ready(), with(fields(31))), Observed::Unreadable);
    assert_eq!(
        observed(ready(), with(format!("X-Big: {}\r\n", "a".repeat(9000)))),
        Observed::Unreadable
    );
    // The page of `/readyz` is at most 64 bytes.
    assert_eq!(
        observed(page("200 OK", &"r".repeat(65)), m()),
        Observed::Unreadable
    );
}

/// The same bytes of an answer that says HTTP/1.0.
fn http10(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes[7] = b'0';
    bytes
}

#[test]
fn a_page_that_does_not_answer_ends_at_the_time_that_the_observation_has() {
    runtime().block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let listen = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let begun = std::time::Instant::now();
        let end = Instant::now() + Duration::from_millis(200);
        assert!(get(listen, "/readyz", READY_MOST, end).await.is_none());
        assert!(begun.elapsed() < Duration::from_secs(3));
    });
}
