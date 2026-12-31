use std::thread::sleep;
use std::time::Duration;

use crate::support::*;

#[test]
#[ignore = "needs a built inspector"]
fn sigterm_lets_an_in_flight_request_finish_and_the_proxy_exits_within_stop_wait() {
    let proxy = Proxy::start("sigterm_in_flight", Knobs::slow());
    let mut sock = proxy.start_slow(&post_form("/submit", &padded_form("ok", MAX_BODY)));
    let since = proxy.term();

    // The inspection goes on after the signal, the request is forwarded, and its answer comes back whole.
    let answer = collect(&mut sock, since);
    assert_eq!(answer.status(), 200, "answer: {:?}", answer.text());
    assert_eq!(answer.message().body, UPSTREAM_BODY.as_bytes());
    let requests = proxy.upstream.requests();
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0].len() > MAX_BODY,
        "the upstream got {} bytes",
        requests[0].len()
    );

    let counts = proxy.finish_after_term(since, 1);
    assert!(
        counts[0] >= 1,
        "the request was in flight when the stop began: {counts:?}"
    );
}

/// A stop that begins while the answer of the upstream is waited for, is held to be inspected, or has been judged does
/// not turn the request away: the answer is judged and sent, or stopped by the rule, as it would have been.
#[test]
#[ignore = "needs a built inspector"]
fn a_stop_does_not_turn_away_a_response_that_is_waited_for_held_or_judged() {
    // The first 16 KiB are held; the body is longer.
    let mut leaking = format!("{LEAK} ").into_bytes();
    leaking.resize(30_000, b'x');
    let clean = vec![b'x'; 30_000];
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        leaking.len()
    )
    .len();
    for (stage, first, body) in [
        ("waited_for", 0, &leaking),
        ("held", head + 20, &leaking),
        ("judged", head + 20_000, &clean),
    ] {
        let proxy = Proxy::start_with(
            &format!("stop_response_{stage}"),
            Knobs::quick(),
            inspect_responses,
        );
        proxy.upstream.answer_body(body);
        proxy.upstream.pace(first, 1_500);
        let mut sock = connect(proxy.port);
        std::io::Write::write_all(&mut sock, &get("/page")).expect("send the request");
        let began = std::time::Instant::now();
        while proxy.upstream.requests().is_empty() {
            assert!(
                began.elapsed() < Duration::from_secs(10),
                "{stage}: no request"
            );
            sleep(Duration::from_millis(10));
        }
        let since = proxy.term();
        let answer = collect(&mut sock, since);
        if body == &clean {
            assert_eq!(answer.status(), 200, "{stage}: {:?}", answer.text());
            assert!(answer.message().body == clean, "{stage}");
        } else {
            assert_eq!(answer.status(), 403, "{stage}: {:?}", answer.text());
            assert!(answer.message().body.is_empty(), "{stage}");
        }
        proxy.finish_after_term(since, 1);
    }
}
