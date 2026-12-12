use std::fs;
use std::task::Waker;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::yield_now;

use super::*;
use crate::config::{ForwardConfig, ProxyConfig};
use crate::forward::client_ip::{Access, Cidr};
use crate::inbound::challenge::tests::Dir;
use crate::inbound::conn::tests::{BLOCK, FORM, Mode, Rig, parse_response, put, read_all, run};
use crate::inbound::http1::gate::tests::Paced;
use crate::inbound::session::tests::{
    ALLOW, Raw, accepting, challenge_in, get, handshake, kept, read_clean, read_request, stream,
    streaming,
};

const SEC: Duration = Duration::from_secs(1);

#[test]
fn a_request_without_a_copy_of_its_head_is_not_served_and_closes_the_connection() {
    run(async {
        let rig = Rig::new(kept(), Mode::Answer(BLOCK)).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let client = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (server, peer) = listener.accept().await.unwrap();
        let local = server.local_addr().unwrap();
        let (serving, mut gate) = Serving::start(
            server,
            peer,
            local,
            &rig.ctx,
            0,
            Instant::now(),
            Scheme::Http,
        );
        put(&client, &get("/a")).await;
        gate.first_head(Instant::now() + 10 * SEC).await.unwrap();
        // The copy the gate made is lost, as it would be if hyper and the gate disagreed about the bytes.
        let other = http::Request::get("/other")
            .header("host", "h")
            .body(())
            .unwrap()
            .into_parts()
            .0;
        assert!(serving.link.take_for(&other).is_none());
        assert_eq!(serving.drive(&mut gate).await, End::Done);
        drop(gate);
        let answer = parse_response(&read_all(&client).await);
        assert_eq!(answer.status, 400);
        assert_eq!(answer.all("connection"), ["close"]);
        assert_eq!(answer.all("content-length"), ["0"]);
        let served = tokio::spawn(async {});
        assert!(rig.finish(served).await.is_empty());
    });
}

/// The turns that hyper and the service are given once the stream stalls, before it is let go: the end of a response
/// that hyper has not flushed comes within them or not at all (the upstream bytes and the verdicts that it waits for
/// are on their way by then).
const TURNS: usize = 2000;

/// Whether a write has waited for room in `room`, the state of a `Paced`.
fn stalled(room: &Mutex<(usize, Option<Waker>)>) -> bool {
    lock(room).1.is_some()
}

/// Serves `request` over a stream that takes `room` bytes of what is written to it and then stalls, runs the end of
/// the connection as `run` does, and returns what the client has read until the end. Another task lets the stream go
/// once it has stalled and has had `TURNS` turns, so `drive` goes on by the waking of the stream alone: a waking that
/// it lost would leave it waiting for good. A `drive` that ends before that has not flushed what hyper holds.
async fn served(rig: &Rig, request: &[u8], room: usize) -> Vec<u8> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (server, peer) = listener.accept().await.unwrap();
    let local = server.local_addr().unwrap();
    let room = Arc::new(Mutex::new((room, None)));
    let paced = Paced {
        inner: server,
        room: room.clone(),
    };
    let (serving, mut gate) = Serving::start(
        paced,
        peer,
        local,
        &rig.ctx,
        0,
        Instant::now(),
        Scheme::Http,
    );
    put(&client, request).await;
    gate.first_head(Instant::now() + 10 * SEC).await.unwrap();
    let releasing = tokio::spawn({
        let room = room.clone();
        async move {
            while !stalled(&room) {
                yield_now().await;
            }
            for _ in 0..TURNS {
                yield_now().await;
            }
            Paced::give_room(&room);
        }
    });
    let end = serving.drive(&mut gate).await;
    releasing.abort();
    Paced::give_room(&room);
    match serving.take_tunnel(end) {
        Some(tunnel) => serving.run_tunnel(&mut gate, tunnel).await,
        None => serving.close(&mut gate, end).await,
    }
    read_clean(&client).await
}

/// The status, the declared length and the body of `raw` if it is one whole response; a response to a `HEAD` has the
/// length of the body it stands for and no body.
fn answer_of(raw: &[u8], head_only: bool) -> Option<(u16, usize, Vec<u8>)> {
    let mut storage = [httparse::EMPTY_HEADER; 32];
    let mut response = httparse::Response::new(&mut storage);
    let Ok(httparse::Status::Complete(n)) = response.parse(raw) else {
        return None;
    };
    let length: usize = response
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("content-length"))
        .and_then(|h| std::str::from_utf8(h.value).ok()?.parse().ok())?;
    (raw.len() - n == if head_only { 0 } else { length })
        .then(|| (response.code.unwrap_or(0), length, raw[n..].to_vec()))
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len)
        .map(|i| b'a' + u8::try_from(i % 26).unwrap())
        .collect()
}

/// A request, where the stall is, the status that the response has, the length that it declares, its body, and
/// whether the request is a `HEAD`.
type Case = (Vec<u8>, usize, u16, usize, Vec<u8>, bool);

#[test]
fn the_end_of_a_response_that_closes_the_connection_is_written_when_the_stream_stalls_in_it() {
    run(async {
        let proofs = Dir::new();
        let proof = pattern(1024);
        fs::write(proofs.0.join("Tok_-1"), &proof).unwrap();
        // The access of the configuration turns the loopback address away, which is the client of these requests.
        let access = Access::new(vec![Cidr::parse("127.0.0.0/8").unwrap()], Vec::new());
        let cfg = ProxyConfig {
            lingering_timeout: Duration::from_millis(50),
            ..kept()
        };
        let rig = Rig::new(cfg, Mode::Answer(BLOCK))
            .await
            .with_challenge(challenge_in(&proofs.0))
            .with_policy(access, None);
        // Every request has a body that is not read to its end: a declared length of 1000 with 10 of them, or a
        // chunk that has no end. The response is the last one of the connection, and hyper is done with the request
        // as soon as it has put the response in its buffer.
        let sized = |line: &str, host: &str, more: &str| {
            format!(
                "{line} HTTP/1.1\r\nHost: {host}\r\n{more}Content-Length: 1000\r\n\r\n0123456789"
            )
            .into_bytes()
        };
        let proof_path = "/.well-known/acme-challenge/Tok_-1";
        let upgrade = "Connection: Upgrade\r\nUpgrade: websocket\r\n";
        let chunked =
            b"POST /p HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n01234\r\n"
                .to_vec();
        let cases: [Case; 5] = [
            // A response with a body, the stall in the body; and the same for a `HEAD`, which has the length only.
            (
                sized(&format!("GET {proof_path}"), "a.example", ""),
                600,
                200,
                1024,
                proof.clone(),
                false,
            ),
            (
                sized(&format!("HEAD {proof_path}"), "a.example", ""),
                100,
                200,
                1024,
                Vec::new(),
                true,
            ),
            // The responses that have no body, the stall in the head.
            (sized("POST /p", "h", ""), 100, 403, 0, Vec::new(), false),
            (chunked, 100, 403, 0, Vec::new(), false),
            // A request with an `Upgrade` line, which hyper ends at once, whether or not it is a WebSocket.
            (
                sized("GET /p", "h", upgrade),
                100,
                403,
                0,
                Vec::new(),
                false,
            ),
        ];
        for (request, room, status, length, body, head_only) in &cases {
            let got = served(&rig, request, *room).await;
            assert!(
                answer_of(&got, *head_only) == Some((*status, *length, body.clone())),
                "the response is not whole: {} bytes",
                got.len()
            );
        }
        assert!(rig.finish(tokio::spawn(async {})).await.is_empty());
    });
}

/// An upstream that answers at once with `len` bytes of body, and then reads and drops what comes.
async fn answering_at_once(mut sock: TcpStream, _: Arc<Mutex<Vec<u8>>>, len: usize) {
    let _ = read_request(&mut sock).await;
    let mut out = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n").into_bytes();
    out.extend(pattern(len));
    let _ = sock.write_all(&out).await;
    let mut buf = [0u8; 4096];
    while matches!(sock.read(&mut buf).await, Ok(n) if n > 0) {}
}

#[test]
fn the_end_of_a_forwarded_response_is_written_when_the_stream_stalls_near_its_end() {
    run(async {
        const LEN: usize = 100_000;
        let up = Raw::start(|sock, seen| answering_at_once(sock, seen, LEN)).await;
        let cfg = ProxyConfig {
            max_body: 1 << 20,
            inspect_body: 512,
            max_body_wire: 4 << 20,
            lingering_timeout: Duration::from_millis(50),
            ..kept()
        };
        let rig = Rig::with(cfg, Mode::Answer(ALLOW), &ForwardConfig::of(&[up.addr])).await;
        // The body of the request is declared and mostly not sent, so the upstream answers before it is read.
        let mut request = format!(
            "POST /p HTTP/1.1\r\nHost: h\r\nContent-Type: {FORM}\r\nContent-Length: 100000\r\n\r\n"
        )
        .into_bytes();
        request.extend(pattern(2000));
        let whole = Some((200, LEN, pattern(LEN)));
        let all = served(&rig, &request, usize::MAX).await;
        assert!(answer_of(&all, false) == whole);
        // The stream stalls 2000 bytes before the end of the response, which hyper holds when it has the last of it.
        let got = served(&rig, &request, all.len() - 2000).await;
        assert!(
            answer_of(&got, false) == whole,
            "the response is not whole: {} of {} bytes",
            got.len(),
            all.len()
        );
        rig.finish(tokio::spawn(async {})).await;
    });
}

#[test]
fn the_101_is_written_whole_before_the_tunnel_when_the_stream_stalls_in_it() {
    run(async {
        let up = Raw::start(accepting).await;
        let rig = Rig::with(
            kept(),
            Mode::Answer(ALLOW),
            &streaming(up.addr, stream(300, 5_000, true)),
        )
        .await;
        // The first bytes of the tunnel come with the handshake.
        let mut request = handshake("/ws/chat", "websocket");
        request.extend_from_slice(b"first");
        let got = served(&rig, &request, 50).await;
        let end = got.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
        let head = parse_response(&got[..end]);
        assert_eq!(head.status, 101);
        assert_eq!(&got[end..], b"first");
        rig.finish(tokio::spawn(async {})).await;
    });
}
