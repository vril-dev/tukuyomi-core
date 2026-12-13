//! The exchange is tried against a receiver that is made here: a TLS server on a loopback port, with a certificate of
//! an authority that the test made. The address is the one that the test gives to `post`, as `Endpoint::address` would
//! give it after its checks; those checks are tried in `endpoint`.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs::default_provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use super::*;
use crate::admin::file_store::tests::scratch;
use crate::forward::tls::tests::{Pair, Pki};
use crate::run::signals::tests::runtime;

/// What the receiver does with a request.
#[derive(Clone)]
struct Script {
    /// The bytes it writes once it has read the request: the whole answer, or the head of one.
    reply: Vec<u8>,
    /// Bytes that it writes after the reply, over and over, until the other end is gone.
    flood: bool,
    /// It reads the request and says nothing.
    silent: bool,
    /// It does not even answer the handshake.
    stall: bool,
}

impl Script {
    fn said(reply: &str) -> Script {
        Script {
            reply: reply.as_bytes().to_vec(),
            flood: false,
            silent: false,
            stall: false,
        }
    }

    fn ok() -> Script {
        Script::said("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    }
}

/// A request as the receiver read it.
#[derive(Clone, Debug)]
struct Seen {
    head: String,
    body: Vec<u8>,
}

struct Receiver {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<Seen>>>,
    /// Closed when the connection is gone: the number of connections that ended with the other end's close.
    ended: Arc<Mutex<usize>>,
}

fn server_config(pair: &Pair) -> Arc<ServerConfig> {
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&pair.cert)
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_file(&pair.key).unwrap();
    Arc::new(
        ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .unwrap(),
    )
}

/// The index of the end of the head in `bytes`.
fn head_end(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|at| at + 4)
}

async fn receive(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    script: Script,
    seen: Arc<Mutex<Vec<Seen>>>,
    ended: Arc<Mutex<usize>>,
) {
    if script.stall {
        let _keep = stream;
        tokio::time::sleep(Duration::from_secs(60)).await;
        return;
    }
    let Ok(mut tls) = acceptor.accept(stream).await else {
        return;
    };
    let mut bytes = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(end) = head_end(&bytes) {
            break end;
        }
        match tls.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&bytes[..end]).into_owned();
    let length = head
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length: ")?
                .parse::<usize>()
                .ok()
        })
        .unwrap_or(0);
    while bytes.len() < end + length {
        match tls.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
        }
    }
    seen.lock().unwrap().push(Seen {
        head,
        body: bytes[end..end + length].to_vec(),
    });
    if script.silent {
        tokio::time::sleep(Duration::from_secs(60)).await;
        return;
    }
    if tls.write_all(&script.reply).await.is_err() {
        return;
    }
    let _ = tls.flush().await;
    if script.flood {
        let block = [b'x'; 8192];
        // The other end is not going to read it: the write ends when the connection is closed.
        while tls.write_all(&block).await.is_ok() {}
        *ended.lock().unwrap() += 1;
    }
}

/// A receiver with the certificate for `sans` of `pki`.
async fn receiver(pki: &Pki, sans: &[&str], script: Script) -> Receiver {
    let pair = pki.issue("receiver", sans);
    let acceptor = TlsAcceptor::from(server_config(&pair));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let ended = Arc::new(Mutex::new(0));
    let (s, e) = (seen.clone(), ended.clone());
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(receive(
                stream,
                acceptor.clone(),
                script.clone(),
                s.clone(),
                e.clone(),
            ));
        }
    });
    Receiver {
        address,
        seen,
        ended,
    }
}

fn named(text: &str) -> ServerName<'static> {
    ServerName::try_from(text.to_owned()).unwrap()
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

/// Posts the body `{"a":1}` to `address` as the host `name`.
async fn send(
    pki: &Pki,
    address: SocketAddr,
    name: &str,
    fields: &[(&'static str, &str)],
    deadline: Instant,
) -> Result<u16, Fault> {
    let connector = connector(&pki.ca()).unwrap();
    let name = named(name);
    post(
        &connector,
        &Destination {
            address,
            name: &name,
            authority: "hooks.example",
            target: "/in/1?k=v",
        },
        &Post {
            content_type: "application/json",
            fields,
            body: Bytes::from_static(br#"{"a":1}"#),
        },
        deadline,
    )
    .await
}

#[test]
fn a_post_is_sent_once_to_the_address_with_the_fields_and_the_body_and_a_2xx_is_the_delivery() {
    runtime().block_on(async {
        let pki = Pki::new();
        for reply in [
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
            "HTTP/1.1 204 No Content\r\n\r\n",
            "HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
            "HTTP/1.1 299 Odd\r\nContent-Length: 0\r\n\r\n",
        ] {
            let status: u16 = reply[9..12].parse().unwrap();
            let server = receiver(&pki, &["DNS:hooks.example"], Script::said(reply)).await;
            let sent = send(
                &pki,
                server.address,
                "hooks.example",
                &[
                    ("x-tukuyomi-timestamp", "1800000000"),
                    ("x-tukuyomi-signature", "v1=ab"),
                ],
                soon(),
            )
            .await;
            assert_eq!(sent, Ok(status), "{reply:.20}");
            let seen = server.seen.lock().unwrap();
            assert_eq!(seen.len(), 1);
            let head = seen[0].head.to_ascii_lowercase();
            assert!(head.starts_with("post /in/1?k=v http/1.1\r\n"), "{head}");
            for line in [
                "host: hooks.example",
                "content-type: application/json",
                "content-length: 7",
                "connection: close",
                "x-tukuyomi-timestamp: 1800000000",
                "x-tukuyomi-signature: v1=ab",
            ] {
                assert!(
                    head.contains(&format!("\r\n{line}\r\n")),
                    "{line} in {head}"
                );
            }
            assert_eq!(seen[0].body, br#"{"a":1}"#);
            // Nothing that was not asked for: no cookie, no credential, no `Expect`.
            for absent in ["cookie", "authorization", "expect", "proxy-"] {
                assert!(!head.contains(absent), "{absent}");
            }
        }
    });
}

#[test]
fn an_answer_that_is_not_a_2xx_is_a_fault_with_its_status_and_a_redirect_is_not_followed() {
    runtime().block_on(async {
        let pki = Pki::new();
        for status in [300u16, 301, 302, 307, 400, 401, 404, 408, 410, 429, 500, 502, 503, 599] {
            let reply = format!(
                "HTTP/1.1 {status} X\r\nLocation: https://elsewhere.example/\r\nContent-Length: 0\r\n\r\n"
            );
            let server = receiver(&pki, &["DNS:hooks.example"], Script::said(&reply)).await;
            let sent = send(&pki, server.address, "hooks.example", &[], soon()).await;
            assert_eq!(sent, Err(Fault::Http(status)), "{status}");
            assert_eq!(server.seen.lock().unwrap().len(), 1, "{status}");
        }
        for reply in [
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: x\r\nConnection: Upgrade\r\n\r\n",
            "HTTP/1.1 600 Odd\r\nContent-Length: 0\r\n\r\n",
        ] {
            let server = receiver(&pki, &["DNS:hooks.example"], Script::said(reply)).await;
            let sent = send(&pki, server.address, "hooks.example", &[], soon()).await;
            assert_eq!(sent, Err(Fault::InvalidResponse), "{reply:.20}");
        }
    });
}

#[test]
fn the_certificate_has_to_fit_the_name_and_the_authority_and_an_address_is_checked_as_an_address() {
    runtime().block_on(async {
        let pki = Pki::new();
        let other = Pki::new();
        let server = receiver(&pki, &["DNS:hooks.example"], Script::ok()).await;
        assert_eq!(
            send(&pki, server.address, "hooks.example", &[], soon()).await,
            Ok(200)
        );
        // Another name, an authority that did not sign it, and no handshake that completes.
        assert_eq!(
            send(&pki, server.address, "other.example", &[], soon()).await,
            Err(Fault::Tls)
        );
        assert_eq!(
            send(&other, server.address, "hooks.example", &[], soon()).await,
            Err(Fault::Tls)
        );
        assert_eq!(server.seen.lock().unwrap().len(), 1);
        // An address in the certificate is the name of a URL that is an address.
        let by_address = receiver(&pki, &["IP:127.0.0.1"], Script::ok()).await;
        assert_eq!(
            send(&pki, by_address.address, "127.0.0.1", &[], soon()).await,
            Ok(200)
        );
        assert_eq!(
            send(&pki, by_address.address, "hooks.example", &[], soon()).await,
            Err(Fault::Tls)
        );
    });
}

#[test]
fn the_head_has_at_most_64_fields_and_64_kib_and_all_that_is_read_is_at_most_192_kib() {
    runtime().block_on(async {
        let pki = Pki::new();
        let fields = |n: usize| {
            let lines: String = (0..n).map(|i| format!("X-F{i}: v\r\n")).collect();
            format!("HTTP/1.1 200 OK\r\n{lines}Content-Length: 0\r\n\r\n")
        };
        // 63 fields and the length make 64; one more is too many.
        for (n, ok) in [(63, true), (64, false)] {
            let server = receiver(&pki, &["DNS:hooks.example"], Script::said(&fields(n))).await;
            let sent = send(&pki, server.address, "hooks.example", &[], soon()).await;
            assert_eq!(sent.is_ok(), ok, "{n}");
            if !ok {
                assert_eq!(sent, Err(Fault::InvalidResponse));
            }
        }
        // A head of 64 KiB is taken and one byte more is not.
        let head_of = |total: usize| {
            let fixed = "HTTP/1.1 200 OK\r\nX-Big: \r\nContent-Length: 0\r\n\r\n".len();
            let head = format!(
                "HTTP/1.1 200 OK\r\nX-Big: {}\r\nContent-Length: 0\r\n\r\n",
                "a".repeat(total - fixed)
            );
            assert_eq!(head.len(), total);
            head
        };
        let server = receiver(&pki, &["DNS:hooks.example"], Script::said(&head_of(65_536))).await;
        assert_eq!(
            send(&pki, server.address, "hooks.example", &[], soon()).await,
            Ok(200)
        );
        let server = receiver(&pki, &["DNS:hooks.example"], Script::said(&head_of(65_537))).await;
        assert_eq!(
            send(&pki, server.address, "hooks.example", &[], soon()).await,
            Err(Fault::InvalidResponse)
        );
        // Answers that come before the last one count as well: four of 60 KiB are more than 192 KiB.
        let interim = format!(
            "HTTP/1.1 102 Processing\r\nX-Big: {}\r\n\r\n",
            "a".repeat(60 * 1024)
        );
        let reply = format!(
            "{}HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            interim.repeat(4)
        );
        let server = receiver(&pki, &["DNS:hooks.example"], Script::said(&reply)).await;
        let sent = send(&pki, server.address, "hooks.example", &[], soon()).await;
        assert_eq!(sent, Err(Fault::InvalidResponse));
    });
}

#[test]
fn a_body_that_goes_on_is_not_read_and_the_connection_is_closed_with_the_answer() {
    runtime().block_on(async {
        let pki = Pki::new();
        let mut script = Script::said("HTTP/1.1 200 OK\r\nContent-Length: 1073741824\r\n\r\n");
        script.flood = true;
        let server = receiver(&pki, &["DNS:hooks.example"], script).await;
        let begun = std::time::Instant::now();
        assert_eq!(
            send(&pki, server.address, "hooks.example", &[], soon()).await,
            Ok(200)
        );
        assert!(begun.elapsed() < Duration::from_secs(5));
        // The receiver finds the connection closed: its writes fail.
        for _ in 0..300 {
            if *server.ended.lock().unwrap() == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the connection was not closed");
    });
}

#[test]
fn the_answer_is_judged_by_its_status_alone_and_what_hyper_cannot_read_as_a_head_is_no_answer() {
    runtime().block_on(async {
        let pki = Pki::new();
        // The lengths and the codings are of no use to a program that reads no body and uses the connection once:
        // a receiver that answers 204 with `Content-Length: 0`, or 200 with a length that its body does not have, has
        // delivered.
        for (status, fields, want) in [
            ("HTTP/1.1 204 No Content", "Content-Length: 0\r\n", Ok(204)),
            (
                "HTTP/1.1 204 No Content",
                "Transfer-Encoding: chunked\r\n",
                Ok(204),
            ),
            ("HTTP/1.1 200 OK", "Content-Length: 5\r\n", Ok(200)),
            (
                "HTTP/1.1 200 OK",
                "Content-Length: 5\r\nTransfer-Encoding: chunked\r\n",
                Ok(200),
            ),
            (
                "HTTP/1.1 200 OK",
                "Content-Length: 0\r\nContent-Length: 0\r\n",
                Ok(200),
            ),
            (
                "HTTP/1.1 200 OK",
                "Transfer-Encoding: gzip, chunked\r\n",
                Ok(200),
            ),
            ("HTTP/1.1 200 OK", "", Ok(200)),
            ("HTTP/1.0 200 OK", "Content-Length: 0\r\n", Ok(200)),
            (
                "HTTP/1.1 404 Not Found",
                "Content-Length: 5\r\n",
                Err(Fault::Http(404)),
            ),
            (
                "HTTP/1.1 503 Busy",
                "Transfer-Encoding: chunked\r\n",
                Err(Fault::Http(503)),
            ),
            // What hyper refuses to read is no answer.
            (
                "HTTP/1.1 200 OK",
                "Content-Length: 0\r\nContent-Length: 5\r\n",
                Err(Fault::InvalidResponse),
            ),
            (
                "HTTP/1.1 200 OK",
                "Content-Length: -1\r\n",
                Err(Fault::InvalidResponse),
            ),
            (
                "HTTP/1.1 200 OK",
                "Content-Length: 18446744073709551616\r\n",
                Err(Fault::InvalidResponse),
            ),
        ] {
            let reply = format!("{status}\r\n{fields}\r\n");
            let server = receiver(&pki, &["DNS:hooks.example"], Script::said(&reply)).await;
            let sent = send(&pki, server.address, "hooks.example", &[], soon()).await;
            assert_eq!(sent, want, "{status} {fields:?}");
        }
    });
}

/// A server that takes the connection and does what `serve` says with it before it has said a word of TLS.
async fn plain(
    serve: fn(TcpStream) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(serve(stream));
        }
    });
    address
}

#[test]
fn a_connection_that_is_closed_in_the_handshake_may_pass_and_a_protocol_that_does_not_fit_does_not()
{
    runtime().block_on(async {
        let pki = Pki::new();
        // Closed at once, and closed after a part of a record: the other end went away, which may pass.
        let closed = plain(|stream| Box::pin(async move { drop(stream) })).await;
        assert_eq!(
            send(&pki, closed, "hooks.example", &[], soon()).await,
            Err(Fault::Connect)
        );
        let cut = plain(|mut stream| {
            Box::pin(async move {
                let _ = stream.write_all(&[0x16, 0x03, 0x03, 0x00]).await;
            })
        })
        .await;
        assert_eq!(
            send(&pki, cut, "hooks.example", &[], soon()).await,
            Err(Fault::Connect)
        );
        // Something that is not TLS at all, and a server that speaks HTTP in plain: no certificate can be checked.
        let junk = plain(|mut stream| {
            Box::pin(async move {
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
                let _ = stream.shutdown().await;
            })
        })
        .await;
        assert_eq!(
            send(&pki, junk, "hooks.example", &[], soon()).await,
            Err(Fault::Tls)
        );
    });
}

#[test]
fn the_time_of_the_attempt_ends_a_connection_that_does_not_complete_and_an_answer_that_does_not_come()
 {
    runtime().block_on(async {
        let pki = Pki::new();
        let mut script = Script::ok();
        script.stall = true;
        let server = receiver(&pki, &["DNS:hooks.example"], script).await;
        let end = Instant::now() + Duration::from_millis(300);
        let begun = std::time::Instant::now();
        assert_eq!(
            send(&pki, server.address, "hooks.example", &[], end).await,
            Err(Fault::Timeout)
        );
        assert!(begun.elapsed() < Duration::from_secs(3));
        let mut script = Script::ok();
        script.silent = true;
        let server = receiver(&pki, &["DNS:hooks.example"], script).await;
        let end = Instant::now() + Duration::from_millis(300);
        assert_eq!(
            send(&pki, server.address, "hooks.example", &[], end).await,
            Err(Fault::Timeout)
        );
        assert_eq!(server.seen.lock().unwrap().len(), 1);
    });
}

#[test]
fn a_port_with_nothing_is_a_connection_that_failed_and_a_body_over_4_kib_is_not_sent() {
    runtime().block_on(async {
        let pki = Pki::new();
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            listener.local_addr().unwrap()
        };
        assert_eq!(
            send(&pki, closed, "hooks.example", &[], soon()).await,
            Err(Fault::Connect)
        );
        let connector = connector(&pki.ca()).unwrap();
        let name = named("hooks.example");
        let to = Destination {
            address: closed,
            name: &name,
            authority: "hooks.example",
            target: "/",
        };
        let body = |n: usize| Post {
            content_type: "application/json",
            fields: &[],
            body: Bytes::from(vec![b'x'; n]),
        };
        // 4096 bytes are sent (to a port that says no); 4097 are not sent at all.
        assert_eq!(
            post(&connector, &to, &body(4096), soon()).await,
            Err(Fault::Connect)
        );
        assert_eq!(
            post(&connector, &to, &body(4097), soon()).await,
            Err(Fault::Local)
        );
    });
}

#[test]
fn the_file_of_authorities_has_to_be_usable_and_nothing_else_is_trusted() {
    let pki = Pki::new();
    let dir = scratch();
    let file = |name: &str, bytes: &[u8]| {
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    };
    assert!(connector(&pki.ca()).is_ok());
    assert!(connector(&file("none.pem", b"")).is_err());
    let junk = b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    assert!(connector(&file("junk.pem", junk)).is_err());
    assert!(connector(&dir.path().join("missing")).is_err());
}

#[test]
fn a_fault_has_the_word_of_its_kind_and_the_judge_knows_the_statuses() {
    for (fault, word) in [
        (Fault::Dns, "dns"),
        (Fault::Address, "address"),
        (Fault::Connect, "connect"),
        (Fault::Tls, "tls"),
        (Fault::Timeout, "timeout"),
        (Fault::Http(404), "http"),
        (Fault::InvalidResponse, "invalid_response"),
        (Fault::Local, "local"),
    ] {
        assert_eq!(fault.word(), word);
    }
    for (status, want) in [
        (199, Err(Fault::InvalidResponse)),
        (200, Ok(200)),
        (299, Ok(299)),
        (300, Err(Fault::Http(300))),
        (599, Err(Fault::Http(599))),
        (600, Err(Fault::InvalidResponse)),
    ] {
        assert_eq!(judge(status), want, "{status}");
    }
}
