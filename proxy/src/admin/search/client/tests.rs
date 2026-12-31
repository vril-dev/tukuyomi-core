//! The client against a search process that is a thread of the test on a socket of its own. A test that makes a socket
//! cannot run in a sandbox that refuses one.
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;

use super::*;
use crate::log::search::answer::encode;
use crate::log::search::{Micros, Page, Position, Wire};

struct TestDir(PathBuf);

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> TestDir {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tukuyomi-search-client-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&dir).unwrap();
    TestDir(dir)
}

fn request() -> Request {
    Request::from_wire(&Wire {
        op: "search".to_owned(),
        from: Some("2026-12-30T00:00:00Z".to_owned()),
        to: Some("2026-12-31T00:00:00Z".to_owned()),
        ..Wire::default()
    })
    .unwrap()
}

/// A process that reads the line of the request and gives `bytes` for an answer, or none; the line it read is
/// handed back by the join.
fn serving(path: &Path, bytes: Option<Vec<u8>>) -> thread::JoinHandle<String> {
    let listener = UnixListener::bind(path).unwrap();
    thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut line = Vec::new();
        let mut one = [0u8; 1];
        while sock.read(&mut one).unwrap() == 1 {
            line.push(one[0]);
            if one[0] == b'\n' {
                break;
            }
        }
        if let Some(bytes) = bytes {
            let _ = sock.write_all(&bytes);
        }
        String::from_utf8(line).unwrap()
    })
}

#[test]
fn the_request_goes_out_as_one_line_and_the_page_comes_back() {
    let dir = scratch();
    let path = dir.0.join("search.sock");
    let page = Page {
        lines: vec!["{\"ts\":\"2026-12-30T12:00:00.000Z\"}".to_owned()],
        next: Some(Position {
            ts: Micros::parse("2026-12-30T12:00:00Z").unwrap(),
            id: 4,
        }),
        latest: Micros::parse("2026-12-31T00:00:00Z"),
    };
    let server = serving(&path, Some(encode(&Reply::Page(page.clone()))));
    let searched = Client::new(&path).search(&request());
    assert_eq!(searched, Searched::Page(page));
    assert_eq!(server.join().unwrap(), request().to_line());
}

#[test]
fn a_failure_that_the_process_tells_comes_back_as_it_is() {
    let dir = scratch();
    let path = dir.0.join("search.sock");
    let server = serving(&path, Some(encode(&Reply::Failed(Failure::Timeout))));
    assert_eq!(
        Client::new(&path).search(&request()),
        Searched::Failed(Failure::Timeout)
    );
    server.join().unwrap();
}

#[test]
fn no_process_no_answer_and_an_answer_that_is_not_one_are_told_apart() {
    let dir = scratch();
    let path = dir.0.join("search.sock");
    // No socket at all.
    assert_eq!(Client::new(&path).search(&request()), Searched::Unreachable);
    // A process that closes the connection without an answer.
    let server = serving(&path, None);
    assert_eq!(Client::new(&path).search(&request()), Searched::Unreachable);
    server.join().unwrap();
    std::fs::remove_file(&path).unwrap();
    // An answer that is not the form of one, and one that is longer than any answer.
    for bytes in [
        b"{\"result\":\"ok\"}\n".to_vec(),
        b"hello\n".to_vec(),
        vec![b'x'; ANSWER_MAX + 1],
    ] {
        let server = serving(&path, Some(bytes));
        assert_eq!(Client::new(&path).search(&request()), Searched::Invalid);
        server.join().unwrap();
        std::fs::remove_file(&path).unwrap();
    }
}

#[test]
fn an_answer_that_does_not_come_in_time_is_a_process_that_cannot_be_reached() {
    let dir = scratch();
    let path = dir.0.join("search.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let server = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        // Holds the connection until the client has given up.
        let mut sock = sock;
        let mut rest = Vec::new();
        let _ = sock.read_to_end(&mut rest);
    });
    let mut client = Client::new(&path);
    client.wait = Duration::from_millis(200);
    let began = Instant::now();
    assert_eq!(client.search(&request()), Searched::Unreachable);
    assert!(began.elapsed() < Duration::from_secs(5));
    server.join().unwrap();
}
