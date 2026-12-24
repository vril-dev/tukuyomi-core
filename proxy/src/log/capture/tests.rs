use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::Value;
use tukuyomi_kernel::limits::{HEADER_TOTAL, HEADERS, METHOD, URI};

use super::*;
use crate::config::{CaptureMode, FIXED_MAX, longest_line};

/// A fresh 0700 directory under the temp directory (`TMPDIR`), removed with everything in it when dropped.
struct TestDir(PathBuf);

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> TestDir {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tukuyomi-proxy-capture-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    // A umask can only remove bits; make the mode exactly 0700.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    TestDir(dir)
}

fn config(dir: &Path) -> Capture {
    Capture {
        dir: dir.to_path_buf(),
        file_bytes: 4 << 20,
        files: 2,
        queue_bytes: 4 << 20,
        body_bytes: 1 << 20,
        sync_ms: None,
        requests: CaptureMode::Judged,
        redact_headers: [
            "authorization",
            "proxy-authorization",
            "cookie",
            "set-cookie",
            "x-api-key",
        ]
        .map(String::from)
        .to_vec(),
        redact_body_types: vec!["multipart/form-data".to_string()],
    }
}

fn field(name: &str, value: &[u8]) -> (Bytes, Bytes) {
    (
        Bytes::copy_from_slice(name.as_bytes()),
        Bytes::copy_from_slice(value),
    )
}

/// A request that a rule blocked, with these fields and this body.
fn judged<'a>(headers: &'a [(Bytes, Bytes)], body: &'a [u8]) -> Judged<'a> {
    Judged {
        id: "0123456789abcdef-1",
        conn: 7,
        listener: 0,
        proto: "h1",
        tls: false,
        client: "192.0.2.1".parse().unwrap(),
        verdict: "block",
        rule: 942100,
        matched: Matched::NONE,
        mode: "block",
        engine: "coraza",
        generation: [0xab; 32],
        method: b"POST",
        target: b"/a?b=c",
        headers,
        body,
        cut: false,
        gunzipped: false,
    }
}

/// The copy that the queue holds next.
fn taken(items: &Receiver<Item>) -> Box<Captured> {
    match items.try_recv() {
        Ok(Item::Capture(copy)) => copy,
        _ => panic!("no copy is queued"),
    }
}

/// The line of a copy, parsed.
fn line_of(copy: &Captured) -> Value {
    serde_json::from_str(&encode(copy).expect("a line within the limit")).unwrap()
}

/// The bytes that `text` stands for: a `%XX` is the byte.
fn unescaped(text: &str) -> Vec<u8> {
    let text = text.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < text.len() {
        if text[at] == b'%' {
            let hex = std::str::from_utf8(&text[at + 1..at + 3]).unwrap();
            out.push(u8::from_str_radix(hex, 16).unwrap());
            at += 3;
        } else {
            out.push(text[at]);
            at += 1;
        }
    }
    out
}

#[test]
fn the_text_of_a_request_is_written_so_that_the_bytes_that_were_received_come_back() {
    for (bytes, want) in [
        (&b"/a-b_c.d~z"[..], "/a-b_c.d~z"),
        (&[0x00][..], "%00"),
        (&b" "[..], "%20"),
        (&[0x7f][..], "%7F"),
        (&[0x80][..], "%80"),
        (&b"\""[..], "%22"),
        (&b"\\"[..], "%5C"),
        // The record keeps a `%`; here it is written, so that a received `%80` and a received 0x80 differ.
        (&b"%"[..], "%25"),
        (&b"%80"[..], "%2580"),
        (&[0xe2, 0x80, 0xae][..], "%E2%80%AE"),
    ] {
        assert_eq!(percent(bytes), want, "{bytes:?}");
        assert_eq!(unescaped(&percent(bytes)), bytes);
    }
    let every: Vec<u8> = (0..=255).collect();
    assert_eq!(unescaped(&percent(&every)), every);
}

#[test]
fn the_value_of_a_field_that_is_not_kept_is_never_copied_whatever_the_case_of_its_name() {
    let (captures, items) = open(&config(Path::new("/unused")));
    let headers = [
        field("COOKIE", b"session=secret"),
        field("Accept", b"*/*"),
        field("X-Api-Key", b"secret"),
    ];
    assert!(captures.offer(&judged(&headers, b"")));
    let copy = taken(&items);
    assert_eq!(copy.headers[0], (b"COOKIE".to_vec(), None));
    assert_eq!(copy.headers[2], (b"X-Api-Key".to_vec(), None));
    // What the queue counts is what the copy holds: the names, the one value, the method and the target.
    assert_eq!(
        copy.bytes(),
        "COOKIE".len()
            + "Accept".len()
            + "*/*".len()
            + "X-Api-Key".len()
            + "POST".len()
            + "/a?b=c".len()
    );
    let line = encode(&copy).unwrap();
    assert!(!line.contains("secret"));
    let value: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(
        value["headers"],
        serde_json::json!([
            ["COOKIE", "[REDACTED]"],
            ["Accept", "*/*"],
            ["X-Api-Key", "[REDACTED]"]
        ])
    );
}

#[test]
fn the_body_is_kept_up_to_body_bytes_and_is_marked_when_there_is_more_or_when_it_is_not_kept() {
    let mut config = config(Path::new("/unused"));
    config.body_bytes = 4;
    let (captures, items) = open(&config);
    let copy_of = |request: Judged<'_>| {
        assert!(captures.offer(&request));
        line_of(&taken(&items))
    };
    // At the limit: whole, and no mark. One byte more: the first `body_bytes` bytes, and the mark.
    let line = copy_of(judged(&[], b"abcd"));
    assert_eq!(line["body_base64"], "YWJjZA==");
    assert!(line.get("body_truncated").is_none());
    let line = copy_of(judged(&[], b"abcde"));
    assert_eq!(line["body_base64"], "YWJjZA==");
    assert_eq!(line["body_truncated"], true);
    // A body that goes on after the inspected bytes is marked, whatever its length is.
    let line = copy_of(Judged {
        cut: true,
        ..judged(&[], b"abcd")
    });
    assert_eq!(line["body_truncated"], true);
    // A gzip body decoded.
    let line = copy_of(Judged {
        gunzipped: true,
        ..judged(&[], b"abcd")
    });
    assert_eq!(line["body_gunzipped"], true);
    // No body, no field.
    let line = copy_of(judged(&[], b""));
    for key in [
        "body_base64",
        "body_truncated",
        "body_redacted",
        "body_gunzipped",
    ] {
        assert!(line.get(key).is_none(), "{key}");
    }
    // A type that is not kept, with parameters and in any case: no body, and the mark.
    let kind = [field("content-type", b"Multipart/Form-Data; boundary=x")];
    let line = copy_of(judged(&kind, b"abcd"));
    assert_eq!(line["body_redacted"], true);
    assert!(line.get("body_base64").is_none() && line.get("body_truncated").is_none());
    // A type that only starts like it is kept.
    let kind = [field("Content-Type", b"multipart/form-data-x")];
    let line = copy_of(judged(&kind, b"abcd"));
    assert_eq!(line["body_base64"], "YWJjZA==");
}

#[test]
fn a_body_is_not_kept_when_body_bytes_is_zero_and_that_is_marked() {
    let mut config = config(Path::new("/unused"));
    config.body_bytes = 0;
    let (captures, items) = open(&config);
    assert!(captures.offer(&judged(&[], b"abcd")));
    let copy = taken(&items);
    assert!(copy.body.is_none());
    let line = line_of(&copy);
    assert!(line.get("body_base64").is_none());
    assert_eq!(line["body_truncated"], true);
}

#[test]
fn the_queue_holds_queue_bytes_exactly_and_a_byte_more_is_dropped_and_counted() {
    let headers = [field("Host", b"h")];
    // "POST" + "/a?b=c" + "Host" + "h" + "abc".
    let one = 4 + 6 + 4 + 1 + 3;
    for (limit, fits) in [(2 * one, 2), (2 * one - 1, 1)] {
        let mut config = config(Path::new("/unused"));
        config.queue_bytes = limit;
        let (captures, items) = open(&config);
        let results: Vec<bool> = (0..3)
            .map(|_| captures.offer(&judged(&headers, b"abc")))
            .collect();
        assert_eq!(results.iter().filter(|&&queued| queued).count(), fits);
        assert_eq!(captures.dropped(), u64::try_from(3 - fits).unwrap());
        assert_eq!(captures.counts.held.load(Ordering::Relaxed), fits * one);
        // The writer gives the bytes back when it takes a copy out, and then the next one fits.
        let copy = taken(&items);
        captures.counts.give_bytes(copy.bytes());
        assert_eq!(
            captures.counts.held.load(Ordering::Relaxed),
            (fits - 1) * one
        );
        assert!(captures.offer(&judged(&headers, b"abc")));
    }
}

#[test]
fn a_full_queue_drops_and_counts_and_gives_the_bytes_back() {
    let (captures, items) = open(&config(Path::new("/unused")));
    for _ in 0..CAPTURE_QUEUE {
        assert!(captures.offer(&judged(&[], b"")));
    }
    let held = captures.counts.held.load(Ordering::Relaxed);
    assert!(!captures.offer(&judged(&[], b"")));
    assert_eq!(captures.dropped(), 1);
    assert_eq!(captures.counts.held.load(Ordering::Relaxed), held);
    // A queue without a writer drops too, and a flush marker finds no room.
    drop(items);
    assert!(!captures.offer(&judged(&[], b"")));
    assert!(!captures.flush(Duration::from_millis(10)));
}

#[test]
fn the_longest_copy_makes_a_line_within_the_bound_and_the_limit() {
    let mut config = config(Path::new("/unused"));
    config.queue_bytes = 8 << 20;
    let (captures, items) = open(&config);
    // The most the head can have, every byte of it one that takes three: 64 fields of 384 bytes together, a target
    // of 4096 bytes and a method of 32.
    let headers: Vec<(Bytes, Bytes)> = (0..HEADERS)
        .map(|_| {
            let name = vec![0x80; 8];
            let value = vec![0x80; HEADER_TOTAL / HEADERS - 8];
            (Bytes::from(name), Bytes::from(value))
        })
        .collect();
    let body = vec![0xff; 1 << 20];
    let id = "f".repeat(33);
    let worst = Judged {
        id: &id,
        conn: u64::MAX,
        listener: usize::MAX,
        client: "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap(),
        rule: i64::MAX,
        matched: Matched {
            count: 16,
            ids: [i64::MAX; 16],
            more: true,
            severity: 7,
            score: i32::MAX,
        },
        method: &[0x80; METHOD],
        target: &[0x80; URI],
        cut: true,
        gunzipped: true,
        ..judged(&headers, &body)
    };
    assert!(captures.offer(&worst));
    let copy = taken(&items);
    let line = encode(&copy).expect("the longest copy is within the limit");
    assert!(line.len() <= longest_line(1 << 20), "{}", line.len());
    assert!(longest_line(1 << 20) < CAPTURE_MAX);
    // The part of a line that does not depend on the request text, with every field there is, is within `FIXED_MAX`.
    let fixed = Captured {
        method: Vec::new(),
        target: Vec::new(),
        headers: Vec::new(),
        body: Some(Vec::new()),
        truncated: true,
        redacted: true,
        gunzipped: true,
        ..*copy
    };
    assert!(encode(&fixed).unwrap().len() <= FIXED_MAX);
}

#[test]
fn the_writer_writes_a_line_for_a_copy_and_drops_one_that_is_too_long() {
    let dir = scratch();
    let mut config = config(&dir.0);
    config.body_bytes = 2 << 20;
    config.queue_bytes = 8 << 20;
    let captures = start(&config).unwrap();
    let headers = [field("Cookie", b"secret"), field("Host", b"example.com")];
    let mut request = judged(&headers, b"attack");
    request.matched = Matched {
        count: 1,
        ids: [942101; 16],
        more: false,
        severity: 2,
        score: 5,
    };
    assert!(captures.offer(&request));
    // Its body of 2 MiB makes a line of more than `CAPTURE_MAX`.
    let big = vec![b'a'; 2 << 20];
    assert!(captures.offer(&judged(&headers, &big)));
    assert!(captures.flush(Duration::from_secs(10)));
    assert_eq!((captures.dropped(), captures.write_errors()), (1, 0));
    let text = fs::read_to_string(dir.0.join("capture.log")).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1);
    // `ts` and `type` come first.
    let fields: Vec<&str> = lines[0].splitn(3, ',').collect();
    assert!(fields[0].starts_with("{\"ts\":\""));
    assert_eq!(fields[1], "\"type\":\"capture\"");
    let value: Value = serde_json::from_str(lines[0]).unwrap();
    assert_eq!(value["id"], "0123456789abcdef-1");
    assert_eq!(value["verdict"], "block");
    assert_eq!(value["rule"], 942100);
    assert_eq!(value["rules"], serde_json::json!([942101]));
    assert_eq!(value["severity"], 2);
    assert_eq!(value["score"], 5);
    assert_eq!(value["generation"], "abababababababab");
    assert_eq!(value["method"], "POST");
    assert_eq!(value["target"], "/a?b=c");
    assert_eq!(
        value["headers"],
        serde_json::json!([["Cookie", "[REDACTED]"], ["Host", "example.com"]])
    );
    assert_eq!(value["body_base64"], "YXR0YWNr");
    assert!(!text.contains("secret"));
    let mode = fs::metadata(dir.0.join("capture.log"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
}
