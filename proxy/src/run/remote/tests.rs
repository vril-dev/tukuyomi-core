use std::io::{Cursor, Read, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use super::ask::{Fault, Reply, parse};
use super::serve::{Both, Refused, Taken};
use super::*;

static NEXT: AtomicU32 = AtomicU32::new(0);

fn socket_path() -> PathBuf {
    std::env::temp_dir().join(format!(
        "tukuyomi-remote-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Reads one request from `bytes` as the command `allowed` does.
fn taken(bytes: &[u8], allowed: Allowed) -> Result<Taken, Refused> {
    receive(Cursor::new(bytes.to_vec()), allowed)
}

#[test]
fn a_request_line_has_the_forms_of_the_grammar_and_nothing_else() {
    let version = "ab".repeat(32);
    for (line, request) in [
        (format!("issue {version}"), Request::Issue([0xab; 32])),
        ("fetch".to_owned(), Request::Fetch),
        (
            "import 1".to_owned(),
            Request::Import {
                length: 1,
                force: false,
            },
        ),
        (
            "import 8388608 force".to_owned(),
            Request::Import {
                length: 8 << 20,
                force: true,
            },
        ),
    ] {
        assert_eq!(Request::parse(line.as_bytes()), Some(request), "{line}");
        // What the admin process writes is what the command reads.
        assert_eq!(request.line(), format!("{line}\n"));
    }
    // The limit of the list and the first number past it, and the forms that are not a plain number.
    assert!(Request::parse(b"import 8388609").is_none());
    assert!(Request::parse(b"import 0").is_none());
    for bad in [
        "",
        "issue",
        "issue ",
        "fetch ",
        "FETCH",
        "fetch force",
        "import",
        "import ",
        "import  1",
        "import 01",
        "import +1",
        "import -1",
        "import 1.0",
        "import 1 ",
        "import 1 Force",
        "import 1 force ",
        "import 99999999",
        "import 1 force force",
        "issue AB",
        " fetch",
    ] {
        assert!(Request::parse(bad.as_bytes()).is_none(), "{bad:?}");
    }
    for bad in [
        format!("issue {}", "AB".repeat(32)),
        format!("issue {}", "ab".repeat(31)),
        format!("issue {}", "ab".repeat(33)),
        format!("issue {version} "),
        format!("issue  {version}"),
        format!("issue {version}\r"),
    ] {
        assert!(Request::parse(bad.as_bytes()).is_none(), "{bad:?}");
    }
}

#[test]
fn a_command_takes_the_requests_that_it_names_with_the_body_of_an_import() {
    let version = "ab".repeat(32);
    let issue = format!("issue {version}\n");
    let got = taken(issue.as_bytes(), Allowed::Acme).unwrap();
    assert_eq!(
        (got.request, got.body.len()),
        (Request::Issue([0xab; 32]), 0)
    );
    assert_eq!(
        taken(issue.as_bytes(), Allowed::Reputation).err(),
        Some(Refused::Unknown)
    );
    assert_eq!(
        taken(b"fetch\n", Allowed::Acme).err(),
        Some(Refused::Unknown)
    );
    assert_eq!(
        taken(b"fetch\n", Allowed::Reputation).unwrap().request,
        Request::Fetch
    );
    // The body is exactly the length: bytes after it are not read, and a body that is cut short is a fault.
    let got = taken(b"import 5 force\nabcdefgh", Allowed::Reputation).unwrap();
    assert_eq!(
        (got.request, got.body.as_slice()),
        (
            Request::Import {
                length: 5,
                force: true
            },
            &b"abcde"[..]
        )
    );
    assert_eq!(
        taken(b"import 5\nabc", Allowed::Reputation).err(),
        Some(Refused::Cut)
    );
    // No line feed before the input ends, a line of the longest size and one a byte longer, and a line that is nothing.
    assert_eq!(
        taken(b"fetch", Allowed::Reputation).err(),
        Some(Refused::Cut)
    );
    assert_eq!(taken(b"", Allowed::Reputation).err(), Some(Refused::Cut));
    assert_eq!(
        taken(b"\n", Allowed::Reputation).err(),
        Some(Refused::Unknown)
    );
    let line = |n: usize| format!("{}\n", "x".repeat(n));
    assert_eq!(
        taken(line(LINE_MAX - 1).as_bytes(), Allowed::Acme).err(),
        Some(Refused::Unknown)
    );
    assert_eq!(
        taken(line(LINE_MAX).as_bytes(), Allowed::Acme).err(),
        Some(Refused::Unknown)
    );
}

#[test]
fn a_client_that_connects_and_says_nothing_is_let_go_after_five_seconds() {
    let (reader, _writer) = std::io::pipe().unwrap();
    let started = Instant::now();
    assert_eq!(receive(reader, Allowed::Acme).err(), Some(Refused::Late));
    let took = started.elapsed();
    assert!(took >= Duration::from_secs(5), "{took:?}");
    assert!(took < Duration::from_secs(8), "{took:?}");
}

#[test]
fn an_answer_is_its_lines_and_a_last_line_that_names_the_code_and_nothing_else_is_one() {
    let got = parse(b"site a renewed\nacme renew: x\nexit 0\n").unwrap();
    assert_eq!(
        got,
        Reply {
            lines: vec!["site a renewed".to_owned(), "acme renew: x".to_owned()],
            code: 0
        }
    );
    assert_eq!(parse(b"exit 2\n").unwrap().code, 2);
    for bad in [
        &b""[..],
        b"\n",
        b"site a renewed\n",
        b"exit 0",
        b"exit 3\n",
        b"exit 0 \n",
        b"exit  0\n",
        b"exit 0\nsite a failed\n",
        b"a\x00b\nexit 0\n",
        b"a\rb\nexit 0\n",
        b"a\x7fb\nexit 0\n",
        b"caf\xc3\xa9\nexit 0\n",
    ] {
        assert_eq!(parse(bad), Err(Fault::Cut), "{bad:?}");
    }
    // 255 lines and the last one are the most; a line of 1024 bytes is the longest.
    let lines =
        |n: usize, len: usize| format!("{}exit 1\n", format!("{}\n", "x".repeat(len)).repeat(n));
    assert_eq!(parse(lines(255, 3).as_bytes()).unwrap().lines.len(), 255);
    assert_eq!(parse(lines(256, 3).as_bytes()), Err(Fault::Cut));
    assert!(parse(lines(1, 1024).as_bytes()).is_ok());
    assert_eq!(parse(lines(1, 1025).as_bytes()), Err(Fault::Cut));
}

/// A unit for the test: a socket at a new path whose connections `serve` answers, one at a time.
fn unit(serve: impl Fn(Vec<u8>, &mut std::os::unix::net::UnixStream) + Send + 'static) -> PathBuf {
    let path = socket_path();
    let listener = UnixListener::bind(&path).unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut heard = Vec::new();
            let _ = stream.read_to_end(&mut heard);
            serve(heard, &mut stream);
        }
    });
    path
}

#[test]
fn the_admin_side_sends_the_request_and_the_body_then_shuts_down_and_reads_the_answer() {
    let path = unit(|heard, stream| {
        let mut said = heard.clone();
        said.retain(|b| b.is_ascii_graphic() || *b == b' ');
        let _ = writeln!(stream, "heard {}", String::from_utf8_lossy(&said));
        let _ = writeln!(stream, "exit 0");
    });
    let request = Request::Import {
        length: 3,
        force: true,
    };
    let reply = ask(&path, &request, b"abc", Duration::from_secs(5)).unwrap();
    assert_eq!(
        reply,
        Reply {
            lines: vec!["heard import 3 forceabc".to_owned()],
            code: 0
        }
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn the_admin_side_tells_what_is_wrong_by_its_kind() {
    // No unit at the path.
    let none = socket_path();
    assert_eq!(
        ask(&none, &Request::Fetch, b"", Duration::from_secs(2)).err(),
        Some(Fault::Missing)
    );
    // A socket that nobody listens at any more (the file is there).
    let stale = socket_path();
    drop(UnixListener::bind(&stale).unwrap());
    assert_eq!(
        ask(&stale, &Request::Fetch, b"", Duration::from_secs(2)).err(),
        Some(Fault::Missing)
    );
    let _ = std::fs::remove_file(&stale);
    // A unit that closes the connection before it says anything, as `MaxConnections=1` does.
    let busy = unit(|_, _| {});
    assert_eq!(
        ask(&busy, &Request::Fetch, b"", Duration::from_secs(2)).err(),
        Some(Fault::Busy)
    );
    // An answer with no last line.
    let cut = unit(|_, stream| {
        let _ = writeln!(stream, "site a renewed");
    });
    assert_eq!(
        ask(&cut, &Request::Fetch, b"", Duration::from_secs(2)).err(),
        Some(Fault::Cut)
    );
    // An answer over 64 KiB is cut off as it is read.
    let long = unit(|_, stream| {
        let line = format!("{}\n", "x".repeat(1000));
        for _ in 0..80 {
            if stream.write_all(line.as_bytes()).is_err() {
                return;
            }
        }
        let _ = writeln!(stream, "exit 0");
    });
    assert_eq!(
        ask(&long, &Request::Fetch, b"", Duration::from_secs(2)).err(),
        Some(Fault::Cut)
    );
    // A unit that holds the connection and says nothing is waited for the time that was given, and no longer.
    let silent = unit(|_, _| thread::sleep(Duration::from_secs(3)));
    let started = Instant::now();
    assert_eq!(
        ask(&silent, &Request::Fetch, b"", Duration::from_millis(300)).err(),
        Some(Fault::Timeout)
    );
    assert!(started.elapsed() < Duration::from_secs(2));
    for path in [busy, cut, long, silent] {
        let _ = std::fs::remove_file(Path::new(&path));
    }
}

#[test]
fn a_command_in_serve_writes_every_line_to_the_connection_and_to_the_standard_error() {
    let mut both = Both(Vec::new(), Vec::new());
    writeln!(both, "site a failed").unwrap();
    both.write_all(b"exit 1\n").unwrap();
    both.flush().unwrap();
    assert_eq!(both.0, b"site a failed\nexit 1\n");
    assert_eq!(both.1, b"site a failed\nexit 1\n");
    // A write that the standard error does not take changes nothing for the connection.
    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::BrokenPipe.into())
        }
    }
    let mut both = Both(Vec::new(), Broken);
    writeln!(both, "x").unwrap();
    assert_eq!(both.0, b"x\n");
}
