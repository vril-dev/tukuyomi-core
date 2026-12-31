use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::sync::atomic::AtomicU32;
use std::thread::sleep;

use super::*;
use crate::log;

static NEXT: AtomicU32 = AtomicU32::new(0);

fn remote(socket: Option<&Path>) -> Remote {
    Remote::new(socket, Duration::from_secs(5), log::recording().0)
}

/// A unit that answers every connection with `answer`.
fn unit(answer: &'static str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "tukuyomi-run-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let listener = UnixListener::bind(&path).unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { return };
            let mut said = Vec::new();
            let _ = stream.read_to_end(&mut said);
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    path
}

fn task(failed: Arc<Mutex<Vec<&'static str>>>) -> Task {
    Task {
        kind: "issue",
        actor: "ola".to_owned(),
        target: Some("ab".repeat(32)),
        request: Request::Fetch,
        body: Vec::new(),
        failed: Box::new(move |reason| failed.lock().unwrap().push(reason)),
    }
}

fn ended(remote: &Remote) -> Value {
    let by = Instant::now() + Duration::from_secs(10);
    loop {
        let run = remote.last();
        if run["state"] == "ended" {
            return run;
        }
        assert!(Instant::now() < by, "the run did not end: {run}");
        sleep(Duration::from_millis(10));
    }
}

#[test]
fn one_run_holds_the_right_at_a_time_and_a_process_that_stops_gives_none() {
    let remote = remote(None);
    assert!(!remote.configured());
    let seat = remote.seat().ok().unwrap();
    assert_eq!(remote.seat().err().unwrap().status, StatusCode::CONFLICT);
    drop(seat);
    assert!(remote.seat().is_ok());
    remote.interrupt();
    assert_eq!(
        remote.seat().err().unwrap().status,
        StatusCode::SERVICE_UNAVAILABLE
    );
    // Without a socket there is no run, and nothing is kept as one.
    let idle = self::remote(None);
    let seat = idle.seat().ok().unwrap();
    let answer = idle.go(seat, task(Arc::default())).err().unwrap();
    assert_eq!(answer.status, StatusCode::CONFLICT);
    assert_eq!(idle.last(), Value::Null);
    assert!(idle.seat().is_ok());
}

#[test]
fn a_key_is_held_for_its_time_and_the_oldest_of_32_goes_first() {
    let remote = remote(None);
    assert!(remote.held("a").is_none());
    remote.hold("a", Duration::from_millis(100));
    let left = remote.held("a").unwrap();
    assert!(left <= Duration::from_millis(100));
    assert!(remote.held("b").is_none());
    sleep(Duration::from_millis(150));
    assert!(remote.held("a").is_none());
    // A key that is held again is held from the new time, and a 33rd key takes the first one's place.
    for n in 0..33 {
        remote.hold(&format!("k{n}"), Duration::from_secs(60));
    }
    assert!(remote.held("k0").is_none());
    assert!(remote.held("k1").is_some() && remote.held("k32").is_some());
}

#[test]
fn a_run_ends_with_the_word_of_its_code_and_a_run_that_does_not_end_with_done_is_noted() {
    for (answer, result, reason, noted) in [
        ("site a renewed\nexit 0\n", "done", None, None),
        ("site a failed\nexit 1\n", "failed", None, Some("failed")),
        ("acme serve: x\nexit 2\n", "refused", None, Some("refused")),
        ("site a failed\n", "unreachable", Some("cut"), Some("cut")),
    ] {
        let path = unit(answer);
        let remote = remote(Some(&path));
        let failed = Arc::new(Mutex::new(Vec::new()));
        let seat = remote.seat().ok().unwrap();
        let started = remote.go(seat, task(failed.clone())).ok().unwrap();
        assert_eq!(
            (
                &started["kind"],
                &started["actor"],
                &started["state"],
                &started["result"]
            ),
            (
                &json!("issue"),
                &json!("ola"),
                &json!("running"),
                &Value::Null
            )
        );
        let run = ended(&remote);
        assert_eq!(run["result"], json!(result), "{answer}");
        assert_eq!(run["reason"], json!(reason), "{answer}");
        assert_eq!(failed.lock().unwrap().first().copied(), noted, "{answer}");
        if result == "done" {
            assert_eq!(run["lines"], json!(["site a renewed"]));
        }
        // The right to run is back once the end is written.
        assert!(remote.seat().is_ok());
        let _ = std::fs::remove_file(&path);
    }
}
