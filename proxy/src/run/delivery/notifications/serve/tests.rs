use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::super::Endpoint;
use super::super::sample::Observed;
use super::super::snapshot::Found;
use super::super::webhook::Form;
use super::*;
use crate::admin::file_store::tests::scratch;
use crate::config::Format;
use crate::forward::tls::tests::Pki;
use crate::run::signals::tests::runtime;

fn page(body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

/// A proxy that is ready, whose counter of the blocks goes up by `step` at every look at `/metrics`.
async fn proxy(step: u64) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let blocks = Arc::new(AtomicU64::new(1_000));
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let blocks = blocks.clone();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut chunk = [0u8; 512];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&chunk[..n]),
                    }
                }
                let reply = if head.starts_with(b"GET /readyz ") {
                    page("ready")
                } else {
                    let block = blocks.fetch_add(step, Ordering::SeqCst);
                    page(&format!(
                        "tukuyomi_start_time_seconds 1800000000\ntukuyomi_inspector_up 1\n\
                         tukuyomi_waf_rule_hits_total{{decision=\"block\"}} {block}\n\
                         tukuyomi_policy_refusals_total{{policy=\"access\"}} 0\n\
                         tukuyomi_policy_refusals_total{{policy=\"rate_limit\"}} 0\n"
                    ))
                };
                let _ = stream.write_all(&reply).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    address
}

/// The way to a webhook whose name leads to the address of a host of the network: no attempt connects, and each ends
/// with the kind `address` before it connects.
fn hook(pki: &Pki) -> Hook {
    let format = Format::Slack;
    Hook {
        endpoint: Endpoint::parse(b"https://hooks.example/in").unwrap(),
        form: Form::of(&format, None).unwrap(),
        connector: crate::run::delivery::https::connector(&pki.ca()).unwrap(),
        own: Vec::new(),
    }
}

fn private(_: &str) -> io::Result<Vec<SocketAddr>> {
    Ok(vec!["10.1.2.3:443".parse().unwrap()])
}

fn open(dir: &Path) -> Arc<Dir> {
    Arc::new(Dir::open(dir, crate::run::host::fs_uid().unwrap()).unwrap())
}

fn judge() -> Judge {
    Judge {
        steps: 1,
        active: 3,
        escalated: 100,
        cooldown: Duration::from_secs(60),
    }
}

/// Runs `serve` for `run` against a proxy whose counter goes up by `step` at each look (none: a port with nothing)
/// and then stops it; gives what the state file says, the lines of the log and the time it took.
fn served(
    step: Option<u64>,
    resolve: super::super::super::endpoint::Resolve,
    run: Duration,
) -> (Stored, Vec<String>, Duration) {
    served_with(
        step,
        resolve,
        run,
        crate::run::delivery::notifications::snapshot::write,
    )
}

/// The same with the way that the state is written given.
fn served_with(
    step: Option<u64>,
    resolve: super::super::super::endpoint::Resolve,
    run: Duration,
    write: Write,
) -> (Stored, Vec<String>, Duration) {
    served_by(
        step,
        resolve,
        async move { tokio::time::sleep(run).await },
        write,
    )
}

/// The same with the stop that is given: the end of `stop`.
fn served_by(
    step: Option<u64>,
    resolve: super::super::super::endpoint::Resolve,
    stop: impl Future<Output = ()>,
    write: Write,
) -> (Stored, Vec<String>, Duration) {
    let (pki, dir) = (Pki::new(), scratch());
    let (log, lines) = crate::log::recording();
    let hook = hook(&pki);
    let lookup = Lookup::new(resolve);
    let notify = ServiceNotify::new(None, &log);
    let begun = std::time::Instant::now();
    runtime().block_on(async {
        let listen = match step {
            Some(step) => proxy(step).await,
            None => {
                let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                listener.local_addr().unwrap()
            }
        };
        let plan = Plan {
            listen,
            judge: judge(),
            every: Duration::from_millis(40),
            dir: open(dir.path()),
            write,
            grace: Duration::from_secs(5),
        };
        let mut stop = pin!(stop);
        serve(&hook, &lookup, &plan, &notify, &log, stop.as_mut()).await;
    });
    let took = begun.elapsed();
    let uid = crate::run::host::fs_uid().unwrap();
    let Ok(Found::Stored(stored)) = crate::run::delivery::snapshot::read(dir.path(), uid) else {
        panic!("a state that the admin process reads");
    };
    let lines = lines
        .take()
        .iter()
        .filter_map(|record| record["line"].as_str().map(str::to_owned))
        .collect();
    (stored, lines, took)
}

#[test]
fn a_change_that_is_seen_is_a_notice_that_is_sent_and_its_end_is_in_the_state_file() {
    let (stored, lines, _) = served(Some(5), private, Duration::from_millis(700));
    // The refusals went up by 5 in each round of 40 ms: the alert is active, and the one notice ended for good.
    assert_eq!(stored.phase, Phase::Stopped);
    assert_eq!(stored.status, Some("normal"));
    assert_eq!(stored.inspector, Some("up"));
    assert_eq!(stored.refusals, Some("active"));
    assert_eq!((stored.failed, stored.dropped, stored.waiting), (1, 0, 0));
    assert_eq!(stored.last.map(|(_, word)| word), Some("address"));
    assert!(
        lines
            .iter()
            .any(|line| line.contains("notifications: a notice was not delivered: address"))
    );
    // No line of the log says what was sent, to where, or from what.
    for line in &lines {
        for hidden in ["hooks.example", "10.1.2.3", "Tukuyomi recorded"] {
            assert!(!line.contains(hidden), "{line}");
        }
    }
}

#[test]
fn a_proxy_that_cannot_be_read_is_a_status_that_cannot_be_read_after_two_rounds() {
    let (stored, _, _) = served(None, private, Duration::from_millis(500));
    assert_eq!(stored.status, Some("unreadable"));
    // What was read before is not said while the status is not normal.
    assert_eq!((stored.inspector, stored.refusals), (None, None));
    assert_eq!(stored.failed, 1);
}

static LOOKING: AtomicBool = AtomicBool::new(false);
static LOOKED: AtomicU64 = AtomicU64::new(0);

/// A lookup that fails with a kind that is tried again, after 200 ms, and that says that it has begun.
fn failing_lookup(_: &str) -> io::Result<Vec<SocketAddr>> {
    LOOKED.fetch_add(1, Ordering::SeqCst);
    LOOKING.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(200));
    Err(io::Error::other("no answer"))
}

/// Ends when the lookup has begun, or after 5 seconds.
async fn until_looking() {
    let begun = std::time::Instant::now();
    while !LOOKING.load(Ordering::SeqCst) && begun.elapsed() < Duration::from_secs(5) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

static WRITING: AtomicU64 = AtomicU64::new(0);
static MOST_AT_ONCE: AtomicU64 = AtomicU64::new(0);
static WRITES: AtomicU64 = AtomicU64::new(0);

/// A write that takes 300 ms, and counts the writes that are under way at once.
fn slow_write(dir: &Path, bytes: &[u8]) -> io::Result<()> {
    let now = WRITING.fetch_add(1, Ordering::SeqCst) + 1;
    MOST_AT_ONCE.fetch_max(now, Ordering::SeqCst);
    WRITES.fetch_add(1, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(300));
    let done = crate::run::delivery::notifications::snapshot::write(dir, bytes);
    WRITING.fetch_sub(1, Ordering::SeqCst);
    done
}

#[test]
fn a_stop_waits_for_the_attempt_and_the_write_that_run_and_does_not_try_again() {
    // The stop comes when the lookup of the notice has begun, and a kind of fault that is tried again ends it 200 ms
    // later, while a write of the state that takes 300 ms is under way too. Every write takes 300 ms, and the
    // observations come every 40 ms: what is to be written waits for the one that runs, and is only the last of it.
    let (stored, _, took) = served_by(Some(5), failing_lookup, until_looking(), slow_write);
    // The attempt ended with its kind and was not made again, though it is one that is tried again.
    assert_eq!(LOOKED.load(Ordering::SeqCst), 1);
    assert_eq!(stored.phase, Phase::Stopped);
    assert_eq!((stored.failed, stored.waiting), (1, 0));
    assert_eq!(stored.last.map(|(_, word)| word), Some("dns"));
    // The writes never ran two at once, and there were fewer of them than events: the ones that came while a write
    // ran were made into one.
    assert_eq!(MOST_AT_ONCE.load(Ordering::SeqCst), 1);
    assert!(
        WRITES.load(Ordering::SeqCst) < 12,
        "{}",
        WRITES.load(Ordering::SeqCst)
    );
    assert!(took < Duration::from_secs(4), "{took:?}");
}

static STICK: AtomicBool = AtomicBool::new(false);
static RELEASE: AtomicBool = AtomicBool::new(false);

/// Lets the write of the test go when it is dropped, whatever ends the test, so that a failed test ends.
struct Release;

impl Drop for Release {
    fn drop(&mut self) {
        RELEASE.store(true, Ordering::SeqCst);
    }
}

/// A write that does not end, once `STICK` is set, before `RELEASE` is (or 10 seconds are over).
fn stuck_write(dir: &Path, bytes: &[u8]) -> io::Result<()> {
    let begun = std::time::Instant::now();
    while STICK.load(Ordering::SeqCst)
        && !RELEASE.load(Ordering::SeqCst)
        && begun.elapsed() < Duration::from_secs(10)
    {
        std::thread::sleep(Duration::from_millis(5));
    }
    crate::run::delivery::notifications::snapshot::write(dir, bytes)
}

#[test]
fn a_write_that_is_not_over_when_the_stop_gives_up_keeps_the_lock_of_the_directory_until_it_ends() {
    let (pki, dir) = (Pki::new(), scratch());
    let (log, _) = crate::log::recording();
    let (hook, lookup, notify) = (
        hook(&pki),
        Lookup::new(private),
        ServiceNotify::new(None, &log),
    );
    let uid = crate::run::host::fs_uid().unwrap();
    // The runtime is made first, so that it goes last: see `Release`.
    let runtime = runtime();
    let _release = Release;
    let plan = Plan {
        listen: "127.0.0.1:9".parse().unwrap(),
        judge: judge(),
        every: Duration::from_millis(40),
        dir: open(dir.path()),
        write: stuck_write,
        grace: Duration::from_millis(100),
    };
    runtime.block_on(async {
        // The writes stick from the stop on, and the time that the stop gives is over long before they end.
        let mut stop = pin!(async {
            tokio::time::sleep(Duration::from_millis(150)).await;
            STICK.store(true, Ordering::SeqCst);
        });
        serve(&hook, &lookup, &plan, &notify, &log, stop.as_mut()).await;
    });
    // The process leaves without waiting for the thread that writes.
    runtime.shutdown_background();
    drop(plan);
    assert_eq!(
        Dir::open(dir.path(), uid).err(),
        Some("another notifications process holds the lock")
    );
    RELEASE.store(true, Ordering::SeqCst);
    // The write ends, and the lock goes back with it.
    let mut free = false;
    for _ in 0..400 {
        if Dir::open(dir.path(), uid).is_ok() {
            free = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(free, "the lock is given back when the write has ended");
}

static COUNTED: AtomicU64 = AtomicU64::new(0);

/// A write that takes 50 ms, and counts the writes that are begun.
fn counted_write(dir: &Path, bytes: &[u8]) -> io::Result<()> {
    COUNTED.fetch_add(1, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(50));
    crate::run::delivery::notifications::snapshot::write(dir, bytes)
}

#[test]
fn a_write_that_waited_is_not_begun_when_it_is_not_to_be() {
    let (dir, (log, _)) = (scratch(), crate::log::recording());
    let mut writer = Writer::new(open(dir.path()), counted_write);
    let runtime = runtime();
    runtime.block_on(async {
        // One write runs and one waits behind it; the first ends, and the one that waited is told not to begin.
        writer.submit(&first(), &log);
        writer.submit(&first(), &log);
        tokio::time::sleep(Duration::from_millis(300)).await;
        poll_fn(|cx| {
            writer.poll(cx, &log, false);
            Poll::Ready(())
        })
        .await;
    });
    assert_eq!(COUNTED.load(Ordering::SeqCst), 1);
    // It is kept, and the writer is not idle: the stop says so and ends, and no other write is begun.
    assert!(!writer.idle());
}

#[test]
fn the_time_of_the_next_observation_comes_before_the_result_of_the_one_under_way() {
    let (dir, (log, _)) = (scratch(), crate::log::recording());
    let mut writer = Writer::new(open(dir.path()), counted_write);
    let mut stop: Pin<&mut dyn Future<Output = ()>> = pin!(std::future::pending::<()>());
    runtime().block_on(async {
        let mut work = Work {
            sending: None,
            observing: Some(Box::pin(async { Observed::Unreadable })),
            tick: Box::pin(sleep_until(Instant::now())),
            look: Box::pin(sleep_until(Instant::now() + FAR)),
        };
        tokio::time::sleep(Duration::from_millis(5)).await;
        // The result of the round is there and the time of the next one has come: the time is dealt with first, which
        // gives the round up.
        let woken = poll_fn(|cx| work.ready(cx, &mut stop, &mut writer, &log)).await;
        assert!(matches!(woken, Wake::Tick));
        // With the time of the next round far off, the result is taken.
        work.tick = Box::pin(sleep_until(Instant::now() + FAR));
        let woken = poll_fn(|cx| work.ready(cx, &mut stop, &mut writer, &log)).await;
        assert!(matches!(woken, Wake::Seen(Observed::Unreadable)));
    });
}
