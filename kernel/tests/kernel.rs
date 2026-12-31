//! Public-API tests of the kernel.
//!
//! Without `#[ignore]`: no process and no file system (the paths of the fake configuration are never touched).
//! With `#[ignore = "needs a built inspector"]`: a real inspector. They read `TUKUYOMI_TEST_INSPECTOR`,
//! `TUKUYOMI_TEST_RULES` (the rule bundle directory), `TUKUYOMI_TEST_RULES_SHA256` (the SHA-256 of its
//! `manifest.json`, 64 hex digits) and `TUKUYOMI_TEST_TMP` (the parent of the per-test 0700 roots) and FAIL when
//! one is missing: a skipped real-process test must never look like a pass. Run them with `-- --include-ignored`.
//! The tests of the engine ModSecurity also read `TUKUYOMI_TEST_INSPECTOR_MODSECURITY` (the ModSecurity
//! inspector). They make a generation of that engine from the files of `TUKUYOMI_TEST_RULES`, and take its
//! fingerprint from `sha256sum`.
//!
//! The values below are the test's own choices for this check, not defaults or recommendations. The limits of
//! `Config::check` are written out as numbers on purpose: the constants are not public.

use std::ffi::OsStr;
use std::fs::{self, DirBuilder};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use tukuyomi_kernel::{
    Config, Engine, Failure, Matched, Phase, Reason, Refused, ReqId, Request, Response, Status,
    Supervisor, Verdict, limits,
};

const MS: Duration = Duration::from_millis(1);
const SEC: Duration = Duration::from_secs(1);
/// `MAX_WAIT`, `MAX_TICK`, `MAX_TMP_ROOT` and `codec::MAX_CONCUR_TX` as `Config::check` states them.
const MAX_WAIT: Duration = Duration::from_secs(3600);
const MAX_TICK: Duration = Duration::from_secs(1);
const MAX_TMP_ROOT: usize = 3840;
const MAX_CONCUR_TX: usize = 4;
/// `MAX_RESTARTS` (the most `restarts` that `Config::check` accepts).
const MAX_RESTARTS: u32 = 1000;
/// `codec::MAX_DECLARED` (the largest body the protocol declares).
const MAX_BODY: usize = 1 << 20;
/// `codec::MAX_HEADERS`, `MAX_HDR_VALUE` and `MAX_HDR_TOTAL` (the limits of the headers of one request).
const MAX_HEADERS: usize = 64;
const MAX_HDR_VALUE: usize = 4096;
const MAX_HDR_TOTAL: usize = 24 * 1024;

const URLENCODED: &[u8] = b"application/x-www-form-urlencoded";
const UNAVAILABLE: Verdict = Verdict::Uninspectable(Reason::Unavailable);

/// A configuration that passes `check` and names nothing that exists.
fn fake_config() -> Config {
    Config {
        engine: Engine::Coraza,
        inspector: PathBuf::from("/kernel-test/inspector"),
        rules: PathBuf::from("/kernel-test/rules.conf"),
        rules_sha256: [0; 32],
        tmp_root: PathBuf::from("/kernel-test/tmp"),
        gomaxprocs: 2,
        gomemlimit: 256 << 20,
        slots: 2,
        wait_queue: 4,
        records: 8,
        discard_limit: 8,
        tick: 20 * MS,
        hello_wait: 10 * SEC,
        frame_io: 2900 * MS,
        verdict_wait: 10 * SEC,
        wait_deadline: 20 * SEC,
        closed_wait: 10 * SEC,
        stop_after: 30 * SEC,
        drain_wait: 10 * SEC,
        exit_wait: 10 * SEC,
        kill_grace: 5 * SEC,
        restarts: 0,
        restart_window: 60 * SEC,
    }
}

fn header<'a>(name: &'a [u8], value: &'a [u8]) -> (&'a [u8], &'a [u8]) {
    (name, value)
}

fn request<'a>(
    method: &'a [u8],
    uri: &'a [u8],
    headers: &'a [(&'a [u8], &'a [u8])],
    body: &'a [u8],
) -> Request<'a> {
    Request {
        client_addr: b"192.0.2.1",
        client_port: 40000,
        server_addr: b"192.0.2.2",
        server_port: 80,
        method,
        uri,
        proto: b"HTTP/1.1",
        headers,
        body,
        body_cut: false,
    }
}

/// A response of status 200 that the kernel accepts: the request it answers has a path and a Host, no query.
fn response<'a>(headers: &'a [(&'a [u8], &'a [u8])], body: &'a [u8], status: u16) -> Response<'a> {
    Response {
        client_addr: b"192.0.2.1",
        client_port: 40000,
        server_addr: b"192.0.2.2",
        server_port: 80,
        method: b"GET",
        path: b"/a",
        proto: b"HTTP/1.1",
        host: b"example.test",
        status,
        resp_proto: b"HTTP/1.1",
        headers,
        body,
        body_cut: false,
    }
}

/// The ledger of one Supervisor: what was submitted and every result received, so that the end of a test can
/// check that each submitted request was answered exactly once.
struct Run {
    sup: Supervisor,
    /// Declared after `sup` on purpose: the fields are dropped in declaration order, so the root is removed only
    /// after the Supervisor has stopped its inspector and removed its per-start directory.
    root: Option<TestDir>,
    /// The rules that the test made for itself, held to be removed with the run. Not in `root`, which has to be empty
    /// at the end.
    _rules: Option<TestDir>,
    submitted: Vec<ReqId>,
    got: Vec<(ReqId, Verdict, Matched)>,
}

impl Run {
    fn new(cfg: Config, root: Option<TestDir>) -> Run {
        Run {
            sup: Supervisor::new(cfg)
                .unwrap_or_else(|e| panic!("the test configuration is refused: {e:?}")),
            root,
            _rules: None,
            submitted: Vec::new(),
            got: Vec::new(),
        }
    }

    fn submit(&mut self, req: &Request<'_>) -> ReqId {
        let id = self
            .sup
            .submit(req)
            .unwrap_or_else(|e| panic!("submit was refused: {e:?}"));
        self.submitted.push(id);
        id
    }

    fn submit_response(&mut self, resp: &Response<'_>) -> ReqId {
        let id = self
            .sup
            .submit_response(resp)
            .unwrap_or_else(|e| panic!("submit_response was refused: {e:?}"));
        self.submitted.push(id);
        id
    }

    /// `submit_response` must refuse, and a refusal makes no record.
    fn refused_response(&mut self, resp: &Response<'_>) -> Refused {
        let before = self.sup.status();
        let e = self
            .sup
            .submit_response(resp)
            .expect_err("submit_response must refuse this response");
        assert_eq!(self.sup.status(), before, "a refusal must change nothing");
        e
    }

    /// `submit` must refuse, and a refusal makes no record.
    fn refused(&mut self, req: &Request<'_>) -> Refused {
        let before = self.sup.status();
        let e = self
            .sup
            .submit(req)
            .expect_err("submit must refuse this request");
        assert_eq!(self.sup.status(), before, "a refusal must change nothing");
        e
    }

    /// Polls until `done` holds; fails with the status after one minute.
    fn wait_for(&mut self, what: &str, done: impl Fn(&Run) -> bool) {
        let limit = Instant::now() + 60 * SEC;
        while !done(self) {
            assert!(
                Instant::now() < limit,
                "timed out waiting for {what}: {:?}, got {:?}",
                self.sup.status(),
                self.got
            );
            let got = self.sup.poll(Instant::now() + 50 * MS);
            self.got.extend(got);
        }
    }

    fn wait_results(&mut self, n: usize) {
        self.wait_for("results", |r| r.got.len() >= n);
    }

    fn verdict(&self, id: ReqId) -> Verdict {
        let mut found = self.got.iter().filter(|&&(i, _, _)| i == id);
        let v = found.next().expect("the request has a result").1;
        assert!(found.next().is_none(), "request {id} was answered twice");
        v
    }

    /// Ends the Supervisor and checks the state it must leave: nothing unreaped, no directory, no held slot or
    /// waiting request, an empty test root, and exactly one result for each submitted request. Returns the
    /// status after the shutdown and whether the BYE was received.
    fn finish(mut self) -> (Status, bool) {
        let sd = self.sup.shutdown(Instant::now() + 20 * SEC);
        assert!(sd.exit_confirmed, "an inspector process is left unreaped");
        assert!(sd.dir_removed, "a per-start directory is left");
        assert_eq!(sd.held_left, 0);
        assert_eq!(sd.waiting_left, 0);
        assert_eq!(sd.phase, self.sup.status().phase);
        self.got.extend(sd.results);
        let mut ids: Vec<ReqId> = self.got.iter().map(|&(i, _, _)| i).collect();
        ids.sort_unstable();
        let mut want = self.submitted.clone();
        want.sort_unstable();
        assert_eq!(ids, want, "results differ from what was submitted");
        ids.dedup();
        assert_eq!(ids.len(), want.len(), "a result was delivered twice");
        if let Some(root) = &self.root {
            let left: Vec<_> = fs::read_dir(root.path())
                .expect("the test root is readable")
                .map(|e| e.map(|e| e.file_name()))
                .collect();
            assert!(left.is_empty(), "the test root is not empty: {left:?}");
            fs::remove_dir(root.path()).expect("the empty test root is removed");
        }
        (self.sup.status(), sd.bye)
    }
}

// ---- Without a process ----

#[test]
fn shutdown_before_any_request_decides_the_waiting_request_once() {
    let hs = [header(b"Host", b"example.test")];
    let get = request(b"GET", b"/", &hs, b"");
    let mut sup = Supervisor::new(fake_config()).expect("valid");
    let a = sup.submit(&get).expect("accepted");
    let c = sup.submit(&get).expect("accepted");
    assert_eq!((a, c), (0, 1));
    // A cancel decides at once; an unknown id is ignored.
    sup.cancel(c);
    sup.cancel(99);

    let sd = sup.shutdown(Instant::now());
    let cancelled = Verdict::Uninspectable(Reason::Cancelled);
    assert_eq!(
        sd.results,
        vec![
            (c, cancelled, Matched::NONE),
            (a, UNAVAILABLE, Matched::NONE)
        ]
    );
    assert_eq!(sd.phase, Phase::Stopped);
    assert!(!sd.bye && sd.exit_confirmed && sd.dir_removed);
    assert_eq!((sd.held_left, sd.waiting_left), (0, 0));
    let st = sup.status();
    assert_eq!((st.phase, st.inc, st.restarts), (Phase::Stopped, 1, 0));

    // A second call returns nothing new. After the shutdown a new request is answered at once, and nothing is
    // started.
    assert!(sup.shutdown(Instant::now()).results.is_empty());
    let b = sup.submit(&get).expect("accepted");
    assert_eq!(
        sup.poll(Instant::now()),
        vec![(b, UNAVAILABLE, Matched::NONE)]
    );
    assert_eq!(sup.status().inc, 1);
}

#[test]
fn refused_body_over_the_protocol_limit() {
    let mut run = Run::new(fake_config(), None);
    // The first rule wins: nothing else about this request is right either.
    let big = vec![b'a'; MAX_BODY + 1];
    let r = run.refused(&request(b"GET", b"/", &[], &big));
    assert_eq!(r, Refused::Unsupported("body over the protocol limit"));

    // The limit itself is accepted.
    let cl = MAX_BODY.to_string();
    let hs = [
        header(b"Content-Length", cl.as_bytes()),
        header(b"Content-Type", URLENCODED),
    ];
    let edge = vec![b'a'; MAX_BODY];
    run.submit(&request(b"POST", b"/", &hs, &edge));
    run.finish();
}

#[test]
fn refused_transfer_and_content_encoding() {
    let mut run = Run::new(fake_config(), None);
    let te = [header(b"transfer-ENCODING", b"chunked")];
    let r = run.refused(&request(b"POST", b"/", &te, b""));
    assert_eq!(r, Refused::Unsupported("transfer-encoding"));

    let ce = [header(b"Content-encoding", b"gzip")];
    let r = run.refused(&request(b"POST", b"/", &ce, b""));
    assert_eq!(r, Refused::Unsupported("content-encoding"));

    // Earlier rules win over later ones (the Content-Length is wrong as well).
    let both = [
        header(b"Content-Length", b"9"),
        header(b"Transfer-Encoding", b"chunked"),
    ];
    let r = run.refused(&request(b"POST", b"/", &both, b"a=b"));
    assert_eq!(r, Refused::Unsupported("transfer-encoding"));

    // The coding of a body that goes on is let in as a field: one line that is `chunked` (ASCII case ignored), and no
    // length. The first cases past that are refused as before: the body is not cut, the coding is more than that, it
    // comes twice, or the request names a length as well.
    fn cut<'a>(hs: &'a [(&'a [u8], &'a [u8])]) -> Request<'a> {
        Request {
            body_cut: true,
            ..request(b"POST", b"/", hs, b"a=b")
        }
    }
    let ct = header(b"Content-Type", URLENCODED);
    let transfer = Refused::Unsupported("transfer-encoding");
    run.submit(&cut(&[ct, te[0]]));
    run.submit(&cut(&[ct, header(b"Transfer-Encoding", b"Chunked")]));
    assert_eq!(
        run.refused(&request(b"POST", b"/", &[ct, te[0]], b"a=b")),
        transfer
    );
    let listed = header(b"Transfer-Encoding", b"gzip, chunked");
    assert_eq!(run.refused(&cut(&[ct, listed])), transfer);
    assert_eq!(run.refused(&cut(&[ct, te[0], te[0]])), transfer);
    let len = header(b"Content-Length", b"4");
    assert_eq!(run.refused(&cut(&[ct, te[0], len])), transfer);
    run.finish();
}

#[test]
fn refused_content_length() {
    let mut run = Run::new(fake_config(), None);
    let ct = header(b"Content-Type", URLENCODED);
    let why = Refused::Unsupported("content-length");
    // Not digits, empty, a sign, a number that is not the length of the body.
    let wrong: [&[u8]; 4] = [b"1x", b"", b"+3", b"4"];
    for cl in wrong {
        let hs = [header(b"content-LENGTH", cl), ct];
        assert_eq!(
            run.refused(&request(b"POST", b"/", &hs, b"a=b")),
            why,
            "{cl:?}"
        );
    }
    // Two of them are refused even when both are right, and one with no body to match.
    let two = [
        header(b"Content-Length", b"3"),
        header(b"Content-Length", b"3"),
        ct,
    ];
    assert_eq!(run.refused(&request(b"POST", b"/", &two, b"a=b")), why);
    let one = [header(b"Content-Length", b"1")];
    assert_eq!(run.refused(&request(b"GET", b"/", &one, b"")), why);

    // A right one passes, and so does "0" with no body.
    let zero = [header(b"Content-Length", b"0")];
    run.submit(&request(b"GET", b"/", &zero, b""));
    let hs = [header(b"Content-Length", b"3"), ct];
    run.submit(&request(b"POST", b"/", &hs, b"a=b"));
    run.finish();
}

#[test]
fn a_cut_body_has_bytes_and_a_content_length_that_is_longer_than_them() {
    let mut run = Run::new(fake_config(), None);
    let ct = header(b"Content-Type", URLENCODED);
    fn cut<'a>(hs: &'a [(&'a [u8], &'a [u8])], body: &'a [u8]) -> Request<'a> {
        Request {
            body_cut: true,
            ..request(b"POST", b"/", hs, body)
        }
    }
    // The body goes on, so a cut body without bytes has nothing to stand on.
    assert_eq!(
        run.refused(&cut(&[ct], b"")),
        Refused::Invalid("cut body without bytes")
    );
    // The length is more than the 3 bytes given; the same length or less is not a cut body. A cut body with no
    // length (a chunked one) is taken.
    let why = Refused::Unsupported("content-length");
    for wrong in [b"3".as_slice(), b"2"] {
        let hs = [header(b"Content-Length", wrong), ct];
        assert_eq!(run.refused(&cut(&hs, b"a=b")), why, "{wrong:?}");
    }
    let hs = [header(b"Content-Length", b"4"), ct];
    run.submit(&cut(&hs, b"a=b"));
    run.submit(&cut(&[ct], b"a=b"));
    // A length that is not cut must still be the length of the body.
    let hs = [header(b"Content-Length", b"4"), ct];
    assert_eq!(run.refused(&request(b"POST", b"/", &hs, b"a=b")), why);
    run.finish();
}

#[test]
fn refused_content_type() {
    let mut run = Run::new(fake_config(), None);
    let cl = header(b"Content-Length", b"3");
    let refuse = |run: &mut Run, hs: &[(&[u8], &[u8])]| {
        let r = run.refused(&request(b"POST", b"/", hs, b"a=b"));
        assert_eq!(r, Refused::Unsupported("content-type"), "{hs:?}");
    };
    // None, or two of them, are refused.
    refuse(&mut run, &[cl]);
    let two = [
        cl,
        header(b"Content-Type", URLENCODED),
        header(b"content-type", URLENCODED),
    ];
    refuse(&mut run, &two);
    // A type that is not parsed, or that only starts or ends like one that is.
    let named = |n: usize| [&b"application/"[..], &vec![b'a'; n], b"+json"].concat();
    let too_long = named(123);
    let wrong: [&[u8]; 8] = [
        b"text/plain",
        b"",
        b"application/jsonp",
        b"x/application/json",
        b"application/x-www-form-urlencoded-x",
        b"application/+json",
        b"application/x-www-form-urlencoded+json",
        &too_long,
    ];
    for ct in wrong {
        refuse(&mut run, &[cl, header(b"Content-Type", ct)]);
    }

    // The types Coraza picks a body processor for pass, in any case, with parameters and blanks: the form types,
    // application/json and application/<name>+json with a name of 1 to 122 characters.
    let longest = named(122);
    let right: [&[u8]; 6] = [
        b" Application/X-WWW-Form-URLENCODED ; charset=UTF-8",
        b"multipart/form-data; boundary=x",
        b"\tapplication/json\t ; x=y",
        b"application/vnd.api+json",
        b"application/a+json",
        &longest,
    ];
    for ct in right {
        let hs = [cl, header(b"content-TYPE", ct)];
        run.submit(&request(b"POST", b"/", &hs, b"a=b"));
    }
    // The rule is about a body: a request with none passes whatever it says (a type that no engine reads).
    let hs = [header(b"Content-Type", b"text/plain")];
    run.submit(&request(b"GET", b"/", &hs, b""));
    run.finish();
}

#[test]
fn xml_types_are_taken_for_the_coraza_engine_only() {
    let cl = header(b"Content-Length", b"3");
    let named = |n: usize| [&b"application/"[..], &vec![b'a'; n], b"+xml"].concat();
    let too_long = named(123);
    let longest = named(122);
    // application/xml, text/xml and application/<name>+xml with a name of 1 to 122 characters, in any case, with
    // parameters and blanks.
    let xml: [&[u8]; 6] = [
        b"application/xml",
        b" Text/XML ; charset=UTF-8",
        b"application/soap+xml; action=\"a\"",
        b"application/a+xml",
        b"\tAPPLICATION/vnd.example+XML",
        &longest,
    ];
    // The types that only start or end like one of them, or that the inspector takes for another processor
    // (JSON for a value that starts with application/json, urlencoded for one that starts with the form type).
    let wrong: [&[u8]; 11] = [
        b"application/xml-dtd",
        b"text/xml-extra",
        b"text/x+xml",
        b"image/svg+xml",
        b"application/+xml",
        b"application/a_b+xml",
        b"application/json+xml",
        b"application/JSON-patch+xml",
        b"application/x-www-form-urlencoded+xml",
        b"application/xml+xml+x",
        &too_long,
    ];
    let mut run = Run::new(fake_config(), None);
    for ct in wrong {
        let hs = [cl, header(b"Content-Type", ct)];
        let r = run.refused(&request(b"POST", b"/", &hs, b"a=b"));
        assert_eq!(r, Refused::Unsupported("content-type"), "{ct:?}");
    }
    for ct in xml {
        run.submit(&request(
            b"POST",
            b"/",
            &[cl, header(b"Content-Type", ct)],
            b"a=b",
        ));
    }
    // application/xml+json is JSON, as it was.
    run.submit(&request(
        b"POST",
        b"/",
        &[cl, header(b"Content-Type", b"application/xml+json")],
        b"a=b",
    ));
    run.finish();
    // The ModSecurity engine does not parse XML: every XML type is refused, and the types it takes are the same.
    let mut cfg = fake_config();
    cfg.engine = Engine::ModSecurity;
    let mut run = Run::new(cfg, None);
    for ct in xml {
        let hs = [cl, header(b"Content-Type", ct)];
        let r = run.refused(&request(b"POST", b"/", &hs, b"a=b"));
        assert_eq!(r, Refused::Unsupported("content-type"), "{ct:?}");
    }
    for ct in [URLENCODED, b"application/json", b"application/xml+json"] {
        run.submit(&request(
            b"POST",
            b"/",
            &[cl, header(b"Content-Type", ct)],
            b"a=b",
        ));
    }
    run.finish();
}

#[test]
fn refused_limits_of_the_headers_come_before_the_header_rules() {
    let mut run = Run::new(fake_config(), None);
    let te = header(b"Transfer-Encoding", b"chunked");
    let ce = header(b"Content-Encoding", b"gzip");
    let ct = header(b"Content-Type", URLENCODED);
    let transfer = Refused::Unsupported("transfer-encoding");

    // A field of TX_BEGIN that is not a header is refused first as well.
    let r = run.refused(&request(b"", b"/", &[te], b""));
    assert_eq!(r, Refused::Invalid("method length out of range"));
    // 65 headers with a Transfer-Encoding among them: the count is refused, not the Transfer-Encoding. 64 are not.
    let mut many = vec![te];
    many.resize(MAX_HEADERS + 1, header(b"X", b""));
    let r = run.refused(&request(b"POST", b"/", &many, b""));
    assert_eq!(r, Refused::Invalid("header count out of range"));
    many.pop();
    let r = run.refused(&request(b"POST", b"/", &many, b""));
    assert_eq!(r, transfer);

    // A Content-Length of 4097 bytes that is not a number: the length is refused, not the Content-Length. With 4096
    // bytes it is within the limit, so the Content-Length is refused as it was.
    let mut over = vec![b'0'; MAX_HDR_VALUE];
    over.push(b'x');
    let hs = [header(b"Content-Length", &over), ct];
    let r = run.refused(&request(b"POST", b"/", &hs, b"a=b"));
    assert_eq!(r, Refused::Invalid("header value length out of range"));
    let hs = [header(b"Content-Length", &over[1..]), ct];
    let r = run.refused(&request(b"POST", b"/", &hs, b"a=b"));
    assert_eq!(r, Refused::Unsupported("content-length"));

    // Every value is within its limit, but the total is over 24 KiB: the total is refused, not the Content-Encoding.
    let pad = vec![b'v'; MAX_HDR_VALUE];
    let mut crowded = vec![ce];
    crowded.resize(1 + MAX_HDR_TOTAL / MAX_HDR_VALUE, header(b"X-Pad", &pad));
    let r = run.refused(&request(b"POST", b"/", &crowded, b""));
    assert_eq!(r, Refused::Invalid("header total length out of range"));
    run.finish();
}

#[test]
fn refused_full_when_the_records_are_used() {
    let cfg = fake_config();
    let (records, wait_queue) = (cfg.records, cfg.wait_queue);
    let mut run = Run::new(cfg, None);
    let get = request(b"GET", b"/", &[], b"");
    for _ in 0..records {
        run.submit(&get);
    }
    assert_eq!(run.refused(&get), Refused::Full);
    assert_eq!(run.sup.status().records, records);
    // Nothing has started: the first wait_queue requests wait, the others were decided by QueueFull at once.
    let sd = run.sup.shutdown(Instant::now());
    let count = |v: Verdict| sd.results.iter().filter(|&&(_, w, _)| w == v).count();
    let unavailable = count(UNAVAILABLE);
    let queue_full = count(Verdict::Uninspectable(Reason::QueueFull));
    run.got.extend(sd.results);
    assert_eq!(unavailable, wait_queue);
    assert_eq!(queue_full, records - wait_queue);
    run.finish();
}

// ---- Config::check ----

/// `check` and `Supervisor::new` must both return this error.
fn rejected(change: impl FnOnce(&mut Config), msg: &str) {
    let mut c = fake_config();
    change(&mut c);
    let e = c.check().expect_err("check must refuse");
    assert_eq!(e.0, msg);
    assert_eq!(Supervisor::new(c).err(), Some(e));
}

fn accepted(change: impl FnOnce(&mut Config)) {
    let mut c = fake_config();
    change(&mut c);
    assert_eq!(c.check(), Ok(()));
    assert!(Supervisor::new(c).is_ok());
}

#[test]
fn check_discard_limit_below_u32_max() {
    rejected(
        |c| c.discard_limit = u32::MAX,
        "discard_limit must be below u32::MAX",
    );
    accepted(|c| c.discard_limit = u32::MAX - 1);
    accepted(|c| c.discard_limit = 0);
}

#[test]
fn check_paths() {
    let not_clean = ["", "/", "rel/x", "/a/", "/a//b", "/a/../b", "/a/b\0c"];
    for p in not_clean {
        rejected(
            |c| c.inspector = PathBuf::from(p),
            "inspector path is not an absolute clean path",
        );
        rejected(
            |c| c.rules = PathBuf::from(p),
            "rules path is not an absolute clean path",
        );
        rejected(
            |c| c.tmp_root = PathBuf::from(p),
            "tmp_root is not an absolute clean UTF-8 path",
        );
    }
    // Only tmp_root must be UTF-8, and it has at most MAX_TMP_ROOT bytes.
    let odd = PathBuf::from(OsStr::from_bytes(b"/kernel-test/\xff"));
    rejected(
        |c| c.tmp_root = odd.clone(),
        "tmp_root is not an absolute clean UTF-8 path",
    );
    accepted(|c| c.inspector = odd.clone());
    let tmp = |n: usize| PathBuf::from(format!("/{}", "a".repeat(n - 1)));
    accepted(|c| c.tmp_root = tmp(MAX_TMP_ROOT));
    rejected(
        |c| c.tmp_root = tmp(MAX_TMP_ROOT + 1),
        "tmp_root is too long",
    );
    // 4096 bytes is beyond what any path argument may be.
    accepted(|c| c.inspector = tmp(4095));
    rejected(
        |c| c.inspector = tmp(4096),
        "inspector path is not an absolute clean path",
    );
}

#[test]
fn check_accepts_each_engine() {
    accepted(|c| c.engine = Engine::Coraza);
    accepted(|c| c.engine = Engine::ModSecurity);
}

#[test]
fn check_go_limits() {
    rejected(|c| c.gomaxprocs = 0, "gomaxprocs is 0");
    accepted(|c| c.gomaxprocs = u16::MAX);
    rejected(|c| c.gomemlimit = 0, "gomemlimit is out of range");
    rejected(
        |c| c.gomemlimit = i64::MAX as u64 + 1,
        "gomemlimit is out of range",
    );
    rejected(|c| c.gomemlimit = u64::MAX, "gomemlimit is out of range");
    accepted(|c| c.gomemlimit = 1);
    accepted(|c| c.gomemlimit = i64::MAX as u64);
}

#[test]
fn check_counts() {
    rejected(|c| c.slots = 0, "slots is out of range");
    rejected(|c| c.slots = MAX_CONCUR_TX + 1, "slots is out of range");
    accepted(|c| {
        c.slots = MAX_CONCUR_TX;
        c.records = MAX_CONCUR_TX + c.wait_queue;
    });
    rejected(|c| c.wait_queue = 0, "wait_queue is 0");
    let why = "records is below slots plus wait_queue";
    rejected(|c| c.records = c.slots + c.wait_queue - 1, why);
    accepted(|c| c.records = c.slots + c.wait_queue);
    // The sum overflows: that is a refusal, not a wrap.
    rejected(|c| c.wait_queue = usize::MAX, why);
}

#[test]
fn check_restarts_are_at_most_1000_and_the_window_is_a_time() {
    accepted(|c| c.restarts = MAX_RESTARTS);
    rejected(|c| c.restarts = MAX_RESTARTS + 1, "restarts is above 1000");
    accepted(|c| c.restart_window = MAX_WAIT);
    let why = "restart_window is out of range";
    rejected(|c| c.restart_window = MAX_WAIT + MS, why);
    rejected(|c| c.restart_window = Duration::ZERO, why);
}

/// A time of `Config` by name, and the way to it.
type Time = (&'static str, fn(&mut Config) -> &mut Duration);

/// The times of `Config`.
const TIMES: [Time; 11] = [
    ("tick", |c| &mut c.tick),
    ("hello_wait", |c| &mut c.hello_wait),
    ("frame_io", |c| &mut c.frame_io),
    ("verdict_wait", |c| &mut c.verdict_wait),
    ("wait_deadline", |c| &mut c.wait_deadline),
    ("closed_wait", |c| &mut c.closed_wait),
    ("stop_after", |c| &mut c.stop_after),
    ("drain_wait", |c| &mut c.drain_wait),
    ("exit_wait", |c| &mut c.exit_wait),
    ("kill_grace", |c| &mut c.kill_grace),
    ("restart_window", |c| &mut c.restart_window),
];

#[test]
fn check_times_are_above_zero_and_at_most_the_maximum() {
    for (name, time) in TIMES {
        let msg = format!("{name} is out of range");
        rejected(|c| *time(c) = Duration::ZERO, &msg);
        rejected(|c| *time(c) = MAX_WAIT + Duration::from_nanos(1), &msg);
        if name != "tick" {
            accepted(|c| *time(c) = MAX_WAIT);
        }
    }
}

#[test]
fn check_tick_is_short_and_not_above_any_other_time() {
    let long = |c: &mut Config| TIMES.iter().for_each(|(_, time)| *time(c) = MAX_WAIT);
    accepted(|c| {
        long(c);
        c.tick = MAX_TICK;
    });
    rejected(
        |c| {
            long(c);
            c.tick = MAX_TICK + Duration::from_nanos(1);
        },
        "tick is above the longest tick",
    );
    for (_, time) in &TIMES[1..] {
        let tick = fake_config().tick;
        rejected(
            |c| *time(c) = tick - Duration::from_nanos(1),
            "tick is above another time",
        );
        accepted(|c| *time(c) = tick);
    }
}

// ---- With a real inspector (ignored by default; run with `-- --include-ignored`) ----

fn var(name: &str) -> String {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v,
        _ => panic!("{name} is not set: this real-process test needs it and is never skipped"),
    }
}

fn parse_sha256(s: &str) -> [u8; 32] {
    assert!(
        s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "TUKUYOMI_TEST_RULES_SHA256 must be 64 hex digits"
    );
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex digits");
    }
    out
}

/// A fresh 0700 directory, removed with everything in it when dropped.
struct TestDir(PathBuf);

impl TestDir {
    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_root(test: &str) -> TestDir {
    let root =
        PathBuf::from(var("TUKUYOMI_TEST_TMP")).join(format!("{test}-{}", std::process::id()));
    DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap_or_else(|e| panic!("cannot create the test root {root:?}: {e}"));
    TestDir(root)
}

/// The configuration of a real run: the environment's inspector, rules and hash, and the test's own root.
fn real_config(root: &Path, sha256: [u8; 32]) -> Config {
    let mut c = fake_config();
    c.inspector = PathBuf::from(var("TUKUYOMI_TEST_INSPECTOR"));
    c.rules = PathBuf::from(var("TUKUYOMI_TEST_RULES"));
    c.rules_sha256 = sha256;
    c.tmp_root = root.to_path_buf();
    c
}

/// The SHA-256 of a file, as `sha256sum` gives it. The kernel has no hash of its own: the operator gives it the
/// fingerprint of a generation.
fn sha256_of(path: &Path) -> [u8; 32] {
    let out = Command::new("sha256sum")
        .arg(path)
        .output()
        .unwrap_or_else(|e| panic!("cannot run sha256sum: {e}"));
    assert!(out.status.success(), "sha256sum failed");
    let text = String::from_utf8(out.stdout).expect("sha256sum prints text");
    parse_sha256(
        text.split_whitespace()
            .next()
            .expect("sha256sum prints a hash"),
    )
}

/// A generation of the engine ModSecurity, made from the files of the generation in `TUKUYOMI_TEST_RULES` in a
/// directory of its own: the same rule file, and a manifest of version 4 that names the engine. Returns the
/// directory and the fingerprint of the manifest.
fn modsecurity_rules(test: &str) -> (TestDir, [u8; 32]) {
    let source = PathBuf::from(var("TUKUYOMI_TEST_RULES"));
    let manifest = fs::read_to_string(source.join("manifest.json"))
        .expect("read the manifest of the test rules");
    let body = manifest
        .strip_prefix(r#"{"version":1,"files":"#)
        .and_then(|rest| rest.strip_suffix("]}\n"))
        .expect("the manifest of the test rules is of version 1");
    let dir = make_root(&format!("{test}-rules"));
    DirBuilder::new()
        .mode(0o700)
        .create(dir.path().join("rules"))
        .expect("make the rules directory");
    let file = Path::new("rules").join("basic.conf");
    fs::copy(source.join(&file), dir.path().join(&file)).expect("copy the rule file");
    let manifest = dir.path().join("manifest.json");
    let text = format!(
        r#"{{"version":4,"engine":"modsecurity","mode":"block","files":{body}],"routes":[]}}{}"#,
        "\n"
    );
    fs::write(&manifest, text).expect("write the manifest");
    let sha256 = sha256_of(&manifest);
    (dir, sha256)
}

/// A run of the ModSecurity inspector of the environment on the generation that `modsecurity_rules` makes. `edit`
/// changes the configuration before the run starts.
fn modsecurity_run(test: &str, edit: impl FnOnce(&mut Config)) -> Run {
    let (rules, sha256) = modsecurity_rules(test);
    let root = make_root(test);
    let mut cfg = fake_config();
    cfg.engine = Engine::ModSecurity;
    cfg.inspector = PathBuf::from(var("TUKUYOMI_TEST_INSPECTOR_MODSECURITY"));
    cfg.rules = rules.path().to_path_buf();
    cfg.rules_sha256 = sha256;
    cfg.tmp_root = root.path().to_path_buf();
    edit(&mut cfg);
    let mut run = Run::new(cfg, Some(root));
    run._rules = Some(rules);
    run
}

/// A run whose inspector does not exist: every start fails at spawn, before any process exists.
fn absent_inspector_run(test: &str, edit: impl FnOnce(&mut Config)) -> Run {
    let root = make_root(test);
    let mut cfg = fake_config();
    cfg.tmp_root = root.path().to_path_buf();
    cfg.inspector = root.path().join("absent-inspector");
    cfg.rules = root.path().join("absent-rules.conf");
    edit(&mut cfg);
    Run::new(cfg, Some(root))
}

fn real_run(test: &str) -> Run {
    let sha = parse_sha256(&var("TUKUYOMI_TEST_RULES_SHA256"));
    let root = make_root(test);
    Run::new(real_config(root.path(), sha), Some(root))
}

/// The end of a test that ran a live inspector: a BYE answered the DRAIN and the exit was a normal one.
fn finish_stopped(run: Run) {
    let (st, bye) = run.finish();
    assert_eq!(st.phase, Phase::Stopped);
    assert!(bye, "the inspector did not answer DRAIN with BYE");
}

#[test]
#[ignore = "needs a built inspector"]
fn normal_get_is_allowed() {
    let mut run = real_run("normal_get");
    let hs = [header(b"Host", b"example.test")];
    let id = run.submit(&request(b"GET", b"/", &hs, b""));
    run.wait_results(1);
    assert_eq!(run.verdict(id), Verdict::Allow);
    finish_stopped(run);
}

#[test]
#[ignore = "needs a built inspector"]
fn uri_rule_blocks_in_phase_1() {
    let mut run = real_run("uri_block");
    let hs = [header(b"Host", b"example.test")];
    let blocked = run.submit(&request(b"GET", b"/block-probe/x", &hs, b""));
    let passed = run.submit(&request(b"GET", b"/other", &hs, b""));
    run.wait_results(2);
    assert_eq!(
        run.verdict(blocked),
        Verdict::Block {
            phase: 1,
            rule_id: 9201,
            status: 403
        }
    );
    assert_eq!(run.verdict(passed), Verdict::Allow);
    finish_stopped(run);
}

/// The end of a test whose inspector is refused at its HELLO for `why`: the failure is final (no restart), the request
/// that waited is unavailable, and nothing is left behind.
fn finish_refused_at_hello(mut run: Run, why: &'static str) {
    let hs = [header(b"Host", b"example.test")];
    let id = run.submit(&request(b"GET", b"/", &hs, b""));
    run.wait_for("the failure at HELLO", |r| {
        r.got.len() == 1 && matches!(r.sup.status().phase, Phase::Failed(_))
    });
    let want = Phase::Failed(Failure::Hello(why));
    let st = run.sup.status();
    assert_eq!((st.phase, st.restarts), (want, 0));
    assert_eq!(run.verdict(id), UNAVAILABLE);
    // The reason stays after the shutdown, and nothing is left behind.
    let (st, bye) = run.finish();
    assert_eq!((st.phase, st.restarts, bye), (want, 0, false));
}

#[test]
#[ignore = "needs a built inspector"]
fn a_different_rules_hash_fails_at_hello_without_restart() {
    let mut sha = parse_sha256(&var("TUKUYOMI_TEST_RULES_SHA256"));
    sha[31] ^= 1;
    let root = make_root("wrong_sha");
    let run = Run::new(real_config(root.path(), sha), Some(root));
    finish_refused_at_hello(run, "hello rules sha256 differs");
}

#[test]
#[ignore = "needs a built inspector"]
fn an_inspector_of_the_other_engine_fails_at_hello_without_restart() {
    // The Coraza inspector with its own rules, under a configuration for the engine ModSecurity.
    let sha = parse_sha256(&var("TUKUYOMI_TEST_RULES_SHA256"));
    let root = make_root("other_coraza");
    let mut cfg = real_config(root.path(), sha);
    cfg.engine = Engine::ModSecurity;
    finish_refused_at_hello(Run::new(cfg, Some(root)), "hello toolchain differs");
    // The ModSecurity inspector with the generation of its engine, under a configuration for Coraza.
    let run = modsecurity_run("other_msc", |c| c.engine = Engine::Coraza);
    finish_refused_at_hello(run, "hello toolchain differs");
}

#[test]
#[ignore = "needs a built inspector"]
fn modsecurity_allows_a_normal_get_and_blocks_a_uri_rule_in_phase_1() {
    let mut run = modsecurity_run("msc_uri", |_| {});
    let hs = [header(b"Host", b"example.test")];
    let normal = run.submit(&request(b"GET", b"/", &hs, b""));
    let blocked = run.submit(&request(b"GET", b"/block-probe/x", &hs, b""));
    run.wait_results(2);
    assert_eq!(run.verdict(normal), Verdict::Allow);
    assert_eq!(
        run.verdict(blocked),
        Verdict::Block {
            phase: 1,
            rule_id: 9201,
            status: 403
        }
    );
    finish_stopped(run);
}

#[test]
#[ignore = "needs a built inspector"]
fn modsecurity_blocks_a_urlencoded_body_rule_in_phase_2() {
    let mut run = modsecurity_run("msc_body", |_| {});
    let mut post = |body: &[u8]| {
        let cl = body.len().to_string();
        let hs = [
            header(b"Host", b"example.test"),
            header(b"Content-Type", URLENCODED),
            header(b"Content-Length", cl.as_bytes()),
        ];
        run.submit(&request(b"POST", b"/submit", &hs, body))
    };
    let (blocked, passed) = (post(b"probe=block"), post(b"probe=pass"));
    run.wait_results(2);
    assert_eq!(
        run.verdict(blocked),
        Verdict::Block {
            phase: 2,
            rule_id: 9202,
            status: 403
        }
    );
    assert_eq!(run.verdict(passed), Verdict::Allow);
    finish_stopped(run);
}

#[test]
#[ignore = "needs a built inspector"]
fn the_body_rules_block_in_phase_2_for_the_types_submit_accepts() {
    // The types and forms `submit` accepts must reach the inspector's body processor: a body that matches a rule
    // is blocked, one that does not is allowed.
    // The eight requests all wait for HELLO, so the queue is larger than the fake configuration's.
    let sha = parse_sha256(&var("TUKUYOMI_TEST_RULES_SHA256"));
    let root = make_root("body_block");
    let mut cfg = real_config(root.path(), sha);
    (cfg.wait_queue, cfg.records) = (8, 16);
    let mut run = Run::new(cfg, Some(root));
    type Case = (&'static [u8], &'static [u8], &'static [u8], i64);
    let cases: [Case; 4] = [
        (
            b" application/x-www-form-urlencoded; charset=UTF-8",
            b"probe=block",
            b"probe=pass",
            9202,
        ),
        (
            b"Application/JSON; charset=UTF-8",
            br#"{"probe":"block"}"#,
            br#"{"probe":"pass"}"#,
            9203,
        ),
        (
            b"application/vnd.api+json",
            br#"{"probe":"block"}"#,
            br#"{"probe":"pass"}"#,
            9203,
        ),
        (
            b"application/xml; charset=UTF-8",
            b"<a><b>block</b></a>",
            b"<a><b>pass</b></a>",
            9206,
        ),
    ];
    let mut post = |content_type: &[u8], body: &[u8]| {
        let cl = body.len().to_string();
        let hs = [
            header(b"Host", b"example.test"),
            header(b"Content-Type", content_type),
            header(b"Content-Length", cl.as_bytes()),
        ];
        run.submit(&request(b"POST", b"/submit", &hs, body))
    };
    let ids: Vec<_> = cases
        .iter()
        .map(|&(ct, block, pass, _)| (post(ct, block), post(ct, pass)))
        .collect();
    run.wait_results(2 * cases.len());
    for ((blocked, passed), (_, _, _, rule_id)) in ids.into_iter().zip(cases) {
        let want = Verdict::Block {
            phase: 2,
            rule_id,
            status: 403,
        };
        assert_eq!(run.verdict(blocked), want);
        assert_eq!(run.verdict(passed), Verdict::Allow);
    }
    finish_stopped(run);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_cut_body_is_not_blocked_for_failing_to_parse_but_its_bytes_are_still_inspected() {
    let sha = parse_sha256(&var("TUKUYOMI_TEST_RULES_SHA256"));
    let root = make_root("body_cut");
    let mut cfg = real_config(root.path(), sha);
    (cfg.wait_queue, cfg.records) = (8, 16);
    let mut run = Run::new(cfg, Some(root));
    let mut post = |body: &'static [u8], cut: bool| {
        let cl = (body.len() + 100).to_string();
        let hs = [
            header(b"Host", b"example.test"),
            header(b"Content-Type", b"application/json"),
            header(b"Content-Length", cl.as_bytes()),
        ];
        let sent = Request {
            body_cut: cut,
            ..request(b"POST", b"/submit", &hs, body)
        };
        if cut {
            run.submit(&sent)
        } else {
            // An uncut body must have the length it says.
            let hs = [
                header(b"Host", b"example.test"),
                header(b"Content-Type", b"application/json"),
            ];
            run.submit(&request(b"POST", b"/submit", &hs, body))
        }
    };
    // The same bytes end in the middle of a string: a body that was cut is passed, one that was not is a broken
    // body and is blocked by the rule for a body that cannot be read.
    let broken: &[u8] = br#"{"probe":"pass","pad":"xx"#;
    let attack: &[u8] = br#"{"probe":"block","pad":"xx"#;
    let (cut_ok, whole, cut_attack) = (post(broken, true), post(broken, false), post(attack, true));
    run.wait_results(3);
    assert_eq!(run.verdict(cut_ok), Verdict::Allow);
    let unreadable = Verdict::Block {
        phase: 2,
        rule_id: 4000001,
        status: 403,
    };
    assert_eq!(run.verdict(whole), unreadable);
    let attack_verdict = Verdict::Block {
        phase: 2,
        rule_id: 9203,
        status: 403,
    };
    assert_eq!(run.verdict(cut_attack), attack_verdict);
    finish_stopped(run);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_failed_start_ends_the_supervisor_when_no_restart_is_allowed() {
    let mut run = absent_inspector_run("no_restart", |c| c.restarts = 0);
    let hs = [header(b"Host", b"example.test")];
    let id = run.submit(&request(b"GET", b"/", &hs, b""));
    run.wait_for("the failure of the start", |r| {
        r.got.len() == 1 && matches!(r.sup.status().phase, Phase::Failed(_))
    });
    let st = run.sup.status();
    assert_eq!(st.phase, Phase::Failed(Failure::BudgetExhausted));
    assert_eq!((st.restarts, st.inc), (0, 2));
    assert_eq!((st.waiting, st.held), (0, 0));
    assert_eq!(run.verdict(id), UNAVAILABLE);
    let (st, bye) = run.finish();
    assert_eq!(st.phase, Phase::Failed(Failure::BudgetExhausted));
    assert_eq!((st.restarts, st.inc, bye), (0, 2, false));
}

#[test]
#[ignore = "needs a built inspector"]
fn a_full_restart_window_waits_and_the_supervisor_does_not_fail() {
    // One restart is allowed in a window of 300 ms.
    let window = 300 * MS;
    let mut run = absent_inspector_run("window", |c| {
        (c.restarts, c.restart_window, c.wait_deadline) = (1, window, 400 * MS)
    });
    let hs = [header(b"Host", b"example.test")];
    let started = Instant::now();
    let waiting = run.submit(&request(b"GET", b"/", &hs, b""));
    // Two whole windows pass. The supervisor never fails, it restarts no faster than once a window (at most one
    // more than the windows that have passed), and its incarnations follow the restarts.
    run.wait_for("two more restarts", |r| {
        let st = r.sup.status();
        assert_eq!(st.phase, Phase::Starting, "{st:?}");
        assert!(
            u128::from(st.restarts) <= 1 + started.elapsed().as_nanos() / window.as_nanos(),
            "{st:?}"
        );
        assert!(
            (st.restarts + 1..=st.restarts + 2).contains(&st.inc),
            "{st:?}"
        );
        st.restarts >= 3
    });
    assert!(started.elapsed() >= 2 * window);
    // The request that waited ended at its own deadline, not at the window or by a failure.
    assert_eq!(
        run.verdict(waiting),
        Verdict::Uninspectable(Reason::WaitDeadline)
    );
    // A request that comes now waits, and the shutdown ends the wait.
    let late = run.submit(&request(b"GET", b"/", &hs, b""));
    let sd = run.sup.shutdown(Instant::now() + 20 * SEC);
    assert_eq!(sd.results, vec![(late, UNAVAILABLE, Matched::NONE)]);
    assert_eq!(sd.phase, Phase::Stopped);
    run.got.extend(sd.results);
    let (st, bye) = run.finish();
    assert_eq!((st.phase, bye), (Phase::Stopped, false));
}

// ---- A response ----

const HTML: (&[u8], &[u8]) = (b"Content-Type", b"text/html");

/// What `submit_response` lets in, at its limits, and the first thing past each of them. No process is started.
#[test]
fn a_response_is_taken_at_its_limits_and_refused_one_past_them() {
    let mut cfg = fake_config();
    (cfg.wait_queue, cfg.records) = (30, 40);
    let mut run = Run::new(cfg, None);
    let hs = [HTML];
    let big = vec![b'x'; limits::RESPONSE_BODY];
    let ok = [
        response(&hs, b"", 200),
        response(&[], b"", 204),
        response(&hs, &big, 200),
        response(&hs, b"x", 599),
        response(
            &[(b"content-type", b"Text/HTML ; charset=utf-8")],
            b"x",
            200,
        ),
        response(&[HTML, (b"Content-Length", b"1")], b"x", 200),
        response(&[HTML, (b"Transfer-Encoding", b"Chunked")], b"x", 200),
        // A partial body is read like any other, and `identity` is no coding.
        response(&hs, b"x", 206),
        response(&[HTML, (b"Content-Encoding", b"Identity ")], b"x", 200),
        // The types of a structured syntax: any name that ends in `+json` or `+xml`.
        response(&[(b"Content-Type", b"application/problem+json")], b"x", 200),
        response(
            &[(b"Content-Type", b"image/SVG+XML; charset=utf-8")],
            b"x",
            200,
        ),
    ];
    for r in &ok {
        run.submit_response(r);
    }
    let one_past = vec![b'x'; limits::RESPONSE_BODY + 1];
    let cut = Response {
        body_cut: true,
        ..response(&[HTML, (b"Content-Length", b"2")], b"x", 200)
    };
    let bad: Vec<(Response<'_>, Refused)> = vec![
        (
            response(&hs, &one_past, 200),
            Refused::Unsupported("body over the response limit"),
        ),
        (response(&hs, b"x", 100), Refused::Unsupported("status")),
        (response(&hs, b"x", 199), Refused::Unsupported("status")),
        (response(&hs, b"x", 600), Refused::Unsupported("status")),
        (
            response(&[HTML, (b"Content-Encoding", b"gzip")], b"x", 200),
            Refused::Unsupported("content-encoding"),
        ),
        (
            response(&[HTML, (b"Content-Encoding", b"identity, gzip")], b"x", 200),
            Refused::Unsupported("content-encoding"),
        ),
        (
            response(
                &[
                    HTML,
                    (b"Content-Encoding", b"identity"),
                    (b"Content-Encoding", b"br"),
                ],
                b"x",
                200,
            ),
            Refused::Unsupported("content-encoding"),
        ),
        (
            response(&[HTML, (b"Transfer-Encoding", b"gzip, chunked")], b"x", 200),
            Refused::Unsupported("transfer-encoding"),
        ),
        (
            response(
                &[
                    HTML,
                    (b"Transfer-Encoding", b"chunked"),
                    (b"Content-Length", b"1"),
                ],
                b"x",
                200,
            ),
            Refused::Unsupported("transfer-encoding"),
        ),
        (
            response(&[HTML, (b"Content-Length", b"2")], b"x", 200),
            Refused::Unsupported("content-length"),
        ),
        (
            response(&[HTML, (b"Content-Length", b"x")], b"x", 200),
            Refused::Unsupported("content-length"),
        ),
        (
            response(
                &[HTML, (b"Content-Length", b"1"), (b"Content-Length", b"1")],
                b"x",
                200,
            ),
            Refused::Unsupported("content-length"),
        ),
        (
            Response {
                body_cut: true,
                ..response(&[HTML, (b"Content-Length", b"1")], b"x", 200)
            },
            Refused::Unsupported("content-length"),
        ),
        (
            Response {
                body_cut: true,
                ..response(&hs, b"", 200)
            },
            Refused::Invalid("cut body without bytes"),
        ),
        (
            response(&[], b"x", 200),
            Refused::Unsupported("content-type"),
        ),
        (
            response(&[(b"Content-Type", b"image/png")], b"x", 200),
            Refused::Unsupported("content-type"),
        ),
        (
            response(&[(b"Content-Type", b"text/htmlx")], b"x", 200),
            Refused::Unsupported("content-type"),
        ),
        // Not a structured syntax: nothing before the suffix, no slash, a slash too many, a letter after the suffix.
        (
            response(&[(b"Content-Type", b"application/+json")], b"x", 200),
            Refused::Unsupported("content-type"),
        ),
        (
            response(&[(b"Content-Type", b"x+json")], b"x", 200),
            Refused::Unsupported("content-type"),
        ),
        (
            response(&[(b"Content-Type", b"a/b/c+xml")], b"x", 200),
            Refused::Unsupported("content-type"),
        ),
        (
            response(&[(b"Content-Type", b"application/x+jsonp")], b"x", 200),
            Refused::Unsupported("content-type"),
        ),
        (
            response(&[HTML, (b"Content-Type", b"text/plain")], b"x", 200),
            Refused::Unsupported("content-type"),
        ),
        (
            Response {
                path: b"/a?x=1",
                ..response(&hs, b"x", 200)
            },
            Refused::Invalid("path with a query"),
        ),
        (
            Response {
                path: b"/a#x",
                ..response(&hs, b"x", 200)
            },
            Refused::Invalid("path with a query"),
        ),
        (
            Response {
                path: b"",
                ..response(&hs, b"x", 200)
            },
            Refused::Invalid("uri length out of range"),
        ),
    ];
    for (r, why) in &bad {
        assert_eq!(run.refused_response(r), *why, "{r:?}");
    }
    // The body that goes on needs a length that is more than the bytes; both are taken.
    run.submit_response(&cut);
    // The ok list holds what the real types are: each one is read.
    for ty in limits::RESPONSE_TYPES {
        run.submit_response(&response(&[(b"Content-Type", ty.as_bytes())], b"x", 200));
    }
}

/// The inspector of ModSecurity has no response phase: its supervisor takes no response.
#[test]
fn a_response_is_refused_for_the_engine_modsecurity() {
    let mut cfg = fake_config();
    cfg.engine = Engine::ModSecurity;
    let mut run = Run::new(cfg, None);
    let hs = [HTML];
    assert_eq!(
        run.refused_response(&response(&hs, b"x", 200)),
        Refused::Unsupported("engine")
    );
}

/// The request of a response is the method, the path, the protocol and the Host, and its limits are those of a request.
#[test]
fn the_request_of_a_response_is_held_to_the_limits_of_a_request() {
    let mut run = Run::new(fake_config(), None);
    let hs = [HTML];
    let long = vec![b'a'; 4096];
    let longer = vec![b'a'; 4097];
    run.submit_response(&Response {
        path: &long,
        ..response(&hs, b"x", 200)
    });
    assert_eq!(
        run.refused_response(&Response {
            path: &longer,
            ..response(&hs, b"x", 200)
        }),
        Refused::Invalid("uri length out of range")
    );
    run.submit_response(&Response {
        host: b"",
        ..response(&hs, b"x", 200)
    });
    let many: Vec<(&[u8], &[u8])> =
        std::iter::repeat_n((b"X".as_slice(), b"y".as_slice()), 65).collect();
    assert_eq!(
        run.refused_response(&response(&many, b"", 200)),
        Refused::Invalid("header count out of range")
    );
}

#[test]
#[ignore = "needs a built inspector"]
fn a_response_is_allowed_blocked_in_phase_3_or_4_and_judged_by_its_first_bytes() {
    let mut run = real_run("response");
    let hs = [HTML];
    let clean = run.submit_response(&response(&hs, b"<p>all is well</p>", 200));
    let leak = run.submit_response(&response(&hs, b"<p>a kernel-leak here</p>", 200));
    let status = run.submit_response(&response(&hs, b"<p>fine</p>", 502));
    run.wait_results(3);
    // The first bytes of a longer body: the leak is in them, and the rest is not read.
    let cut = Response {
        body_cut: true,
        ..response(
            &[HTML, (b"Content-Length", b"99999")],
            b"a kernel-leak",
            200,
        )
    };
    let cut_leak = run.submit_response(&cut);
    let cut_clean = run.submit_response(&Response {
        body: b"all is well",
        ..cut
    });
    run.wait_results(5);
    assert_eq!(run.verdict(clean), Verdict::Allow);
    assert_eq!(
        run.verdict(leak),
        Verdict::Block {
            phase: 4,
            rule_id: 9401,
            status: 403
        }
    );
    assert_eq!(
        run.verdict(status),
        Verdict::Block {
            phase: 3,
            rule_id: 9402,
            status: 403
        }
    );
    assert_eq!(
        run.verdict(cut_leak),
        Verdict::Block {
            phase: 4,
            rule_id: 9401,
            status: 403
        }
    );
    assert_eq!(run.verdict(cut_clean), Verdict::Allow);
    finish_stopped(run);
}

/// The request of a response does not block, whatever the rules say of its path, and a request is blocked as before.
#[test]
#[ignore = "needs a built inspector"]
fn the_request_of_a_response_is_not_blocked_by_the_rules_of_requests() {
    let mut run = real_run("response_request");
    let hs = [HTML];
    let resp = run.submit_response(&Response {
        path: b"/block-probe/x",
        ..response(&hs, b"<p>all is well</p>", 200)
    });
    let req_hs = [header(b"Host", b"example.test")];
    let req = run.submit(&request(b"GET", b"/block-probe/x", &req_hs, b""));
    run.wait_results(2);
    assert_eq!(run.verdict(resp), Verdict::Allow);
    assert_eq!(
        run.verdict(req),
        Verdict::Block {
            phase: 1,
            rule_id: 9201,
            status: 403
        }
    );
    finish_stopped(run);
}
