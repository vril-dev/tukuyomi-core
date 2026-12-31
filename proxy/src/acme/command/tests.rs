use std::fs;
use std::io::Cursor;

use serde_json::{Value, json};

use super::*;
use crate::acme::guard::Guard;
use crate::acme::tests::{Scratch, openssl};
use crate::config::CertificateAcme;
use crate::managed::store::tests::Fixture;
use crate::rules::bundle::hex;

fn args(text: &[&str]) -> Vec<OsString> {
    text.iter().map(OsString::from).collect()
}

#[test]
fn the_command_takes_renew_with_an_absolute_clean_path_and_a_version_or_serve_with_a_path() {
    let version = "ab".repeat(32);
    assert_eq!(
        parse(&args(&["renew", "/etc/t.json"])),
        Ok(Command::Renew {
            config: PathBuf::from("/etc/t.json"),
            version: None
        })
    );
    assert_eq!(
        parse(&args(&["renew", "/etc/t.json", &version])),
        Ok(Command::Renew {
            config: PathBuf::from("/etc/t.json"),
            version: Some([0xab; 32])
        })
    );
    assert_eq!(
        parse(&args(&["serve", "/etc/t.json"])),
        Ok(Command::Serve {
            config: PathBuf::from("/etc/t.json")
        })
    );
    let upper = "AB".repeat(32);
    let short = "ab".repeat(31);
    let long = "ab".repeat(33);
    for bad in [
        &[][..],
        &["renew"],
        &["renew", "t.json"],
        &["renew", "/etc/../t.json"],
        &["renew", "/etc/t.json", "extra"],
        &["renew", "/etc/t.json", &upper],
        &["renew", "/etc/t.json", &short],
        &["renew", "/etc/t.json", &long],
        &["renew", "/etc/t.json", &version, "more"],
        &["serve"],
        &["serve", "t.json"],
        &["serve", "/etc/t.json", &version],
        &["issue", "/etc/t.json"],
        &["/etc/t.json"],
    ] {
        assert!(parse(&args(bad)).is_err(), "{bad:?}");
    }
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(run(&args(&["renew"]), &mut out, &mut err), Exit::Usage);
    assert!(out.is_empty());
    let err = String::from_utf8(err).unwrap();
    assert!(
        err.starts_with("acme: the configuration file is missing\nusage: "),
        "{err}"
    );
}

#[test]
fn a_certificate_is_not_renewed_with_exactly_the_days_left_and_is_with_a_second_less() {
    let day = 86_400;
    for days in [1, 30, 60] {
        let end = 1_900_000_000;
        assert!(
            !expires_soon(end, end - i64::from(days) * day, days),
            "{days}"
        );
        assert!(
            expires_soon(end, end - i64::from(days) * day + 1, days),
            "{days}"
        );
        assert!(
            !expires_soon(end, end - i64::from(days) * day - 1, days),
            "{days}"
        );
    }
    // A certificate that has ended, and one whose end is far from the clock.
    assert!(expires_soon(1_000, 2_000, 1));
    assert!(expires_soon(i64::MIN, i64::MAX, 60));
    assert!(!expires_soon(i64::MAX, i64::MIN, 60));
}

fn issue(dir: &Scratch, name: &str, host: &str) {
    openssl(
        dir.path(),
        &[
            "req",
            "-x509",
            "-newkey",
            "ec",
            "-pkeyopt",
            "ec_paramgen_curve:prime256v1",
            "-nodes",
            "-keyout",
            &format!("{name}.key"),
            "-out",
            &format!("{name}.pem"),
            "-subj",
            "/CN=x",
            "-days",
            "90",
            "-addext",
            &format!("subjectAltName=DNS:{host}"),
        ],
    );
}

#[test]
fn a_certificate_is_due_when_it_cannot_be_read_goes_with_no_key_or_host_or_has_less_than_the_days_left()
 {
    let dir = Scratch::new();
    issue(&dir, "a", "a.test");
    issue(&dir, "other", "a.test");
    fs::write(dir.join("garbage.pem"), b"not a certificate").unwrap();
    let certificate = |cert: &str, key: &str, hosts: &[&str]| CertificateConfig {
        cert_file: dir.join(cert),
        key_file: dir.join(key),
        hosts: hosts.iter().map(|host| (*host).to_owned()).collect(),
        acme: Some(CertificateAcme {
            renew_before_days: 30,
        }),
    };
    let due_for = |certificate: &CertificateConfig, now: i64| {
        let target = Target::named("1.1".to_owned(), certificate).unwrap();
        due(&target, now)
    };
    let good = certificate("a.pem", "a.key", &["a.test"]);
    let loaded = Files.load(&good.cert_file, &good.key_file).unwrap();
    let end = der::not_after(loaded.cert[0].as_ref()).unwrap();
    let day = 86_400;
    // At the time the end of the certificate is exactly 30 days away it is not due, and a second later it is.
    assert!(!due_for(&good, end - 30 * day));
    assert!(due_for(&good, end - 30 * day + 1));
    assert!(due_for(&good, end + 1));
    // Whatever the clock says, these are due.
    let now = end - 80 * day;
    assert!(!due_for(&good, now));
    for (cert, key, hosts) in [
        ("missing.pem", "a.key", &["a.test"][..]),
        ("a.pem", "missing.key", &["a.test"]),
        ("garbage.pem", "a.key", &["a.test"]),
        ("a.pem", "other.key", &["a.test"]),
        ("a.pem", "a.key", &["b.test"]),
        ("a.pem", "a.key", &["a.test", "b.test"]),
    ] {
        assert!(
            due_for(&certificate(cert, key, hosts), now),
            "{cert} {key} {hosts:?}"
        );
    }
}

// ---- a run with a version, and `serve` ----

/// A version with the site `name` with `acme` for `host`, and the group `app` that serves every request.
fn version_with(name: &str, host: &str) -> Value {
    json!({
        "sites": [{"name": name, "hosts": [host], "certificate": {"acme": {"renew_before_days": 30}}}],
        "upstreams": {"app": {"servers": [{
            "address": "127.0.0.1:9000", "weight": 1, "max_fails": 1, "fail_timeout_ms": 10000, "backup": false,
        }]}},
        "routes": [],
        "default_upstream": "app",
    })
}

/// A store whose chosen version has the site for `x.test` and another version that has the site for `a.test`, a main
/// file with an `acme` object whose CA is a port where nothing listens, and the directory of the challenges.
struct Rig {
    fixture: Fixture,
    config: std::path::PathBuf,
    other: [u8; 32],
    challenges: std::path::PathBuf,
}

fn rig() -> Rig {
    let fixture = Fixture::new();
    let challenges = fixture.root().join("challenges");
    fs::create_dir(&challenges).unwrap();
    let (account, ca) = (
        fixture.root().join("account.key"),
        fixture.root().join("ca.pem"),
    );
    let dir = challenges.clone();
    let config = fixture.main_file(|m| {
        m["acme"] = json!({
            "directory_url": "https://127.0.0.1:1/dir",
            "contact_email": "ops@example.test",
            "account_key_file": account,
            "challenge_dir": dir,
            "ca_file": ca,
            "timeout_ms": 20_000,
        });
    });
    fixture.current(&version_with("x", "x.test"));
    let other = fixture.version(&version_with("a", "a.test"));
    Rig {
        fixture,
        config,
        other,
        challenges,
    }
}

/// `renew` for `version`: its exit, the standard output and the standard error.
fn renewed(rig: &Rig, version: Option<[u8; 32]>) -> (Exit, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let exit = renew(
        &rig.config,
        version,
        &mut Terminal {
            out: &mut out,
            err: &mut err,
        },
    );
    (
        exit,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

fn served(rig: &Rig, input: &[u8]) -> (Exit, String, String) {
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let exit = serve(
        &rig.config,
        Cursor::new(input.to_vec()),
        &mut Terminal {
            out: &mut out,
            err: &mut err,
        },
    );
    (
        exit,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn a_run_with_a_version_looks_at_the_sites_of_that_version_only_and_the_run_without_one_at_those_of_current()
 {
    let rig = rig();
    let (exit, out, err) = renewed(&rig, Some(rig.other));
    assert_eq!(
        (exit, out.as_str()),
        (Exit::Failed, "site a failed\n"),
        "{err}"
    );
    // The version that is chosen is not the one that was asked for: its site is not looked at, and with no version it is.
    let (exit, out, _) = renewed(&rig, None);
    assert_eq!((exit, out.as_str()), (Exit::Failed, "site x failed\n"));
    // A version that the store does not have, and a version of no store, are refused as the configuration is.
    let (exit, out, err) = renewed(&rig, Some([9; 32]));
    assert_eq!((exit, out.as_str()), (Exit::Usage, ""));
    assert!(
        err.starts_with("acme renew: configuration refused: "),
        "{err}"
    );
    drop(rig.fixture);
}

#[test]
fn the_time_is_written_in_utc_from_the_seconds_of_the_epoch() {
    for (at, text) in [
        (0, "1970-01-01 00:00:00"),
        (951_782_400, "2000-02-29 00:00:00"),
        (1_900_000_000, "2030-03-17 17:46:40"),
        (-86_400, "1969-12-31 00:00:00"),
    ] {
        assert_eq!(utc(at), text);
    }
}

#[test]
fn a_failure_before_the_ca_is_told_to_check_is_not_recorded_and_is_tried_again_at_once() {
    let rig = rig();
    // The file of the authorities is not there: nothing was asked of the CA, so nothing counts, whatever the version.
    for _ in 0..4 {
        let (exit, out, err) = renewed(&rig, Some(rig.other));
        assert_eq!(
            (exit, out.as_str()),
            (Exit::Failed, "site a failed\n"),
            "{err}"
        );
        assert!(err.contains("ca_file cannot be used"), "{err}");
    }
    assert!(!rig.challenges.join(".failed").exists());
    assert!(!rig.challenges.join(".lock").exists());
}

#[test]
fn a_host_that_the_ca_found_wrong_three_times_in_the_hour_is_not_asked_of_the_ca_by_a_run_with_a_version_and_the_run_without_one_is_not_held()
 {
    let rig = rig();
    let now = unix_now().unwrap();
    let record = format!(
        "a.test {} {} {}\nx.test {} {} {}\n",
        now - 3000,
        now - 2000,
        now - 1000,
        now - 3000,
        now - 2000,
        now - 1000
    );
    fs::write(rig.challenges.join(".failed"), &record).unwrap();
    // The run with the version of a.test is refused for that site, with the time from which a new try is allowed, and
    // the CA is not asked (a run that asked would stop at the file of the authorities, which the rig does not have).
    let (exit, out, err) = renewed(&rig, Some(rig.other));
    assert_eq!((exit, out.as_str()), (Exit::Failed, "site a failed\n"));
    let until = utc(now - 3000 + 3600);
    assert!(
        err.starts_with(&format!(
            "acme renew: site a: the CA found the challenge of a.test wrong 3 times in the last hour, and is not asked again until {until} UTC (in "
        )),
        "{err}"
    );
    assert!(!err.contains("ca_file cannot be used"), "{err}");
    assert_eq!(
        fs::read_to_string(rig.challenges.join(".failed")).unwrap(),
        record
    );
    // The same through `serve`, and the answer ends with the code.
    let request = format!("issue {}\n", hex(&rig.other));
    let (exit, out, err) = served(&rig, request.as_bytes());
    assert_eq!(
        (exit, out.as_str()),
        (Exit::Failed, "site a failed\nexit 1\n")
    );
    assert!(err.contains("is not asked again until"), "{err}");
    // The run without a version is not refused: the site x of `current` goes on to the CA, as far as the rig lets it.
    let (exit, out, err) = renewed(&rig, None);
    assert_eq!((exit, out.as_str()), (Exit::Failed, "site x failed\n"));
    assert!(err.contains("ca_file cannot be used"), "{err}");
    // A host of another site is not held for it: only the sites that have a held host are.
    fs::write(rig.challenges.join(".failed"), "other.test 1 2 3\n").unwrap();
    let (_, _, err) = renewed(&rig, Some(rig.other));
    assert!(err.contains("ca_file cannot be used"), "{err}");
}

#[test]
fn a_run_that_asks_for_no_challenge_file_does_not_touch_the_lock_or_the_directory_of_the_challenges()
 {
    let rig = rig();
    // Another run holds the lock, and the directory is gone: neither is looked at before the first file of a challenge.
    let held = Guard::take(&rig.challenges).unwrap();
    for version in [Some(rig.other), None] {
        let (exit, _, err) = renewed(&rig, version);
        assert_eq!(exit, Exit::Failed);
        assert!(err.contains("ca_file cannot be used"), "{err}");
        assert!(!err.contains("running"), "{err}");
    }
    drop(held);
    fs::remove_dir_all(&rig.challenges).unwrap();
    let (exit, _, err) = renewed(&rig, Some(rig.other));
    assert_eq!(exit, Exit::Failed);
    assert!(err.contains("ca_file cannot be used"), "{err}");
}

#[test]
fn serve_runs_the_one_request_and_ends_its_answer_with_the_code_and_a_request_that_is_not_taken_is_exit_2()
 {
    let rig = rig();
    let request = format!("issue {}\n", hex(&rig.other));
    let (exit, out, err) = served(&rig, request.as_bytes());
    assert_eq!(
        (exit, out.as_str()),
        (Exit::Failed, "site a failed\nexit 1\n"),
        "{err}"
    );
    // A failure that nothing of the CA counted is tried again at once, with the same answer.
    let (exit, out, _) = served(&rig, request.as_bytes());
    assert_eq!(
        (exit, out.as_str()),
        (Exit::Failed, "site a failed\nexit 1\n")
    );
    // A version that the store does not have is exit 2.
    let unknown = format!("issue {}\n", "09".repeat(32));
    let (exit, out, err) = served(&rig, unknown.as_bytes());
    assert_eq!((exit, out.as_str()), (Exit::Usage, "exit 2\n"));
    assert!(
        err.starts_with("acme renew: configuration refused: "),
        "{err}"
    );
    for (input, why) in [
        (
            &b"fetch\n"[..],
            "the request is not one that this command takes",
        ),
        (
            b"import 3\nabc",
            "the request is not one that this command takes",
        ),
        (
            b"issue ab\n",
            "the request is not one that this command takes",
        ),
        (b"issue", "the request was cut short"),
        (b"", "the request was cut short"),
    ] {
        let (exit, out, err) = served(&rig, input);
        assert_eq!((exit, out.as_str()), (Exit::Usage, "exit 2\n"), "{input:?}");
        assert_eq!(err, format!("acme renew: {why}\n"), "{input:?}");
    }
}
