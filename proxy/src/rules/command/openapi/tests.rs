use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::AtomicU32;

use super::super::{Exit, run};
use super::*;

/// A fresh 0700 directory under the temp directory (`TMPDIR`), removed with everything in it when dropped.
struct TestDir(PathBuf);

impl TestDir {
    fn put(&self, name: &str, data: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, data).unwrap();
        path
    }

    fn names(&self, dir: &str) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(self.0.join(dir))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> TestDir {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tukuyomi-proxy-openapi-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(dir.join("out")).unwrap();
    TestDir(dir)
}

const SMALL: &str = include_str!("../../openapi/testdata/small.json");

/// Runs `rules openapi` with `args` and returns the exit and the two outputs.
fn openapi(dir: &TestDir, document: &str, extra: &[&str]) -> (Exit, String, String) {
    let mut args = vec![
        OsString::from("openapi"),
        dir.0.join(document).into_os_string(),
    ];
    for text in ["--host", "api.example.test", "--prefix", "/api/v1", "--out"] {
        args.push(OsString::from(text));
    }
    args.push(dir.0.join("out").into_os_string());
    args.extend(extra.iter().map(OsString::from));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let exit = run(&args, &mut out, &mut err);
    (
        exit,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

#[test]
fn the_arguments_are_checked_before_a_file_is_read() {
    let dir = scratch();
    let run_with = |args: &[&str]| {
        let args: Vec<OsString> = args.iter().map(OsString::from).collect();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let exit = run(&args, &mut out, &mut err);
        (exit, String::from_utf8(err).unwrap())
    };
    for args in [
        &["openapi"][..],
        &["openapi", "--host", "a"],
        &["openapi", "d.json", "--prefix", "/a", "--out", "o"],
        &["openapi", "d.json", "--host", "a.test", "--out", "o"],
        &["openapi", "d.json", "--host", "a.test", "--prefix", "/a"],
        &[
            "openapi", "d.json", "--host", "a.test", "--prefix", "/a", "--out", "o", "--engine",
            "Coraza",
        ],
        &[
            "openapi", "d.json", "--host", "a.test", "--prefix", "/a", "--out", "o", "--out", "p",
        ],
        &[
            "openapi", "d.json", "--host", "a.test", "--prefix", "/a/", "--out", "o",
        ],
        &[
            "openapi",
            "d.json",
            "--host",
            "a.test",
            "--prefix",
            "/a",
            "--out",
            "o",
            "--id-base",
            "65000",
        ],
        &[
            "openapi", "d.json", "--host", "a.test", "--prefix", "/a", "--out", "o", "--name",
            "a b",
        ],
        &[
            "openapi", "d.json", "--host", "a.test", "--prefix", "/a", "--out", "o", "--bogus",
        ],
    ] {
        let (exit, err) = run_with(args);
        assert_eq!(exit, Exit::Usage, "{args:?}: {err}");
        assert!(err.starts_with("rules: "), "{err}");
    }
    assert!(dir.names("out").is_empty());
}

#[test]
fn a_document_that_is_refused_writes_nothing() {
    let dir = scratch();
    dir.put("d.json", r#"{"swagger":"2.0","paths":{}}"#);
    let (exit, out, err) = openapi(&dir, "d.json", &[]);
    assert_eq!(exit, Exit::Failed);
    assert!(out.is_empty());
    assert!(
        err.starts_with("rules openapi: the document is not OpenAPI 3.0 or 3.1"),
        "{err}"
    );
    assert_eq!(
        dir.names("out"),
        ["openapi-api.lock"],
        "only the lock, which is no output"
    );
    // The document is not there, is a link, or is larger than 4 MiB.
    assert!(
        openapi(&dir, "missing.json", &[])
            .2
            .contains("the document does not exist")
    );
    symlink(dir.0.join("d.json"), dir.0.join("link.json")).unwrap();
    assert!(
        openapi(&dir, "link.json", &[])
            .2
            .contains("the document is a link")
    );
    dir.put("big.json", &" ".repeat((4 << 20) + 1));
    assert!(
        openapi(&dir, "big.json", &[])
            .2
            .contains("is not a regular file or is larger than its limit")
    );
}

#[test]
fn what_is_declared_and_not_checked_stops_the_command_unless_it_is_allowed() {
    let dir = scratch();
    let unchecked = SMALL.replace(
        r#""type": "integer", "minimum": 1, "maximum": 100"#,
        r#""type": "integer", "multipleOf": 5"#,
    );
    dir.put("d.json", &unchecked);
    let (exit, out, err) = openapi(&dir, "d.json", &[]);
    assert_eq!(exit, Exit::Failed);
    assert!(out.is_empty());
    assert!(err.contains("not checked: paths./pets.get.parameters[0](limit): the keyword multipleOf is not checked"), "{err}");
    assert!(err.contains("no file of the rules was written"), "{err}");
    assert_eq!(dir.names("out"), ["openapi-api.lock"]);
    let (exit, out, err) = openapi(&dir, "d.json", &["--allow-unenforced"]);
    assert_eq!(
        (exit, err.contains("1 not checked")),
        (Exit::Done, true),
        "{err}"
    );
    assert!(
        out.lines()
            .any(|l| l == format!("{}/out/openapi-api-coraza.conf", dir.0.display()))
    );
    assert!(
        dir.names("out")
            .contains(&"openapi-api.table.json".to_owned())
    );
}

#[test]
fn the_files_are_written_whole_and_the_lines_to_import_them_are_given() {
    let dir = scratch();
    dir.put("d.json", SMALL);
    let (exit, out, err) = openapi(&dir, "d.json", &[]);
    assert_eq!(exit, Exit::Done, "{err}");
    assert_eq!(
        dir.names("out"),
        [
            "openapi-api-1.json",
            "openapi-api-coraza.conf",
            "openapi-api-coraza.report.txt",
            "openapi-api.lock",
            "openapi-api.table.json"
        ]
    );
    let base = format!("{}/out", dir.0.display());
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines[0], format!("{base}/openapi-api-coraza.conf"));
    assert_eq!(lines[1], format!("{base}/openapi-api-1.json"));
    assert!(lines.iter().any(|l| *l == format!("tukuyomi-proxy rules import <config> --crs <crs> --rules-before {base}/openapi-api-coraza.conf --data {base}/openapi-api-1.json")));
    assert!(lines.iter().any(|l| *l == format!("tukuyomi-proxy rules import <config> --base <fingerprint> --put rules/openapi-api-coraza.conf={base}/openapi-api-coraza.conf --put rules/openapi-api-1.json={base}/openapi-api-1.json")));
    // No temporary file is left, and the same run again makes the same files.
    let before = fs::read(dir.0.join("out/openapi-api-coraza.conf")).unwrap();
    assert_eq!(openapi(&dir, "d.json", &[]).0, Exit::Done);
    assert_eq!(
        fs::read(dir.0.join("out/openapi-api-coraza.conf")).unwrap(),
        before
    );
    assert!(dir.names("out").iter().all(|n| !n.ends_with(".tmp")));
    // Another engine and the mode block: another file name, the same table.
    let (exit, out, _) = openapi(&dir, "d.json", &["--engine", "modsecurity", "--block"]);
    assert_eq!(exit, Exit::Done);
    assert!(
        out.lines()
            .next()
            .unwrap()
            .ends_with("openapi-api-modsecurity.conf")
    );
    assert!(!out.contains("--data /"));
}

#[test]
fn a_schema_file_of_an_earlier_run_that_is_not_used_is_named_for_remove() {
    let dir = scratch();
    dir.put("d.json", SMALL);
    assert_eq!(openapi(&dir, "d.json", &[]).0, Exit::Done);
    dir.put(
        "d.json",
        &SMALL.replace(
            r##""schema": {"$ref": "#/components/schemas/Pet"}"##,
            r#""schema": {"type": "object"}"#,
        ),
    );
    let (exit, out, _) = openapi(&dir, "d.json", &[]);
    assert_eq!(exit, Exit::Done);
    assert!(out.contains("openapi-api-2.json"));
    assert!(
        out.lines()
            .any(|l| l == "#   --remove rules/openapi-api-1.json"),
        "{out}"
    );
    // The file of the earlier run is not deleted by the command: it is the operator's.
    assert!(dir.names("out").contains(&"openapi-api-1.json".to_owned()));
}

#[test]
fn a_directory_or_a_name_that_is_not_what_it_should_be_is_refused_before_a_file_is_written() {
    let dir = scratch();
    dir.put("d.json", SMALL);
    // The directory of --out is a link.
    symlink(dir.0.join("out"), dir.0.join("out-link")).unwrap();
    let args: Vec<OsString> = [
        "openapi",
        dir.0.join("d.json").to_str().unwrap(),
        "--host",
        "a.test",
        "--prefix",
        "/",
        "--out",
        dir.0.join("out-link").to_str().unwrap(),
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let (mut out, mut err) = (Vec::new(), Vec::new());
    assert_eq!(run(&args, &mut out, &mut err), Exit::Failed);
    assert!(
        String::from_utf8(err)
            .unwrap()
            .contains("the directory of --out")
    );
    // A name of an output that is a link: nothing is written, not even the others.
    let target = dir.put("elsewhere", "keep");
    symlink(&target, dir.0.join("out/openapi-api-coraza.report.txt")).unwrap();
    let (exit, _, err) = openapi(&dir, "d.json", &[]);
    assert_eq!(exit, Exit::Failed);
    assert!(
        err.contains("is not a regular file; it is not replaced"),
        "{err}"
    );
    assert_eq!(fs::read_to_string(&target).unwrap(), "keep");
    assert!(
        !dir.names("out")
            .iter()
            .any(|n| n.ends_with(".conf") || n.ends_with(".tmp"))
    );
}

#[test]
fn two_runs_do_not_write_one_directory_at_the_same_time() {
    let dir = scratch();
    dir.put("d.json", SMALL);
    let held = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.0.join("out/openapi-api.lock"))
        .unwrap();
    held.try_lock().unwrap();
    let (exit, _, err) = openapi(&dir, "d.json", &[]);
    assert_eq!(exit, Exit::Failed);
    assert!(err.contains("another run holds the lock"), "{err}");
    // Another name has its own lock and its own files.
    assert_eq!(openapi(&dir, "d.json", &["--name", "other"]).0, Exit::Done);
    held.unlock().unwrap();
    assert_eq!(openapi(&dir, "d.json", &[]).0, Exit::Done);
}

#[test]
fn a_table_that_cannot_be_used_is_not_replaced() {
    let dir = scratch();
    dir.put("d.json", SMALL);
    fs::write(dir.0.join("out/openapi-api.table.json"), "{\"version\":2}").unwrap();
    let (exit, _, err) = openapi(&dir, "d.json", &[]);
    assert_eq!(exit, Exit::Failed);
    assert!(
        err.contains("the table of an earlier run cannot be used"),
        "{err}"
    );
    assert_eq!(
        fs::read_to_string(dir.0.join("out/openapi-api.table.json")).unwrap(),
        "{\"version\":2}"
    );
}

#[test]
fn a_link_to_the_directory_is_refused_with_a_slash_after_it_as_well() {
    let dir = scratch();
    dir.put("d.json", SMALL);
    symlink(dir.0.join("out"), dir.0.join("out-link")).unwrap();
    for out in ["out-link", "out-link/", "out-link//"] {
        let args: Vec<OsString> = [
            "openapi",
            dir.0.join("d.json").to_str().unwrap(),
            "--host",
            "a.test",
            "--prefix",
            "/",
            "--out",
            &format!("{}/{out}", dir.0.display()),
        ]
        .iter()
        .map(OsString::from)
        .collect();
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        assert_eq!(run(&args, &mut stdout, &mut stderr), Exit::Failed, "{out}");
        assert!(
            String::from_utf8(stderr)
                .unwrap()
                .contains("is a link or is not a directory"),
            "{out}"
        );
    }
    assert!(dir.names("out").is_empty());
}

#[test]
fn a_word_of_a_line_is_one_word_for_a_shell_whatever_the_bytes_are() {
    assert_eq!(word_of(b"/tmp/out/a.conf"), "/tmp/out/a.conf");
    assert_eq!(word_of(b"/tmp/a b"), "'/tmp/a b'");
    assert_eq!(word_of(b"/tmp/it's"), "'/tmp/it'\\''s'");
    // A byte that is not 0x20 to 0x7e is `\xNN` in the form of bash, zsh and ksh, never a letter that the terminal could show
    // as something else.
    assert_eq!(word_of("/tmp/\u{e9}".as_bytes()), "$'/tmp/\\xc3\\xa9'");
    assert_eq!(word_of(b"/tmp/a\nb"), "$'/tmp/a\\x0ab'");
    assert_eq!(word_of(b"/tmp/\xff'\\"), "$'/tmp/\\xff\\'\\\\'");
    assert_eq!(word_of(b""), "''");
}

#[test]
fn the_lines_to_import_name_a_directory_with_a_name_of_other_letters_in_one_word() {
    let dir = scratch();
    dir.put("d.json", SMALL);
    fs::create_dir(dir.0.join("out-\u{e9}")).unwrap();
    let args: Vec<OsString> = [
        "openapi",
        dir.0.join("d.json").to_str().unwrap(),
        "--host",
        "a.test",
        "--prefix",
        "/",
        "--out",
        dir.0.join("out-\u{e9}").to_str().unwrap(),
    ]
    .iter()
    .map(OsString::from)
    .collect();
    let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
    assert_eq!(run(&args, &mut stdout, &mut stderr), Exit::Done);
    let out = String::from_utf8(stdout).unwrap();
    assert!(out.contains("out-\\xc3\\xa9"), "{out}");
    assert!(!out.contains('\u{e9}'), "{out}");
    assert!(
        out.lines()
            .any(|l| l.contains("--put 'rules/") || l.contains("--put $'rules/")),
        "{out}"
    );
}

#[test]
fn counts_are_said_in_the_singular_for_one() {
    let dir = scratch();
    dir.put(
        "d.json",
        r#"{"openapi":"3.0.3","paths":{"/a":{"get":{"responses":{"200":{"description":"ok"}}}}}}"#,
    );
    let (exit, _, err) = openapi(&dir, "d.json", &[]);
    assert_eq!(exit, Exit::Done, "{err}");
    assert!(err.contains("1 operation, "), "{err}");
    assert!(!err.contains("1 operations"), "{err}");
}

#[test]
fn zeros_at_the_start_of_the_base_of_the_numbers_do_not_matter() {
    let dir = scratch();
    dir.put("d.json", SMALL);
    let (exit, _, err) = openapi(&dir, "d.json", &["--id-base", "0000060000"]);
    assert_eq!(exit, Exit::Done, "{err}");
    let table = fs::read_to_string(dir.0.join("out/openapi-api.table.json")).unwrap();
    assert!(table.contains("\"id_base\":60000"), "{table}");
    for wrong in ["0", "000000", "65000", "0x10000", "1000000"] {
        let (exit, _, err) = openapi(&dir, "d.json", &["--id-base", wrong]);
        assert_eq!(exit, Exit::Usage, "{wrong}: {err}");
    }
}
