use std::fs;
use std::io::Cursor;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use serde_json::json;

use super::*;
use crate::log::recording;
use crate::managed::store::tests::Fixture;
use crate::rules::switch::tests::{TestDir, scratch};

/// The arguments of `import`, and what the command wrote: its exit, the standard output and the lines of the log.
fn import(args: &[&std::ffi::OsStr]) -> (Exit, String, Vec<String>) {
    let args: Vec<OsString> = std::iter::once("import".into())
        .chain(args.iter().map(|arg| (*arg).to_owned()))
        .collect();
    run_with(&args)
}

fn run_with(args: &[OsString]) -> (Exit, String, Vec<String>) {
    let (log, lines) = recording();
    let mut out = Vec::new();
    let exit = run(args, &mut out, &log);
    let said = lines.texts();
    (exit, String::from_utf8(out).unwrap(), said)
}

/// The main file with a `reputation_store` at `store`, and the list `text` in a file.
struct Rig {
    fixture: Fixture,
    store: TestDir,
    config: PathBuf,
    list: PathBuf,
}

fn rig(text: &str) -> Rig {
    let fixture = Fixture::new();
    let store = scratch();
    let dir = store.0.clone();
    let config = fixture.main_file(|m| m["reputation_store"] = json!({"dir": dir}));
    let list = fixture.dir().join("list.txt");
    fs::write(&list, text).unwrap();
    Rig {
        fixture,
        store,
        config,
        list,
    }
}

#[test]
fn a_list_is_put_in_and_chosen_and_the_same_one_again_is_said_to_be_there() {
    let rig = rig("; a list\n20.0.0.0/8\n!20.1.0.0/16\n10.0.0.0/8\n2a00::/16\n");
    let (exit, out, said) = import(&[rig.config.as_os_str(), rig.list.as_os_str()]);
    assert_eq!((exit, said.len()), (Exit::Done, 0), "{said:?}");
    let sha = hex(&crate::rules::bundle::sha256(&fs::read(&rig.list).unwrap()));
    assert_eq!(
        out,
        format!(
            "{sha} created\nentries 4 blocked 3 allowed 1 special 1 ipv4_ranges 1 ipv6_ranges 1 ipv4_addresses {} ipv6_addresses {}\n",
            1u64 << 24,
            1u128 << 112
        )
    );
    assert!(
        fs::read_dir(&rig.store.0).unwrap().count() == 3
            && fs::read(rig.store.0.join("current")).unwrap() == format!("{sha}\n").as_bytes()
    );
    let (exit, again, _) = import(&[rig.config.as_os_str(), rig.list.as_os_str()]);
    assert_eq!(exit, Exit::Done);
    assert!(again.starts_with(&format!("{sha} existing\n")), "{again}");
    // A copy in the store that is not what its name says is written again, and the command says so.
    fs::write(rig.store.0.join(format!("{sha}.list")), b"22.0.0.0/8\n").unwrap();
    let (exit, repaired, _) = import(&[rig.config.as_os_str(), rig.list.as_os_str()]);
    assert_eq!(exit, Exit::Done);
    assert!(
        repaired.starts_with(&format!("{sha} repaired, the stored copy was broken\n")),
        "{repaired}"
    );
    drop(rig.fixture);
}

#[test]
fn what_is_wrong_is_a_line_and_an_exit_and_changes_nothing() {
    let rig = rig("20.0.0.0/8\nnot an address\n");
    let args = [rig.config.as_os_str(), rig.list.as_os_str()];
    // A list that is refused: the sentence and the number of the line.
    let (exit, out, said) = import(&args);
    assert_eq!((exit, out.as_str()), (Exit::Failed, ""));
    assert_eq!(
        said,
        ["reputation import: a reputation list entry is malformed (line 2)"]
    );
    assert_eq!(fs::read_dir(&rig.store.0).unwrap().count(), 1);
    // A list that is not there, that is a directory and that is a link.
    let dir = rig.fixture.dir().to_path_buf();
    for (name, why) in [
        ("none", "the list does not exist"),
        ("", "the list is not a regular file or is over 8 MiB"),
    ] {
        let file = dir.join(name);
        let (exit, _, said) = import(&[rig.config.as_os_str(), file.as_os_str()]);
        assert_eq!(exit, Exit::Failed);
        assert!(
            said[0].starts_with(&format!("reputation import: {why}: ")),
            "{said:?}"
        );
    }
    let link = dir.join("link");
    std::os::unix::fs::symlink(&rig.list, &link).unwrap();
    assert_eq!(
        import(&[rig.config.as_os_str(), link.as_os_str()]).0,
        Exit::Failed
    );
    // 8 MiB and one more byte.
    let big = dir.join("big");
    fs::write(&big, vec![b'#'; MAX_BYTES + 1]).unwrap();
    assert_eq!(
        import(&[rig.config.as_os_str(), big.as_os_str()]).0,
        Exit::Failed
    );
    // A store that another command holds is told before the list is read: a list that is not there is not found.
    {
        let held = crate::policy::reputation::Store::open(&rig.store.0).unwrap();
        let _writer = held.writer().unwrap();
        let none = dir.join("none");
        let (exit, _, said) = import(&[rig.config.as_os_str(), none.as_os_str()]);
        assert_eq!(exit, Exit::Failed);
        assert_eq!(said, ["reputation import: the reputation store is in use"]);
    }
    // A store that is open to others is not used, and nothing is written to it.
    fs::set_permissions(&rig.store.0, fs::Permissions::from_mode(0o755)).unwrap();
    fs::write(&rig.list, "20.0.0.0/8\n").unwrap();
    let (exit, _, said) = import(&args);
    assert_eq!(exit, Exit::Failed);
    assert_eq!(
        said,
        ["reputation import: the reputation store does not have the permission 0700"]
    );
    assert_eq!(fs::read_dir(&rig.store.0).unwrap().count(), 1);
}

#[test]
fn a_wrong_argument_or_a_configuration_that_is_refused_is_a_usage_error() {
    let rig = rig("20.0.0.0/8\n");
    let config = rig.config.as_os_str().to_owned();
    let list = rig.list.as_os_str().to_owned();
    let words = |words: &[&OsString]| words.iter().map(|word| (*word).clone()).collect::<Vec<_>>();
    let import = OsString::from("import");
    let relative = OsString::from("config.json");
    for args in [
        vec![],
        words(&[&OsString::from("export"), &config, &list]),
        words(&[&import]),
        words(&[&import, &config]),
        words(&[&import, &config, &list, &list]),
        words(&[&import, &relative, &list]),
    ] {
        let (exit, out, said) = run_with(&args);
        assert_eq!((exit, out.as_str()), (Exit::Usage, ""), "{args:?}");
        assert_eq!(said[said.len() - 3..], USAGE, "{said:?}");
    }
    // A file that is no configuration, and one that has no `reputation_store`.
    let broken = rig.fixture.dir().join("broken.json");
    fs::write(&broken, "{").unwrap();
    let (exit, _, said) = import_with(&broken, &rig.list);
    assert_eq!(exit, Exit::Usage);
    assert_eq!(
        said,
        ["reputation import: configuration refused: configuration is not valid JSON"]
    );
    let plain = rig.fixture.main_file(|_| {});
    let (exit, _, said) = import_with(&plain, &rig.list);
    assert_eq!(exit, Exit::Usage);
    assert_eq!(
        said,
        ["reputation import: configuration refused: there is no reputation_store object"]
    );
}

fn import_with(config: &std::path::Path, list: &std::path::Path) -> (Exit, String, Vec<String>) {
    import(&[config.as_os_str(), list.as_os_str()])
}

/// The arguments of `fetch`, and what the command wrote.
fn fetch(args: &[&std::ffi::OsStr]) -> (Exit, String, Vec<String>) {
    let args: Vec<OsString> = std::iter::once("fetch".into())
        .chain(args.iter().map(|arg| (*arg).to_owned()))
        .collect();
    run_with(&args)
}

/// The main file with a `reputation_store` that has a `feed` whose files are in the root of the fixture (the file
/// of the URL is not made unless a test makes it), written in place of the one that is there.
fn write_feed(rig: &Rig) {
    let (url, ca) = (
        rig.fixture.root().join("feed.url"),
        rig.fixture.root().join("roots.pem"),
    );
    let dir = rig.store.0.clone();
    rig.fixture.main_file(|m| {
        m["reputation_store"] = json!({"dir": dir, "feed": {"url_file": url, "ca_file": ca}});
    });
}

fn fetch_rig() -> Rig {
    let rig = rig("20.0.0.0/8\n");
    write_feed(&rig);
    rig
}

#[test]
fn fetch_takes_one_absolute_clean_path_and_says_the_usage_for_anything_else() {
    let rig = fetch_rig();
    let config = rig.config.as_os_str().to_owned();
    let (fetch_word, relative) = (OsString::from("fetch"), OsString::from("config.json"));
    for (args, why) in [
        (vec![], "a command is missing"),
        (
            vec![fetch_word.clone()],
            "fetch takes one argument, the configuration file",
        ),
        (
            vec![fetch_word.clone(), config.clone(), config.clone()],
            "fetch takes one argument, the configuration file",
        ),
        (
            vec![fetch_word.clone(), relative],
            "the configuration file is not an absolute clean path",
        ),
    ] {
        let (exit, out, said) = run_with(&args);
        assert_eq!((exit, out.as_str()), (Exit::Usage, ""), "{args:?}");
        assert_eq!(said[0], format!("reputation: {why}"), "{said:?}");
        assert_eq!(said[said.len() - 3..], USAGE, "{said:?}");
        assert_eq!(said.len(), 4);
    }
}

#[test]
fn fetch_needs_the_feed_and_the_store_is_looked_at_before_the_url_is_read_or_anything_is_sent() {
    let rig = fetch_rig();
    let config = rig.config.as_os_str();
    // A file with the store and no feed.
    let plain = rig.fixture.main_file(|m| {
        m["reputation_store"] = json!({"dir": rig.store.0});
    });
    let (exit, out, said) = fetch(&[plain.as_os_str()]);
    assert_eq!((exit, out.as_str()), (Exit::Usage, ""));
    assert_eq!(
        said,
        ["reputation fetch: configuration refused: there is no reputation_store feed object"]
    );
    let none = rig.fixture.main_file(|_| {});
    assert_eq!(
        fetch(&[none.as_os_str()]).2,
        ["reputation fetch: configuration refused: there is no reputation_store object"]
    );
    write_feed(&rig);
    // The file of the URL is not there: the command ends with that, and the store is as it was.
    let (exit, out, said) = fetch(&[config]);
    assert_eq!((exit, out.as_str()), (Exit::Failed, ""));
    assert_eq!(
        said,
        ["reputation fetch: the reputation url_file cannot be used"]
    );
    assert_eq!(fs::read_dir(&rig.store.0).unwrap().count(), 1);
    // A store that is in use, one whose chosen list is not as its record says, and one with a list and no record: the
    // command ends with the sentence of the store, which comes before the URL.
    {
        let held = crate::policy::reputation::Store::open(&rig.store.0).unwrap();
        let _writer = held.writer().unwrap();
        let (exit, _, said) = fetch(&[config]);
        assert_eq!(exit, Exit::Failed);
        assert_eq!(said, ["reputation fetch: the reputation store is in use"]);
    }
    put_in_rig(&rig);
    let sha = hex(&crate::rules::bundle::sha256(&fs::read(&rig.list).unwrap()));
    let list = rig.store.0.join(format!("{sha}.list"));
    fs::write(&list, b"22.0.0.0/8\n").unwrap();
    let (exit, _, said) = fetch(&[config]);
    assert_eq!(exit, Exit::Failed);
    assert_eq!(
        said,
        ["reputation fetch: the chosen reputation list differs from its record"]
    );
    fs::write(&list, "20.0.0.0/8\n").unwrap();
    fs::remove_file(rig.store.0.join("current")).unwrap();
    let (exit, _, said) = fetch(&[config]);
    assert_eq!(exit, Exit::Failed);
    assert_eq!(
        said,
        [
            "reputation fetch: the reputation store has a list and no record of the one that was chosen"
        ]
    );
}

/// The list of the rig is put in by `import`.
fn put_in_rig(rig: &Rig) {
    let (exit, _, said) = import(&[rig.config.as_os_str(), rig.list.as_os_str()]);
    assert_eq!((exit, said.len()), (Exit::Done, 0), "{said:?}");
}

// ---- `serve`, the command as a socket unit starts it ----

/// The command `serve` with `input` as the connection: its exit, the standard output (the answer ends with its last
/// line) and the lines of the log.
fn serve_with(rig: &Rig, input: &[u8]) -> (Exit, String, Vec<String>) {
    let (log, lines) = recording();
    let mut out = Vec::new();
    let exit = serve(&rig.config, Cursor::new(input.to_vec()), &mut out, &log);
    (exit, String::from_utf8(out).unwrap(), lines.texts())
}

fn sent(list: &str, force: bool) -> Vec<u8> {
    let force = if force { " force" } else { "" };
    format!("import {}{force}\n{list}", list.len()).into_bytes()
}

#[test]
fn a_list_that_serve_is_sent_is_held_against_the_list_in_use_unless_force_is_there() {
    let rig = rig("20.0.0.0/8\n");
    put_in_rig(&rig);
    // Near the list in use (the same range, a note more): taken, and the answer ends with the code.
    let (exit, out, said) = serve_with(&rig, &sent("; same\n20.0.0.0/8\n", false));
    assert_eq!((exit, said.len()), (Exit::Done, 0), "{said:?}");
    assert!(
        out.contains(" created\n") || out.contains(" existing\n"),
        "{out}"
    );
    assert!(out.ends_with("\nexit 0\n"), "{out}");
    // Far from it (three ranges for one): refused with the sentence, nothing changes, and the code is 1.
    let far = "30.0.0.0/8\n40.0.0.0/8\n50.0.0.0/8\n";
    let before = fs::read(rig.store.0.join("current")).unwrap();
    let (exit, out, said) = serve_with(&rig, &sent(far, false));
    assert_eq!((exit, out.as_str()), (Exit::Failed, "exit 1\n"));
    assert_eq!(
        said,
        ["reputation import: the reputation list differs too much from the current list"]
    );
    assert_eq!(fs::read(rig.store.0.join("current")).unwrap(), before);
    // With `force` it is put in and chosen, as the command by hand puts in a list.
    let (exit, out, said) = serve_with(&rig, &sent(far, true));
    assert_eq!((exit, said.len()), (Exit::Done, 0), "{said:?}");
    let sha = hex(&crate::rules::bundle::sha256(far.as_bytes()));
    assert!(out.starts_with(&format!("{sha} created\n")), "{out}");
    assert_eq!(
        fs::read(rig.store.0.join("current")).unwrap(),
        format!("{sha}\n").as_bytes()
    );
    // A list that is refused is refused whatever `force` says.
    let (exit, out, said) = serve_with(&rig, &sent("20.0.0.0/8\nnot an address\n", true));
    assert_eq!((exit, out.as_str()), (Exit::Failed, "exit 1\n"));
    assert_eq!(
        said,
        ["reputation import: a reputation list entry is malformed (line 2)"]
    );
}

#[test]
fn a_store_whose_choice_cannot_be_read_takes_a_list_from_serve_only_with_force() {
    let rig = rig("20.0.0.0/8\n");
    put_in_rig(&rig);
    fs::remove_file(rig.store.0.join("current")).unwrap();
    let list = "30.0.0.0/8\n";
    let (exit, out, said) = serve_with(&rig, &sent(list, false));
    assert_eq!((exit, out.as_str()), (Exit::Failed, "exit 1\n"));
    assert_eq!(
        said,
        [
            "reputation import: the reputation store has a list and no record of the one that was chosen"
        ]
    );
    let (exit, _, said) = serve_with(&rig, &sent(list, true));
    assert_eq!((exit, said.len()), (Exit::Done, 0), "{said:?}");
}

#[test]
fn a_fetch_that_serve_is_asked_for_waits_ten_minutes_after_a_list_was_put_in() {
    let rig = fetch_rig();
    // Nothing is chosen yet: the fetch goes on to the file of the URL, which is not there.
    let (exit, out, said) = serve_with(&rig, b"fetch\n");
    assert_eq!((exit, out.as_str()), (Exit::Failed, "exit 1\n"));
    assert_eq!(
        said,
        ["reputation fetch: the reputation url_file cannot be used"]
    );
    // A list that was put in just now is not replaced, and nothing of the feed is looked at.
    put_in_rig(&rig);
    let (exit, out, said) = serve_with(&rig, b"fetch\n");
    assert_eq!((exit, out.as_str()), (Exit::Failed, "exit 1\n"));
    assert_eq!(
        said,
        ["reputation fetch: the list in use was put in less than 10 minutes ago"]
    );
    // The command by hand has no such wait.
    let (_, _, said) = fetch(&[rig.config.as_os_str()]);
    assert_eq!(
        said,
        ["reputation fetch: the reputation url_file cannot be used"]
    );
    // The time of `current` is the time that the list was put in: 9 minutes 59 seconds ago is too soon, 10 minutes is not.
    let current = fs::File::options()
        .write(true)
        .open(rig.store.0.join("current"))
        .unwrap();
    current
        .set_modified(SystemTime::now() - Duration::from_secs(599))
        .unwrap();
    assert_eq!(serve_with(&rig, b"fetch\n").2.len(), 1);
    assert!(serve_with(&rig, b"fetch\n").2[0].contains("less than 10 minutes"));
    current
        .set_modified(SystemTime::now() - Duration::from_secs(601))
        .unwrap();
    assert_eq!(
        serve_with(&rig, b"fetch\n").2,
        ["reputation fetch: the reputation url_file cannot be used"]
    );
    // A time that is after the clock (it was set back) is not held against the fetch: the fetch goes on.
    current
        .set_modified(SystemTime::now() + Duration::from_secs(3600))
        .unwrap();
    assert_eq!(
        serve_with(&rig, b"fetch\n").2,
        ["reputation fetch: the reputation url_file cannot be used"]
    );
}

#[test]
fn a_request_that_serve_does_not_take_is_exit_2_with_its_sentence_and_changes_nothing() {
    let rig = rig("20.0.0.0/8\n");
    for (input, why) in [
        (
            &b"issue 0000000000000000000000000000000000000000000000000000000000000000\n"[..],
            "the request is not one that this command takes",
        ),
        (
            b"export\n",
            "the request is not one that this command takes",
        ),
        (
            b"import 0\n",
            "the request is not one that this command takes",
        ),
        (b"fetch", "the request was cut short"),
        (b"import 10\n20.0.0.0", "the request was cut short"),
        (b"", "the request was cut short"),
    ] {
        let (exit, out, said) = serve_with(&rig, input);
        assert_eq!((exit, out.as_str()), (Exit::Usage, "exit 2\n"), "{input:?}");
        assert_eq!(said, [format!("reputation: {why}")], "{input:?}");
    }
    assert_eq!(fs::read_dir(&rig.store.0).unwrap().count(), 0);
}

#[test]
fn serve_takes_one_absolute_clean_path() {
    let word = OsString::from("serve");
    for (args, why) in [
        (
            vec![word.clone()],
            "serve takes one argument, the configuration file",
        ),
        (
            vec![word.clone(), "config.json".into()],
            "the configuration file is not an absolute clean path",
        ),
        (
            vec![word.clone(), "/etc/a.json".into(), "/etc/b.json".into()],
            "serve takes one argument, the configuration file",
        ),
    ] {
        assert_eq!(parse(&args).err(), Some(why), "{args:?}");
    }
    assert!(matches!(
        parse(&[word, "/etc/a.json".into()]),
        Ok(Command::Serve { .. })
    ));
}
