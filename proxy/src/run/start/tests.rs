use super::*;
use crate::log;
use crate::rules::switch::tests::{TestDir, scratch};

fn os_args(list: &[&str]) -> Vec<OsString> {
    list.iter().map(OsString::from).collect()
}

#[test]
fn config_check_refuses_a_wrong_argument_with_exit_code_2() {
    let log = log::start_logger(log::Format::Json).unwrap();
    let wrong: [&[&str]; 5] = [
        &[],
        &["check"],
        &["check", "/etc/a.json", "/etc/b.json"],
        &["check", "etc/a.json"],
        &["verify", "/etc/a.json"],
    ];
    for list in wrong {
        assert_eq!(config_check(&os_args(list), &log), EXIT_USAGE, "{list:?}");
    }
    assert_eq!(
        check_path(&os_args(&["check", "/etc/a.json"])),
        Ok(PathBuf::from("/etc/a.json"))
    );
}

#[test]
fn admin_takes_a_configuration_file_or_bootstrap_or_reset_with_a_file_and_a_name() {
    let path = |text: &str| PathBuf::from(text);
    assert_eq!(
        admin_args(&os_args(&["/etc/a.json"])),
        Ok(AdminArgs::Run(path("/etc/a.json")))
    );
    assert_eq!(
        admin_args(&os_args(&["bootstrap", "/etc/a.json", "alice"])),
        Ok(AdminArgs::Bootstrap {
            config: path("/etc/a.json"),
            name: "alice".to_owned()
        })
    );
    assert_eq!(
        admin_args(&os_args(&["reset", "/etc/a.json", "alice"])),
        Ok(AdminArgs::Reset {
            config: path("/etc/a.json"),
            name: "alice".to_owned()
        })
    );
    let wrong: [&[&str]; 10] = [
        &[],
        &["etc/a.json"],
        &["/etc/a.json", "/etc/b.json"],
        &["bootstrap"],
        &["bootstrap", "/etc/a.json"],
        &["bootstrap", "etc/a.json", "alice"],
        &["bootstrap", "/etc/a.json", "alice", "bob"],
        &["reset"],
        &["reset", "/etc/a.json"],
        &["reset", "etc/a.json", "alice"],
    ];
    for list in wrong {
        assert!(admin_args(&os_args(list)).is_err(), "{list:?}");
    }
    let log = log::start_logger(log::Format::Json).unwrap();
    assert_eq!(admin_command(&os_args(&["etc/a.json"]), &log), EXIT_USAGE);
}

fn settings(dir: &TestDir) -> ReputationStore {
    ReputationStore {
        dir: dir.0.clone(),
        max_age: std::time::Duration::from_secs(60),
        exempt_cidrs: Vec::new(),
        feed: None,
    }
}

#[test]
fn a_reputation_store_is_checked_at_the_start_and_by_config_check_whole() {
    let dir = scratch();
    let (log, lines) = log::recording();
    // Nothing put in yet: a line, and the start goes on with no list.
    let (_, said) = reputation_start("start", &settings(&dir), &log).unwrap();
    assert_eq!(said, ["start: reputation list is not chosen yet"]);
    // A list that was put in is a line with its name, and nothing else while it is not old.
    let store = reputation::Store::open(&dir.0).unwrap();
    let sha = store.import(b"20.0.0.0/8\n").unwrap().sha256;
    let (_, said) = reputation_start("config check", &settings(&dir), &log).unwrap();
    assert_eq!(
        said,
        [format!("config check: reputation list {}", hex(&sha))]
    );
    // Once the record is older than `max_age_ms` the list is old, and still used.
    let old = SystemTime::now() - std::time::Duration::from_secs(61);
    std::fs::File::options()
        .write(true)
        .open(dir.0.join("current"))
        .unwrap()
        .set_modified(old)
        .unwrap();
    let (_, said) = reputation_start("start", &settings(&dir), &log).unwrap();
    assert_eq!(said.len(), 2);
    assert_eq!(said[1], "start: reputation list is old");
    assert!(lines.texts().is_empty());
    // A list that is broken is refused, the sentence is in a line, and no other list is taken in its place.
    let list = dir.0.join(format!("{}.list", hex(&sha)));
    std::fs::write(&list, b"not an address\n").unwrap();
    assert_eq!(
        reputation_start("start", &settings(&dir), &log).err(),
        Some(EXIT_FAILED)
    );
    assert_eq!(
        lines.texts(),
        ["start: reputation store refused: the chosen reputation list differs from its record"]
    );
    // The record lost with a list there is refused; a directory that is not private is refused.
    std::fs::remove_file(dir.0.join("current")).unwrap();
    assert_eq!(
        reputation_start("start", &settings(&dir), &log).err(),
        Some(EXIT_FAILED)
    );
    assert_eq!(
        lines.texts(),
        [
            "start: reputation store refused: the reputation store has a list and no record of the one that was chosen"
        ]
    );
    let open = scratch();
    std::fs::set_permissions(&open.0, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    assert_eq!(
        reputation_start("start", &settings(&open), &log).err(),
        Some(EXIT_FAILED)
    );
}
