use std::fs;
use std::time::Instant;

use super::*;
use crate::config::ReputationStore;
use crate::log::{Lines, recording};
use crate::policy::reputation::Selection;
use crate::rules::bundle::sha256;
use crate::rules::switch::tests::{TestDir, scratch};

const ONE: &str = "20.0.0.0/8\n";
const TWO: &str = "21.0.0.0/8\n";

fn settings(dir: &TestDir) -> ReputationStore {
    ReputationStore {
        dir: dir.0.clone(),
        max_age: Duration::from_secs(3600),
        exempt_cidrs: Vec::new(),
        feed: None,
    }
}

/// The lines that the watcher wrote, all of them, whenever they are asked for.
struct Heard {
    lines: Lines,
    all: std::cell::RefCell<Vec<String>>,
}

impl Heard {
    fn all(&self) -> Vec<String> {
        let mut all = self.all.borrow_mut();
        all.extend(self.lines.texts());
        all.clone()
    }
}

/// A watcher of a store that has nothing chosen, with the reputation it keeps and the lines it writes.
fn watcher(dir: &TestDir) -> (Watcher, Arc<Reputation>, Heard) {
    let reputation = Arc::new(Reputation::new(&settings(dir), Selection::Unchosen));
    let (log, lines) = recording();
    let heard = Heard {
        lines,
        all: std::cell::RefCell::new(Vec::new()),
    };
    (
        Watcher::new(Arc::clone(&reputation), log),
        reputation,
        heard,
    )
}

fn blocks(reputation: &Reputation, ip: &str) -> bool {
    reputation.blocks(ip.parse().unwrap())
}

fn import(dir: &TestDir, text: &str) -> [u8; 32] {
    Store::open(&dir.0)
        .unwrap()
        .import(text.as_bytes())
        .unwrap()
        .sha256
}

#[test]
fn the_list_that_the_store_chooses_is_put_in_use_and_a_later_choice_replaces_it() {
    let dir = scratch();
    let (mut watcher, reputation, lines) = watcher(&dir);
    let now = Instant::now();
    // Nothing is chosen: no list, and no failure.
    watcher.pass(now);
    assert!(!blocks(&reputation, "20.1.2.3"));
    assert_eq!(reputation.standing(SystemTime::now()).reload_errors, 0);
    assert!(lines.all().is_empty());
    // The first list is put in use at the next look, and a request is turned away by it at once.
    let first = import(&dir, ONE);
    watcher.pass(now);
    assert!(blocks(&reputation, "20.1.2.3") && !blocks(&reputation, "21.1.2.3"));
    assert_eq!(reputation.sha256(), Some(first));
    assert_eq!(lines.all(), [format!("reputation: list {}", hex(&first))]);
    // Another list replaces it whole.
    let second = import(&dir, TWO);
    watcher.pass(now);
    assert!(!blocks(&reputation, "20.1.2.3") && blocks(&reputation, "21.1.2.3"));
    assert_eq!(reputation.sha256(), Some(second));
    assert_eq!(reputation.standing(SystemTime::now()).reload_errors, 0);
}

#[test]
fn the_same_list_put_in_again_changes_the_time_of_its_check_and_nothing_else() {
    let dir = scratch();
    let (mut watcher, reputation, lines) = watcher(&dir);
    let first = import(&dir, ONE);
    watcher.pass(Instant::now());
    // The record is older than the store's limit of an hour, so the list is old; an import of the same bytes writes
    // the record again, which makes it new.
    let old = SystemTime::now() - Duration::from_secs(7200);
    fs::File::options()
        .write(true)
        .open(dir.0.join("current"))
        .unwrap()
        .set_modified(old)
        .unwrap();
    watcher.pass(Instant::now());
    assert_eq!(reputation.standing(SystemTime::now()).stale, Some(true));
    import(&dir, ONE);
    watcher.pass(Instant::now());
    assert_eq!(reputation.standing(SystemTime::now()).stale, Some(false));
    assert!(blocks(&reputation, "20.1.2.3"));
    // The list was put in use once; the other two lines are about its age.
    assert_eq!(
        lines.all(),
        [
            format!("reputation: list {}", hex(&first)),
            "reputation: list is old".to_owned(),
            "reputation: list is not old".to_owned(),
        ]
    );
}

#[test]
fn a_failure_is_counted_and_written_when_the_next_look_finds_it_again_and_then_once_for_thirty_seconds()
 {
    let dir = scratch();
    let (mut watcher, reputation, lines) = watcher(&dir);
    import(&dir, ONE);
    let start = Instant::now();
    watcher.pass(start);
    // The chosen list is damaged: the one in use goes on, and the failure is noted at the first look, and counted and
    // written at the second.
    let second = import(&dir, TWO);
    let list = dir.0.join(format!("{}.list", hex(&second)));
    fs::write(&list, b"not an address\n").unwrap();
    let errors = || reputation.standing(SystemTime::now()).reload_errors;
    let second_look = start + Duration::from_secs(1);
    watcher.pass(start);
    assert_eq!((errors(), lines.all().len()), (0, 1));
    watcher.pass(second_look);
    assert_eq!((errors(), lines.all().len()), (1, 2));
    assert!(
        lines.all()[1].starts_with("reputation: "),
        "{:?}",
        lines.all()
    );
    assert!(blocks(&reputation, "20.1.2.3") && !blocks(&reputation, "21.1.2.3"));
    // The list that failed is not read again, and the failure is not counted again, for thirty seconds after it was
    // counted.
    for seconds in [2, 15, 30] {
        watcher.pass(start + Duration::from_secs(seconds));
        assert_eq!((errors(), lines.all().len()), (1, 2), "{seconds}");
    }
    // After the time it is read again, and counted again (the look before it, the one that was waiting, found it too).
    watcher.pass(start + Duration::from_secs(31));
    assert_eq!((errors(), lines.all().len()), (2, 3));
    // The operator mends the very same list: it is read when the time is over and put in use.
    fs::write(&list, TWO).unwrap();
    watcher.pass(start + Duration::from_secs(40));
    assert_eq!(errors(), 2);
    watcher.pass(start + Duration::from_secs(62));
    assert_eq!(reputation.sha256(), Some(second));
    assert!(blocks(&reputation, "21.1.2.3") && !blocks(&reputation, "20.1.2.3"));
    assert_eq!(errors(), 2);
}

#[test]
fn a_look_that_a_command_at_work_made_fail_is_not_a_failure_when_the_next_look_does_not() {
    let dir = scratch();
    let (mut first_look, reputation, lines) = watcher(&dir);
    let start = Instant::now();
    let errors = || reputation.standing(SystemTime::now()).reload_errors;
    // The choice went from one list to another and back: the list of the first look was gone when it was read, and
    // is there at the next look. It is put in use at once, with no wait of thirty seconds.
    let first = import(&dir, ONE);
    let list = dir.0.join(format!("{}.list", hex(&first)));
    let kept = fs::read(&list).unwrap();
    fs::remove_file(&list).unwrap();
    first_look.pass(start);
    assert_eq!((errors(), reputation.sha256()), (0, None));
    fs::write(&list, &kept).unwrap();
    fs::set_permissions(&list, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    first_look.pass(start + Duration::from_secs(1));
    assert_eq!((errors(), reputation.sha256()), (0, Some(first)));
    assert_eq!(lines.all(), [format!("reputation: list {}", hex(&first))]);
    // A first import that has put the list in and not yet the record is the same: a look finds `.list` and no
    // `current`, and the next one finds both.
    let fresh = scratch();
    let (mut again, reputation, lines) = watcher(&fresh);
    let name = format!("{}.list", hex(&sha256(TWO.as_bytes())));
    fs::write(fresh.0.join(&name), TWO).unwrap();
    fs::set_permissions(
        fresh.0.join(&name),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();
    again.pass(start);
    assert!(lines.all().is_empty());
    import(&fresh, TWO);
    again.pass(start + Duration::from_secs(1));
    assert_eq!(reputation.sha256(), Some(sha256(TWO.as_bytes())));
    assert_eq!(reputation.standing(SystemTime::now()).reload_errors, 0);
}

#[test]
fn another_choice_is_read_at_the_next_look_though_a_list_is_waiting_for_its_try() {
    let dir = scratch();
    let (mut watcher, reputation, _) = watcher(&dir);
    let start = Instant::now();
    let broken = import(&dir, ONE);
    fs::write(dir.0.join(format!("{}.list", hex(&broken))), b"x\n").unwrap();
    watcher.pass(start);
    watcher.pass(start + Duration::from_secs(1));
    assert_eq!(reputation.standing(SystemTime::now()).reload_errors, 1);
    assert!(!blocks(&reputation, "20.1.2.3"));
    // A store that has chosen another list, at once and not after the thirty seconds.
    let next = import(&dir, TWO);
    watcher.pass(start + Duration::from_secs(2));
    assert_eq!(reputation.sha256(), Some(next));
    assert!(blocks(&reputation, "21.1.2.3"));
}

#[test]
fn a_store_that_is_not_as_it_is_to_be_or_lost_its_record_takes_nothing_away_and_is_read_again_when_mended()
 {
    let dir = scratch();
    let (mut watcher, reputation, lines) = watcher(&dir);
    let start = Instant::now();
    import(&dir, ONE);
    watcher.pass(start);
    let errors = || reputation.standing(SystemTime::now()).reload_errors;
    let said = |text: &str| lines.all().iter().any(|line| line.contains(text));
    let at = |seconds: u64| start + Duration::from_secs(seconds);
    // The record is gone while its list is there: a failure at the second look, and the list in use goes on.
    fs::remove_file(dir.0.join("current")).unwrap();
    watcher.pass(at(1));
    assert_eq!(errors(), 0);
    watcher.pass(at(2));
    assert_eq!(errors(), 1);
    assert!(blocks(&reputation, "20.1.2.3"));
    assert!(said("no record of the one that was chosen"));
    // A directory that is not private is another failure, counted at its second look; the same one is counted again
    // only after the time.
    fs::set_permissions(&dir.0, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    watcher.pass(at(3));
    assert_eq!(errors(), 1);
    watcher.pass(at(4));
    assert_eq!(errors(), 2);
    assert!(said("permission 0700"));
    watcher.pass(at(5));
    assert_eq!(errors(), 2);
    watcher.pass(at(35));
    assert_eq!(errors(), 3);
    // Mended with the list that is in use, the next look finds the store as it is to be.
    fs::set_permissions(&dir.0, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    import(&dir, ONE);
    watcher.pass(at(36));
    assert!(said("the store is read again"));
    assert_eq!(errors(), 3);
    // A store with no list and no record, while a list is in use, is a failure too.
    for entry in fs::read_dir(&dir.0).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().is_some_and(|name| name != "lock") {
            fs::remove_file(path).unwrap();
        }
    }
    watcher.pass(at(37));
    watcher.pass(at(38));
    assert_eq!(errors(), 4);
    assert!(said("is gone from the reputation store"));
    assert!(blocks(&reputation, "20.1.2.3"));
}

#[test]
fn a_list_that_is_old_is_written_once_when_it_becomes_old_and_a_clock_that_cannot_tell_changes_nothing()
 {
    let dir = scratch();
    let reputation = Arc::new(Reputation::new(
        &ReputationStore {
            max_age: Duration::from_secs(60),
            ..settings(&dir)
        },
        Selection::Unchosen,
    ));
    let (log, lines) = recording();
    let mut watcher = Watcher::new(Arc::clone(&reputation), log);
    let lines = Heard {
        lines,
        all: std::cell::RefCell::new(Vec::new()),
    };
    import(&dir, ONE);
    watcher.pass(Instant::now());
    assert_eq!(reputation.standing(SystemTime::now()).stale, Some(false));
    let old = SystemTime::now() - Duration::from_secs(61);
    fs::File::options()
        .write(true)
        .open(dir.0.join("current"))
        .unwrap()
        .set_modified(old)
        .unwrap();
    watcher.pass(Instant::now());
    watcher.pass(Instant::now());
    let said = lines.all();
    assert_eq!(
        said.iter()
            .filter(|line| *line == "reputation: list is old")
            .count(),
        1,
        "{said:?}"
    );
    // The record is dated in the future: it is not known whether the list is old, and nothing is written.
    let later = SystemTime::now() + Duration::from_secs(3600);
    fs::File::options()
        .write(true)
        .open(dir.0.join("current"))
        .unwrap()
        .set_modified(later)
        .unwrap();
    watcher.pass(Instant::now());
    assert_eq!(reputation.standing(SystemTime::now()).stale, None);
    assert!(!lines.all().iter().any(|line| line.contains("is not old")));
}
