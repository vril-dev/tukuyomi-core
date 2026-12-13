use std::net::IpAddr;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::process::Command;
use std::time::Duration;

use super::*;
use crate::rules::switch::tests::{TestDir, scratch};

const ONE: &str = "; one\n20.0.0.0/8\n";
const TWO: &str = "21.0.0.0/8\n";

impl Store {
    /// The two steps of a command in one, for the tests of what the files become.
    pub(crate) fn import(&self, bytes: &[u8]) -> Result<Imported, ListError> {
        self.writer()?.import(bytes, None)
    }
}

/// A file of the store with this content and the permission 0600, as a command makes one.
fn make(dir: &TestDir, name: &str, content: &[u8]) {
    fs::write(dir.0.join(name), content).unwrap();
    fs::set_permissions(dir.0.join(name), fs::Permissions::from_mode(0o600)).unwrap();
}

/// The name of a list that no test has: the `n`th stale list.
fn stale(n: usize) -> String {
    format!("{}.list", hex(&sha_of(&format!("stale {n}"))))
}

fn open(dir: &TestDir) -> Store {
    Store::open(&dir.0).expect("the store")
}

fn names(dir: &TestDir) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(&dir.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// The names of a store that holds the list `text`, the record and the lock.
fn kept(text: &str) -> Vec<String> {
    let mut names = vec![
        "current".to_owned(),
        format!("{}.list", hex(&sha_of(text))),
        "lock".to_owned(),
    ];
    names.sort();
    names
}

fn sha_of(text: &str) -> [u8; 32] {
    sha256(text.as_bytes())
}

fn chosen(store: &Store) -> Chosen {
    match store.selection().expect("a selection") {
        Selection::Chosen(chosen) => chosen,
        Selection::Unchosen => panic!("nothing is chosen"),
    }
}

fn refusal(result: Result<impl std::fmt::Debug, ListError>) -> &'static str {
    result.expect_err("a refusal").why
}

#[test]
fn a_list_that_is_put_in_is_the_chosen_one_and_the_files_are_private() {
    let dir = scratch();
    let store = open(&dir);
    assert!(matches!(store.selection(), Ok(Selection::Unchosen)));
    let imported = store.import(ONE.as_bytes()).unwrap();
    assert_eq!(imported.sha256, sha_of(ONE));
    assert_eq!(imported.placed, Placed::Created);
    assert_eq!((imported.counts.entries, imported.counts.v4_ranges), (1, 1));
    assert_eq!(imported.counts.v4_addresses, 1 << 24);
    let list = format!("{}.list", hex(&sha_of(ONE)));
    assert_eq!(names(&dir), kept(ONE));
    // The record is the 64 digits and a line end, and every file is 0600.
    assert_eq!(
        fs::read(dir.0.join("current")).unwrap(),
        format!("{}\n", hex(&sha_of(ONE))).as_bytes()
    );
    for name in ["current", "lock", list.as_str()] {
        let meta = fs::metadata(dir.0.join(name)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o7777, 0o600, "{name}");
    }
    let found = chosen(&store);
    assert_eq!(found.sha256, sha_of(ONE));
    assert!(found.table.blocks("20.1.2.3".parse::<IpAddr>().unwrap()));
    assert!(!found.table.blocks("21.1.2.3".parse::<IpAddr>().unwrap()));
    assert!(found.checked.elapsed().is_ok());
}

#[test]
fn a_second_list_replaces_the_first_and_the_same_one_again_is_put_in_again() {
    let dir = scratch();
    let store = open(&dir);
    store.import(ONE.as_bytes()).unwrap();
    let second = store.import(TWO.as_bytes()).unwrap();
    assert_eq!(second.placed, Placed::Created);
    // Only the chosen list is kept.
    assert_eq!(names(&dir), kept(TWO));
    assert_eq!(chosen(&store).sha256, sha_of(TWO));
    let again = store.import(TWO.as_bytes()).unwrap();
    assert_eq!(again.placed, Placed::Existing);
    assert_eq!(chosen(&store).sha256, sha_of(TWO));
    // A list in the store that is not what its name says is written again, whether it is of the same length or not,
    // and so is one that is too long to be read.
    let list = format!("{}.list", hex(&sha_of(TWO)));
    for broken in [
        b"22.0.0.0/8\n".to_vec(),
        b"x".to_vec(),
        vec![b'x'; MAX_BYTES],
        vec![b'x'; MAX_BYTES + 1],
    ] {
        make(&dir, &list, &broken);
        assert!(store.selection().is_err());
        assert_eq!(
            store.import(TWO.as_bytes()).unwrap().placed,
            Placed::Repaired
        );
        assert_eq!(chosen(&store).sha256, sha_of(TWO));
        assert_eq!(fs::read(dir.0.join(&list)).unwrap(), TWO.as_bytes());
    }
}

#[test]
fn a_list_that_is_refused_changes_nothing() {
    let dir = scratch();
    let store = open(&dir);
    store.import(ONE.as_bytes()).unwrap();
    let before = names(&dir);
    let current = fs::read(dir.0.join("current")).unwrap();
    for text in [
        "",
        "not an address\n",
        "0.0.0.0/4\n",
        "20.0.0.1\n20.0.0.2 x\n",
    ] {
        assert!(store.import(text.as_bytes()).is_err(), "{text:?}");
    }
    let refused = store.import(b"20.0.0.1\nbad\n").unwrap_err();
    assert_eq!(refused.line, Some(2));
    assert_eq!(names(&dir), before);
    assert_eq!(fs::read(dir.0.join("current")).unwrap(), current);
    assert_eq!(chosen(&store).sha256, sha_of(ONE));
}

#[test]
fn the_record_of_the_choice_is_lost_only_when_a_list_is_there_and_a_new_import_mends_it() {
    let dir = scratch();
    let store = open(&dir);
    store.import(ONE.as_bytes()).unwrap();
    fs::remove_file(dir.0.join("current")).unwrap();
    assert_eq!(refusal(store.selection()), NO_RECORD);
    // The leftovers of a first import that did not end are not a choice: with no list there is none.
    fs::remove_file(dir.0.join(format!("{}.list", hex(&sha_of(ONE))))).unwrap();
    fs::write(dir.0.join("list.new"), b"x").unwrap();
    fs::set_permissions(dir.0.join("list.new"), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(store.selection(), Ok(Selection::Unchosen)));
    assert_eq!(store.import(TWO.as_bytes()).unwrap().sha256, sha_of(TWO));
    assert!(!names(&dir).contains(&"list.new".to_owned()));
    assert_eq!(chosen(&store).sha256, sha_of(TWO));
}

#[test]
fn a_record_or_a_list_that_is_not_as_it_is_to_be_is_refused() {
    let dir = scratch();
    let store = open(&dir);
    store.import(ONE.as_bytes()).unwrap();
    let current = dir.0.join("current");
    let good = fs::read(&current).unwrap();
    let write = |bytes: &[u8]| {
        fs::remove_file(&current).unwrap();
        fs::write(&current, bytes).unwrap();
        fs::set_permissions(&current, fs::Permissions::from_mode(0o600)).unwrap();
    };
    // The length, the digits, the case, the line end.
    let upper = good.to_ascii_uppercase();
    let mut crlf = good[..64].to_vec();
    crlf.extend_from_slice(b"\r\n");
    for bad in [
        b"".to_vec(),
        good[..64].to_vec(),
        good[..63].to_vec(),
        [good.clone(), b"\n".to_vec()].concat(),
        upper,
        crlf,
        [b"g".to_vec(), good[1..].to_vec()].concat(),
    ] {
        write(&bad);
        assert_eq!(refusal(store.selection()), BAD_RECORD, "{bad:?}");
    }
    // The record names a list that is not there.
    write(format!("{}\n", hex(&sha_of(TWO))).as_bytes());
    assert_eq!(refusal(store.selection()), NO_LIST);
    // The list is the one of the record only if its bytes say so.
    write(&good);
    assert_eq!(chosen(&store).sha256, sha_of(ONE));
}

#[test]
fn a_file_that_is_a_link_another_kind_or_open_to_others_is_refused_and_never_removed() {
    let dir = scratch();
    let store = open(&dir);
    store.import(ONE.as_bytes()).unwrap();
    let list = dir.0.join(format!("{}.list", hex(&sha_of(ONE))));
    let current = dir.0.join("current");
    // The permission bits, and a second name.
    fs::set_permissions(&list, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(refusal(store.selection()), BAD_FILE);
    assert_eq!(refusal(store.import(ONE.as_bytes())), BAD_FILE);
    fs::set_permissions(&list, fs::Permissions::from_mode(0o600)).unwrap();
    fs::hard_link(&current, dir.0.join("elsewhere")).unwrap();
    assert_eq!(refusal(store.selection()), BAD_FILE);
    fs::remove_file(dir.0.join("elsewhere")).unwrap();
    // A link in place of the record or the list, and a FIFO.
    let moved = dir.0.join("moved");
    fs::rename(&current, &moved).unwrap();
    symlink(&moved, &current).unwrap();
    assert_eq!(refusal(store.selection()), BAD_FILE);
    fs::remove_file(&current).unwrap();
    fs::rename(&moved, &current).unwrap();
    fs::rename(&list, &moved).unwrap();
    symlink(&moved, &list).unwrap();
    assert_eq!(refusal(store.selection()), BAD_FILE);
    assert_eq!(refusal(store.import(TWO.as_bytes())), NOT_OURS);
    // Nothing that is not the store's own was removed.
    assert!(
        fs::symlink_metadata(&list)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(moved.exists());
    fs::remove_file(&list).unwrap();
    fs::remove_file(&moved).unwrap();
    fs::remove_file(&current).unwrap();
    // There is no `mkfifo` in std: the command of the system makes it. A reader does not wait for a writer.
    let made = Command::new("mkfifo")
        .args(["-m", "600"])
        .arg(&current)
        .status()
        .unwrap();
    assert!(made.success());
    let (tx, rx) = std::sync::mpsc::channel();
    let dir_path = dir.0.clone();
    std::thread::spawn(move || {
        let store = Store::open(&dir_path).unwrap();
        let _ = tx.send(store.selection().err().map(|e| e.why));
    });
    assert_eq!(
        rx.recv_timeout(std::time::Duration::from_secs(10))
            .expect("the reader waits for a writer"),
        Some(BAD_FILE)
    );
}

#[test]
fn a_directory_that_is_not_private_or_has_other_names_or_too_many_is_refused() {
    let dir = scratch();
    // The directory.
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(refusal(Store::open(&dir.0)), BAD_MODE);
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o770)).unwrap();
    assert_eq!(refusal(Store::open(&dir.0)), BAD_MODE);
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o500)).unwrap();
    assert_eq!(refusal(Store::open(&dir.0)), BAD_MODE);
    fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(refusal(Store::open(&dir.0.join("none"))), CANNOT_READ);
    let file = dir.0.join("file");
    fs::write(&file, b"").unwrap();
    assert_eq!(refusal(Store::open(&file)), NOT_DIR);
    let link = dir.0.join("link");
    symlink(&dir.0, &link).unwrap();
    assert_eq!(refusal(Store::open(&link)), NOT_DIR);
    fs::remove_file(&file).unwrap();
    fs::remove_file(&link).unwrap();
    // A name that is none of the store's.
    let store = open(&dir);
    fs::write(dir.0.join("notes"), b"").unwrap();
    assert_eq!(refusal(store.import(ONE.as_bytes())), NOT_OURS);
    assert_eq!(refusal(store.selection()), NOT_OURS);
    fs::remove_file(dir.0.join("notes")).unwrap();
    // 32 entries are all there may be (the lock is there since the import above), and the 33rd is refused.
    let lists = |n: usize| {
        for at in 0..n {
            let name = format!("{}.list", hex(&sha_of(&at.to_string())));
            fs::write(dir.0.join(name), b"").unwrap();
        }
    };
    lists(31);
    assert_eq!(names(&dir).len(), 32);
    assert!(store.entries().is_ok());
    fs::write(dir.0.join("list.new"), b"").unwrap();
    assert_eq!(refusal(store.entries()), MANY_ENTRIES);
}

#[test]
fn a_command_that_finds_the_store_in_use_does_not_wait_and_a_stopped_import_is_tidied() {
    let dir = scratch();
    let store = open(&dir);
    {
        let _held = store.lock().unwrap();
        assert_eq!(refusal(store.import(ONE.as_bytes())), IN_USE);
        assert_eq!(refusal(store.lock()), IN_USE);
    }
    // The lock is back, and what an import that was stopped left is taken away.
    for name in ["list.new", "current.new"] {
        fs::write(dir.0.join(name), b"half").unwrap();
        fs::set_permissions(dir.0.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    store.import(ONE.as_bytes()).unwrap();
    assert_eq!(names(&dir), kept(ONE));
}

#[test]
fn a_file_that_is_not_as_it_is_to_be_stops_an_import_before_it_changes_anything() {
    let dir = scratch();
    let store = open(&dir);
    store.import(ONE.as_bytes()).unwrap();
    let list = dir.0.join(format!("{}.list", hex(&sha_of(ONE))));
    let before = fs::read(dir.0.join("current")).unwrap();
    // A different list is refused, and nothing is removed, replaced or written, the old list included.
    let refused_and_unchanged = |what: &str| {
        let seen = names(&dir);
        assert_eq!(refusal(store.import(TWO.as_bytes())), BAD_FILE, "{what}");
        assert_eq!(names(&dir), seen, "{what}");
        assert_eq!(fs::read(dir.0.join("current")).unwrap(), before, "{what}");
    };
    // An old list that is open to others.
    fs::set_permissions(&list, fs::Permissions::from_mode(0o644)).unwrap();
    refused_and_unchanged("a list open to others");
    fs::set_permissions(&list, fs::Permissions::from_mode(0o600)).unwrap();
    // A file with a second name.
    fs::hard_link(dir.0.join("current"), dir.0.join("list.new")).unwrap();
    refused_and_unchanged("a file with a second name");
    fs::remove_file(dir.0.join("list.new")).unwrap();
    // What an import that was stopped left, open to others.
    make(&dir, "current.new", b"half");
    fs::set_permissions(dir.0.join("current.new"), fs::Permissions::from_mode(0o666)).unwrap();
    refused_and_unchanged("a file that is left over, open to others");
    fs::remove_file(dir.0.join("current.new")).unwrap();
    // With every file as it is to be, the same import goes through.
    assert_eq!(names(&dir), kept(ONE));
    store.import(TWO.as_bytes()).unwrap();
    assert_eq!(names(&dir), kept(TWO));
}

#[test]
fn lists_that_stopped_imports_left_are_taken_away_and_never_cost_the_last_list() {
    let dir = scratch();
    let store = open(&dir);
    // Stops after the new list was written and before the record was: every one leaves a list behind, 29 of them with
    // the lock, the record and the chosen list are 32 entries.
    store.import(ONE.as_bytes()).unwrap();
    for n in 0..29 {
        make(&dir, &stale(n), b"x");
    }
    assert_eq!(names(&dir).len(), 32);
    store.import(TWO.as_bytes()).unwrap();
    assert_eq!(names(&dir), kept(TWO));
    assert_eq!(chosen(&store).sha256, sha_of(TWO));
    // A 33rd entry is refused, and nothing is changed.
    for n in 0..30 {
        make(&dir, &stale(n), b"x");
    }
    assert_eq!(names(&dir).len(), 33);
    assert_eq!(refusal(store.import(ONE.as_bytes())), MANY_ENTRIES);
    assert_eq!(names(&dir).len(), 33);
    assert_eq!(chosen(&store).sha256, sha_of(TWO));
    // At the first import: lists and no record. The import takes them away and chooses the new one.
    let fresh = scratch();
    let first = open(&fresh);
    for n in 0..31 {
        make(&fresh, &stale(n), b"x");
    }
    assert_eq!(refusal(first.selection()), NO_RECORD);
    first.import(ONE.as_bytes()).unwrap();
    assert_eq!(names(&fresh), kept(ONE));
}

#[test]
fn the_list_that_is_kept_while_another_is_put_in_is_the_chosen_one_or_else_the_first_there_is() {
    let dir = scratch();
    let store = open(&dir);
    assert_eq!(store.kept().unwrap(), None);
    store.import(ONE.as_bytes()).unwrap();
    let one = format!("{}.list", hex(&sha_of(ONE)));
    assert_eq!(store.kept().unwrap(), Some(one.clone()));
    let (low, high) = (stale(1).min(stale(2)), stale(1).max(stale(2)));
    make(&dir, &low, b"x");
    make(&dir, &high, b"x");
    // The record names a list that is there: that one, whatever the others are.
    assert_eq!(store.kept().unwrap(), Some(one.clone()));
    let first = [one, low.clone(), high].into_iter().min().unwrap();
    // The record is lost, is broken, or names a list that is not there: the first of the lists is kept, so that the
    // directory never looks as if nothing were put in.
    fs::remove_file(dir.0.join("current")).unwrap();
    assert_eq!(store.kept().unwrap(), Some(first.clone()));
    make(&dir, "current", b"broken");
    assert_eq!(store.kept().unwrap(), Some(first.clone()));
    make(
        &dir,
        "current",
        format!("{}\n", hex(&sha_of(TWO))).as_bytes(),
    );
    assert_eq!(store.kept().unwrap(), Some(first));
}

#[test]
fn a_reader_that_fails_looks_once_more_and_says_what_the_second_look_finds() {
    // A first import that has put the list in and not yet the record: the reader fails, waits, and finds the record
    // that the writer puts in meanwhile. (The writer may be quicker than the reader, which finds the choice at once.)
    let fresh = scratch();
    let store = open(&fresh);
    make(
        &fresh,
        &format!("{}.list", hex(&sha_of(ONE))),
        ONE.as_bytes(),
    );
    assert_eq!(refusal(store.attempt()), NO_RECORD);
    let dir = fresh.0.clone();
    let writer = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(10));
        let path = dir.join("current.new");
        fs::write(&path, format!("{}\n", hex(&sha_of(ONE)))).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::rename(&path, dir.join("current")).unwrap();
    });
    let found = store.selection();
    writer.join().unwrap();
    match found {
        Ok(Selection::Chosen(chosen)) => assert_eq!(chosen.sha256, sha_of(ONE)),
        other => panic!("{other:?}"),
    }
    // A failure that does not go away is said after the second look, which is after the wait.
    let broken = scratch();
    let store = open(&broken);
    store.import(ONE.as_bytes()).unwrap();
    fs::write(
        broken.0.join(format!("{}.list", hex(&sha_of(ONE)))),
        b"21.0.0.0/8\n",
    )
    .unwrap();
    let began = std::time::Instant::now();
    assert_eq!(refusal(store.selection()), BAD_LIST);
    assert!(began.elapsed() >= AGAIN);
    // Nothing chosen is no failure.
    let empty = scratch();
    assert!(matches!(open(&empty).selection(), Ok(Selection::Unchosen)));
}

#[test]
fn files_of_another_user_are_not_the_stores_and_the_leftovers_of_a_first_import_are_no_choice() {
    let dir = scratch();
    let store = open(&dir);
    store.import(ONE.as_bytes()).unwrap();
    // The same directory seen as the directory of another user: every file is of someone else, so nothing is read,
    // taken a lock on or removed.
    let other = Store {
        dir: dir.0.clone(),
        uid: store.uid + 1,
    };
    assert_eq!(refusal(other.selection()), BAD_FILE);
    assert_eq!(refusal(other.writer()), BAD_FILE);
    assert_eq!(names(&dir), kept(ONE));
    // A first import that was stopped after the list and while the record was written: a list, a good `current.new`
    // and no record. That is a store that lost its record, which a reader refuses and the next import mends.
    let fresh = scratch();
    let first = open(&fresh);
    make(
        &fresh,
        &format!("{}.list", hex(&sha_of(ONE))),
        ONE.as_bytes(),
    );
    make(
        &fresh,
        "current.new",
        format!("{}\n", hex(&sha_of(ONE))).as_bytes(),
    );
    assert_eq!(refusal(first.selection()), NO_RECORD);
    first.import(ONE.as_bytes()).unwrap();
    assert_eq!(names(&fresh), kept(ONE));
}

#[test]
fn the_list_that_an_import_that_was_stopped_wrote_is_used_again_by_the_import_of_the_same_list() {
    let dir = scratch();
    let store = open(&dir);
    store.import(ONE.as_bytes()).unwrap();
    // The new list was written and the record was not: the same list again finds it there and right, or broken.
    let name = format!("{}.list", hex(&sha_of(TWO)));
    make(&dir, &name, TWO.as_bytes());
    assert_eq!(chosen(&store).sha256, sha_of(ONE));
    assert_eq!(
        store.import(TWO.as_bytes()).unwrap().placed,
        Placed::Existing
    );
    assert_eq!(names(&dir), kept(TWO));
    store.import(ONE.as_bytes()).unwrap();
    make(
        &dir,
        &format!("{}.list", hex(&sha_of(TWO))),
        b"22.0.0.0/8\n",
    );
    assert_eq!(
        store.import(TWO.as_bytes()).unwrap().placed,
        Placed::Repaired
    );
    assert_eq!(chosen(&store).sha256, sha_of(TWO));
    assert_eq!(names(&dir), kept(TWO));
}

/// The time that the record `current` says, set back to `at`.
fn set_record_time(dir: &TestDir, at: SystemTime) {
    fs::OpenOptions::new()
        .write(true)
        .open(dir.0.join("current"))
        .unwrap()
        .set_modified(at)
        .unwrap();
}

fn record_time(dir: &TestDir) -> SystemTime {
    fs::metadata(dir.0.join("current"))
        .unwrap()
        .modified()
        .unwrap()
}

#[test]
fn a_list_that_is_given_the_counts_of_the_one_in_use_is_put_in_only_if_it_is_near_it() {
    let dir = scratch();
    let store = open(&dir);
    // Six networks of the same size, and the lists of n of them.
    let of = |n: usize| {
        (0..n)
            .map(|i| format!("{}.0.0.0/16\n", 20 + i))
            .collect::<String>()
    };
    let six = of(6);
    let first = store.import(six.as_bytes()).unwrap();
    // What the choice says of the list is what the import said of it.
    assert_eq!(chosen(&store).counts, first.counts);
    let before = names(&dir);
    let record = fs::read(dir.0.join("current")).unwrap();
    let old = SystemTime::now() - Duration::from_secs(3600);
    set_record_time(&dir, old);
    // A list that is fetched is compared with the one that is chosen when it is put in, as the command reads it.
    let put = |text: &str| {
        let counts = chosen(&store).counts;
        store
            .writer()
            .unwrap()
            .import(text.as_bytes(), Some(&counts))
    };
    // Half, twice, and a family that was not there: refused, and the files, the record and its time are as they were.
    let far = "the reputation list differs too much from the current list";
    for text in [of(3), of(12), format!("{six}2a00::/16\n")] {
        assert_eq!(refusal(put(&text)), far, "{text}");
        assert_eq!(names(&dir), before);
        assert_eq!(fs::read(dir.0.join("current")).unwrap(), record);
        assert_eq!(record_time(&dir), old);
        assert_eq!(chosen(&store).sha256, sha_of(&six));
    }
    // A list that is refused for its form is refused for it, whatever it is compared with.
    assert_eq!(
        refusal(put("not an address\n")),
        "a reputation list entry is malformed"
    );
    // One over half is put in, and the next list is compared with it and not with the six: eleven are under twice the
    // six and are twice the four.
    let four = of(4);
    assert_eq!(put(&four).unwrap().sha256, sha_of(&four));
    assert_eq!(chosen(&store).sha256, sha_of(&four));
    assert_eq!(names(&dir), kept(&four));
    assert!(record_time(&dir) > old);
    let eleven = of(11);
    assert_eq!(refusal(put(&eleven)), far);
    assert_eq!(chosen(&store).sha256, sha_of(&four));
    // A list that is put in by hand is not compared, and is the one that the next is compared with: the eleven are
    // near the six.
    assert_eq!(store.import(six.as_bytes()).unwrap().sha256, sha_of(&six));
    assert_eq!(put(&eleven).unwrap().sha256, sha_of(&eleven));
    assert_eq!(chosen(&store).sha256, sha_of(&eleven));
    assert_eq!(names(&dir), kept(&eleven));
    // The same list again is put in again, which sets the time again.
    set_record_time(&dir, old);
    assert_eq!(put(&eleven).unwrap().placed, Placed::Existing);
    assert!(record_time(&dir) > old);
}
