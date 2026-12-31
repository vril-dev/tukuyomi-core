use super::*;
use crate::rules::bundle::BundlePath;
use crate::rules::routes::Route;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::thread;
use std::time::Duration;

const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
/// How long a call that must not wait for a writer is given before the test fails.
const WAIT: Duration = Duration::from_secs(5);

/// A fresh 0700 directory under the temp directory (`TMPDIR`), removed with everything in it when dropped.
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

fn scratch() -> TestDir {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tukuyomi-proxy-rules-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    // A umask can only remove bits; make the mode exactly 0700.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    TestDir(dir)
}

fn generation() -> Fingerprint {
    Fingerprint::from_hex(HEX.as_bytes()).unwrap()
}

fn opened(dir: &Path) -> FileStore {
    match FileStore::open(dir) {
        Ok(store) => store,
        Err(e) => panic!("the store was refused: {}", e.0),
    }
}

fn refusal<T>(result: Result<T, StoreError>) -> &'static str {
    match result {
        Err(e) => e.0,
        Ok(_) => panic!("accepted"),
    }
}

fn make_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

/// There is no `mkfifo` in std: the command of the system makes it.
fn make_fifo(path: &Path) {
    let status = Command::new("mkfifo")
        .arg("-m")
        .arg("600")
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
}

/// Runs `call` on its own thread and gives it `WAIT`. A call that waits for a writer fails the test, and its
/// thread is left behind: joining it would hang the test instead of failing it.
fn within<T: Send + 'static>(call: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = channel();
    thread::spawn(move || {
        let _ = tx.send(call());
    });
    match rx.recv_timeout(WAIT) {
        Ok(value) => value,
        Err(RecvTimeoutError::Timeout) => panic!("the call waits for a writer"),
        Err(RecvTimeoutError::Disconnected) => panic!("the call panicked"),
    }
}

#[test]
fn a_missing_directory_is_refused() {
    let root = scratch();
    assert_eq!(
        refusal(FileStore::open(&root.path().join("absent"))),
        "the rules store directory cannot be read"
    );
}

#[test]
fn a_link_is_not_a_real_directory() {
    let root = scratch();
    // A real link to a private directory of this user is not that directory.
    let real = root.path().join("real");
    make_dir(&real);
    let link = root.path().join("link");
    symlink(&real, &link).unwrap();
    assert!(FileStore::open(&real).is_ok());
    assert_eq!(
        refusal(FileStore::open(&link)),
        "the rules store directory is not a real directory"
    );
}

#[test]
fn a_group_or_other_permission_bit_is_refused() {
    let root = scratch();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(
        refusal(FileStore::open(root.path())),
        "the rules store directory has group or other permission bits"
    );
}

#[test]
fn a_relative_path_is_refused_before_anything_is_looked_at() {
    // The directory is absent as well: a look at it would give the sentence "cannot be read".
    assert_eq!(
        refusal(FileStore::open(Path::new("store"))),
        "the rules store directory is not an absolute clean path"
    );
}

#[test]
fn a_directory_of_another_owner_is_refused() {
    let root = scratch();
    let owner = fs::symlink_metadata(root.path()).unwrap().uid();
    assert!(FileStore::open_as(root.path(), owner).is_ok());
    assert_eq!(
        refusal(FileStore::open_as(root.path(), owner.wrapping_add(1))),
        "the rules store directory is not owned by this user"
    );
}

#[test]
fn without_a_record_no_generation_is_chosen() {
    let root = scratch();
    let store = opened(root.path());
    assert_eq!(store.current(Engine::Coraza), Ok(None));
    assert_eq!(store.current(Engine::ModSecurity), Ok(None));
}

#[test]
fn a_record_of_64_lowercase_digits_and_a_newline_names_the_generation_of_its_engine() {
    let root = scratch();
    let mut store = opened(root.path());
    let first = made(&mut store, &rules());
    fs::write(
        root.path().join("current.coraza"),
        format!("{}\n", first.hex()),
    )
    .unwrap();
    assert_eq!(store.current(Engine::Coraza), Ok(Some(first)));
    assert_eq!(store.current(Engine::ModSecurity), Ok(None));
}

#[test]
fn a_record_of_another_shape_is_broken() {
    let root = scratch();
    let store = opened(root.path());
    // 65 bytes, as long as a record, with capitals.
    fs::write(
        root.path().join("current.coraza"),
        format!("{}\n", HEX.to_uppercase()),
    )
    .unwrap();
    assert_eq!(
        refusal(store.current(Engine::Coraza)),
        "the current generation record is broken"
    );
}

#[test]
fn a_record_of_66_bytes_cannot_be_read() {
    let root = scratch();
    let store = opened(root.path());
    fs::write(root.path().join("current.coraza"), format!("{HEX}\n\n")).unwrap();
    assert_eq!(
        refusal(store.current(Engine::Coraza)),
        "the current generation record cannot be read"
    );
}

#[test]
fn a_link_as_the_record_cannot_be_read() {
    let root = scratch();
    // A link to a file with a right record is not followed, and is not "no record" either.
    let target = root.path().join("record");
    fs::write(&target, format!("{HEX}\n")).unwrap();
    symlink(&target, root.path().join("current.coraza")).unwrap();
    assert_eq!(
        refusal(opened(root.path()).current(Engine::Coraza)),
        "the current generation record cannot be read"
    );
}

#[test]
fn a_fifo_as_the_record_is_refused_without_waiting_for_a_writer() {
    let root = scratch();
    make_fifo(&root.path().join("current.coraza"));
    let store = opened(root.path());
    assert_eq!(
        refusal(within(move || store.current(Engine::Coraza))),
        "the current generation record cannot be read"
    );
}

#[test]
fn a_file_is_read_only_if_it_is_the_one_that_was_looked_at() {
    let root = scratch();
    let path = root.path().join("input");
    fs::write(&path, "x\n").unwrap();
    let seen = fs::symlink_metadata(&path).unwrap();
    let identity = (seen.dev(), seen.ino());
    assert_eq!(read_regular(&path, 2, Some(identity)).unwrap(), b"x\n");
    // Another inode on the same device is another file; so is the same inode number on another device.
    for other in [(identity.0, identity.1 + 1), (identity.0 + 1, identity.1)] {
        let e = read_regular(&path, 2, Some(other)).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
    }
}

#[test]
fn a_generation_directory_is_the_generation_below_the_generations_directory() {
    let root = scratch();
    let store = opened(root.path());
    make_dir(&root.path().join("generations"));
    make_dir(&root.path().join("generations").join(HEX));
    let dir = store.generation_dir(generation()).unwrap();
    assert_eq!(dir, root.path().join("generations").join(HEX));
}

#[test]
fn a_missing_generations_directory_or_generation_is_refused() {
    let root = scratch();
    let store = opened(root.path());
    assert_eq!(
        refusal(store.generation_dir(generation())),
        "the generations directory is not a real directory"
    );
    make_dir(&root.path().join("generations"));
    assert_eq!(
        refusal(store.generation_dir(generation())),
        "the generation is not a real directory"
    );
}

#[test]
fn a_link_as_the_generation_is_not_a_real_directory() {
    let root = scratch();
    let store = opened(root.path());
    let generations = root.path().join("generations");
    make_dir(&generations);
    // The link leads to a real directory: only the link is wrong.
    let elsewhere = root.path().join("elsewhere");
    make_dir(&elsewhere);
    symlink(&elsewhere, generations.join(HEX)).unwrap();
    assert_eq!(
        refusal(store.generation_dir(generation())),
        "the generation is not a real directory"
    );
}

// ---- the write side ----

fn bundle(files: &[(&str, &str)], load: &[&str]) -> Bundle {
    bundle_of(Engine::Coraza, files, load)
}

fn bundle_of(engine: Engine, files: &[(&str, &str)], load: &[&str]) -> Bundle {
    let path = |text: &str| BundlePath::parse(text).unwrap();
    let files = files
        .iter()
        .map(|(name, data)| (path(name), data.as_bytes().to_vec()))
        .collect();
    Bundle::new(
        engine,
        Mode::Block,
        files,
        load.iter().map(|name| path(name)).collect(),
        Routes::default(),
    )
    .unwrap()
}

fn rules() -> Bundle {
    bundle(
        &[
            ("crs/rules/a.conf", "SecRuleEngine On\n"),
            ("crs/rules/a.data", "one\ntwo\n"),
            ("rules/local.conf", "SecDebugLogLevel 0\n"),
        ],
        &["crs/rules/a.conf", "rules/local.conf"],
    )
}

/// Rules for `engine` that no other bundle of these tests has.
fn rules_of(engine: Engine) -> Bundle {
    bundle_of(
        engine,
        &[("rules/engine.conf", "SecDebugLogLevel 2\n")],
        &["rules/engine.conf"],
    )
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

#[test]
fn a_staged_bundle_becomes_a_generation_and_nothing_stays_staged() {
    let root = scratch();
    let mut store = opened(root.path());
    let bundle = rules();
    let staged = store.stage(&bundle).unwrap();
    assert_eq!(staged.fingerprint, bundle.fingerprint());
    assert_eq!(staged.dir.parent().unwrap(), root.path().join("staging"));
    assert!(staged.dir.join("manifest.json").is_file());
    assert_eq!(store.commit(), Ok(Committed::Created));

    let generation = root
        .path()
        .join("generations")
        .join(bundle.fingerprint().hex());
    assert_eq!(
        store.generation_dir(bundle.fingerprint()),
        Ok(generation.clone())
    );
    assert_eq!(
        fs::read(generation.join("manifest.json")).unwrap(),
        bundle.manifest()
    );
    assert_eq!(
        fs::read(generation.join("crs/rules/a.data")).unwrap(),
        b"one\ntwo\n"
    );
    assert_eq!(mode(&generation), 0o700);
    assert_eq!(mode(&generation.join("crs/rules")), 0o700);
    assert_eq!(mode(&generation.join("manifest.json")), 0o600);
    assert_eq!(mode(&generation.join("crs/rules/a.conf")), 0o600);
    assert!(names(&root.path().join("staging")).is_empty());
    assert_eq!(store.verify(bundle.fingerprint()), Ok(()));
    // Making a generation does not choose it.
    assert_eq!(store.current(Engine::Coraza), Ok(None));
    let listed = store.list().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].fingerprint, bundle.fingerprint());
}

#[test]
fn the_same_bundle_again_is_kept_and_a_broken_generation_is_made_again() {
    let root = scratch();
    let mut store = opened(root.path());
    let bundle = rules();
    store.stage(&bundle).unwrap();
    assert_eq!(store.commit(), Ok(Committed::Created));
    store.stage(&bundle).unwrap();
    assert_eq!(store.commit(), Ok(Committed::Existing));
    assert!(names(&root.path().join("staging")).is_empty());

    // A file that is not as the manifest says: the next import makes the generation again.
    let generation = root
        .path()
        .join("generations")
        .join(bundle.fingerprint().hex());
    fs::write(generation.join("rules/local.conf"), "SecDebugLogLevel 9\n").unwrap();
    assert_eq!(
        refusal(store.verify(bundle.fingerprint())),
        "a file of the generation differs from its manifest"
    );
    store.stage(&bundle).unwrap();
    assert_eq!(store.commit(), Ok(Committed::Repaired));
    assert_eq!(store.verify(bundle.fingerprint()), Ok(()));
    assert_eq!(
        fs::read(generation.join("rules/local.conf")).unwrap(),
        b"SecDebugLogLevel 0\n"
    );
    assert!(names(&root.path().join("staging")).is_empty());
    assert_eq!(store.list().unwrap().len(), 1);
}

#[test]
fn a_file_of_a_generation_is_read_only_as_its_manifest_lists_it() {
    let root = scratch();
    let mut store = opened(root.path());
    let bundle = rules();
    store.stage(&bundle).unwrap();
    store.commit().unwrap();
    let id = bundle.fingerprint();
    let path = |text: &str| BundlePath::parse(text).unwrap();
    assert_eq!(
        store.read(id, &path("crs/rules/a.data")),
        Ok(b"one\ntwo\n".to_vec())
    );
    // A path that the manifest does not list is refused, whether or not a file is there.
    let dir = root.path().join("generations").join(id.hex());
    fs::write(dir.join("rules/extra.conf"), "SecDebugLogLevel 1\n").unwrap();
    let unlisted = "the manifest of the generation lists no such file";
    assert_eq!(refusal(store.read(id, &path("rules/extra.conf"))), unlisted);
    assert_eq!(
        refusal(store.read(id, &path("rules/absent.conf"))),
        unlisted
    );
    // A file that is longer than the manifest says is not read; one that is shorter, or has other bytes, differs.
    let local = dir.join("rules/local.conf");
    let (cannot, differs) = (
        "a file of the generation cannot be read",
        "a file of the generation differs from its manifest",
    );
    for (bytes, sentence) in [
        ("SecDebugLogLevel 0\n\n", cannot),
        ("SecDebugLogLevel\n", differs),
        ("SecDebugLogLevel 9\n", differs),
    ] {
        fs::write(&local, bytes).unwrap();
        assert_eq!(
            refusal(store.read(id, &path("rules/local.conf"))),
            sentence,
            "{bytes:?}"
        );
    }
    // A link in the place of the file is not followed.
    fs::remove_file(&local).unwrap();
    symlink(dir.join("crs/rules/a.conf"), &local).unwrap();
    assert_eq!(refusal(store.read(id, &path("rules/local.conf"))), cannot);
    // A generation that is not there.
    assert_eq!(
        refusal(store.read(generation(), &path("rules/local.conf"))),
        "the generation is not a real directory"
    );
}

#[test]
fn the_mode_and_the_routes_of_a_generation_are_read_from_its_manifest_and_a_manifest_that_is_not_sound_is_refused()
 {
    let root = scratch();
    let mut store = opened(root.path());
    let one = BundlePath::parse("rules/a.conf").unwrap();
    let table = Routes::new(vec![Route::new(None, "/static/").unwrap()]).unwrap();
    let make = |mode, routes| {
        Bundle::new(
            Engine::Coraza,
            mode,
            vec![(one.clone(), b"SecRuleEngine On\n".to_vec())],
            vec![one.clone()],
            routes,
        )
        .unwrap()
    };
    let (block, detect) = (
        make(Mode::Block, Routes::default()),
        make(Mode::Detect, Routes::default()),
    );
    let routed = make(Mode::Detect, table.clone());
    for bundle in [&block, &detect, &routed] {
        store.stage(bundle).unwrap();
        store.commit().unwrap();
    }
    assert_eq!(store.mode(block.fingerprint()), Ok(Mode::Block));
    assert_eq!(store.mode(detect.fingerprint()), Ok(Mode::Detect));
    assert_eq!(store.mode(routed.fingerprint()), Ok(Mode::Detect));
    assert_eq!(store.routes(block.fingerprint()), Ok(Routes::default()));
    assert_eq!(store.routes(routed.fingerprint()), Ok(table));
    // A manifest that is not the one its name says (here the other one), and one that is not there, are refused.
    let manifest = |bundle: &Bundle| {
        root.path()
            .join("generations")
            .join(bundle.fingerprint().hex())
            .join("manifest.json")
    };
    fs::write(manifest(&block), detect.manifest()).unwrap();
    assert_eq!(
        refusal(store.mode(block.fingerprint())),
        "the manifest of the generation does not match its name"
    );
    fs::remove_file(manifest(&detect)).unwrap();
    assert_eq!(
        refusal(store.mode(detect.fingerprint())),
        "the manifest of the generation cannot be read"
    );
    assert_eq!(
        refusal(store.mode(generation())),
        "the generation is not a real directory"
    );
    assert_eq!(
        refusal(store.routes(generation())),
        "the generation is not a real directory"
    );
}

#[test]
fn one_command_at_a_time_changes_the_store() {
    let root = scratch();
    let (mut first, mut second) = (opened(root.path()), opened(root.path()));
    let bundle = rules();
    first.stage(&bundle).unwrap();
    let busy = "the rules store is in use by another command";
    assert_eq!(refusal(second.stage(&bundle)), busy);
    assert_eq!(refusal(second.activate(bundle.fingerprint())), busy);
    let expect = bundle.fingerprint();
    assert_eq!(
        refusal(second.activate_if_current(Some(expect), expect)),
        busy
    );
    // Reading does not need the lock.
    assert_eq!(second.list(), Ok(Vec::new()));
    assert_eq!(refusal(first.stage(&bundle)), "a bundle is staged already");
    first.discard().unwrap();
    assert!(names(&root.path().join("staging")).is_empty());
    second.stage(&bundle).unwrap();
    assert_eq!(second.commit(), Ok(Committed::Created));
    assert_eq!(refusal(second.commit()), "no bundle is staged");
}

#[test]
fn a_dropped_lock_is_free_while_a_copy_of_its_file_is_still_open() {
    // A copy of the descriptor shares the open file description, as a child process that is being started does.
    let root = scratch();
    let path = root.path().join("lock");
    let open = || open_lock_file(&path, StoreError("open"), StoreError("regular")).unwrap();
    let held = LockedFile::try_lock(open()).unwrap();
    let _copy = held.try_clone().unwrap();
    assert!(matches!(
        LockedFile::try_lock(open()),
        Err(TryLockError::WouldBlock)
    ));
    assert!(matches!(
        LockedFile::try_lock_shared(open()),
        Err(TryLockError::WouldBlock)
    ));
    drop(held);
    drop(LockedFile::try_lock(open()).unwrap());
    let shared = LockedFile::try_lock_shared(open()).unwrap();
    let _shared_copy = shared.try_clone().unwrap();
    drop(shared);
    assert!(LockedFile::try_lock(open()).is_ok());
}

#[test]
fn activate_verifies_the_generation_before_it_replaces_the_record() {
    let root = scratch();
    let mut store = opened(root.path());
    let bundle = rules();
    let other = Fingerprint::from_hex(HEX.as_bytes()).unwrap();
    assert_eq!(
        refusal(store.activate(other)),
        "the generations directory is not a real directory"
    );
    store.stage(&bundle).unwrap();
    store.commit().unwrap();
    assert_eq!(
        refusal(store.activate(other)),
        "the generation is not a real directory"
    );

    // A `current.coraza.new` that was left behind, also a link, is replaced.
    let target = root.path().join("record");
    fs::write(&target, "x").unwrap();
    symlink(&target, root.path().join("current.coraza.new")).unwrap();
    assert_eq!(store.activate(bundle.fingerprint()), Ok(()));
    assert_eq!(
        store.current(Engine::Coraza),
        Ok(Some(bundle.fingerprint()))
    );
    let record = fs::read(root.path().join("current.coraza")).unwrap();
    assert_eq!(
        record,
        format!("{}\n", bundle.fingerprint().hex()).as_bytes()
    );
    assert_eq!(fs::read(&target).unwrap(), b"x");
    assert!(!root.path().join("current.coraza.new").exists());

    // A generation that is broken is not chosen, and the record stays.
    let generation = root
        .path()
        .join("generations")
        .join(bundle.fingerprint().hex());
    fs::write(generation.join("crs/rules/a.data"), "three\n").unwrap();
    let before = fs::read(root.path().join("current.coraza")).unwrap();
    assert_eq!(
        refusal(store.activate(bundle.fingerprint())),
        "a file of the generation differs from its manifest"
    );
    assert_eq!(
        fs::read(root.path().join("current.coraza")).unwrap(),
        before
    );
}

#[test]
fn a_generation_is_chosen_only_if_the_chosen_one_is_the_one_expected() {
    let root = scratch();
    let mut store = opened(root.path());
    let first = made(&mut store, &rules());
    let second = made(&mut store, &other_rules());
    // Nothing is chosen yet, so something expected is not the choice.
    assert_eq!(
        refusal(store.activate_if_current(Some(first), second)),
        NOT_EXPECTED.0
    );
    assert_eq!(store.current(Engine::Coraza), Ok(None));
    store.activate(first).unwrap();
    // Another command chose `second` after the caller saw `first`: that choice stays.
    opened(root.path()).activate(second).unwrap();
    assert_eq!(
        refusal(store.activate_if_current(Some(first), first)),
        NOT_EXPECTED.0
    );
    assert_eq!(store.current(Engine::Coraza), Ok(Some(second)));
    // The generation that is chosen is the one expected: it is replaced, and the lock is free again.
    assert_eq!(store.activate_if_current(Some(second), first), Ok(()));
    assert_eq!(store.current(Engine::Coraza), Ok(Some(first)));
    assert_eq!(store.activate(second), Ok(()));
    // A generation that is not sound is refused after the check, and the record stays.
    assert_eq!(
        refusal(store.activate_if_current(Some(second), generation())),
        "the generation is not a real directory"
    );
    assert_eq!(store.current(Engine::Coraza), Ok(Some(second)));
}

#[test]
fn none_expected_means_no_generation_is_chosen_for_the_engine_of_the_generation() {
    let root = scratch();
    let mut store = opened(root.path());
    let first = made(&mut store, &rules());
    let second = made(&mut store, &other_rules());
    let engine_two = made(&mut store, &rules_of(Engine::ModSecurity));
    // Nothing is chosen for Coraza: none expected is right, and the choice is made.
    assert_eq!(store.activate_if_current(None, first), Ok(()));
    assert_eq!(store.current(Engine::Coraza), Ok(Some(first)));
    // Something is chosen now: none expected is wrong, and the choice stays.
    assert_eq!(
        refusal(store.activate_if_current(None, second)),
        NOT_EXPECTED.0
    );
    assert_eq!(store.current(Engine::Coraza), Ok(Some(first)));
    // What is chosen for Coraza is not what is chosen for ModSecurity: nothing is chosen for it.
    assert_eq!(
        refusal(store.activate_if_current(Some(first), engine_two)),
        NOT_EXPECTED.0
    );
    assert_eq!(store.activate_if_current(None, engine_two), Ok(()));
    assert_eq!(store.current(Engine::ModSecurity), Ok(Some(engine_two)));
    assert_eq!(store.current(Engine::Coraza), Ok(Some(first)));
}

#[test]
fn a_stage_removes_only_the_old_bundles_of_the_right_name_and_kind() {
    let root = scratch();
    let mut store = opened(root.path());
    store.stage(&rules()).unwrap();
    store.discard().unwrap();
    let staging = root.path().join("staging");
    let (old, other, link) = ("0".repeat(32), "not-ours".to_owned(), "1".repeat(32));
    make_dir(&staging.join(&old));
    fs::write(staging.join(&old).join("file"), "x").unwrap();
    make_dir(&staging.join(&other));
    symlink(root.path(), staging.join(&link)).unwrap();
    store.stage(&rules()).unwrap();
    let mut left = names(&staging);
    left.retain(|name| *name != store_stage_name(&store));
    assert_eq!(left, [link, other]);
    assert!(root.path().join("lock").is_file());
    store.discard().unwrap();
}

/// The name of the bundle that is staged now.
fn store_stage_name(store: &FileStore) -> String {
    let import = store.import.as_ref().unwrap();
    import.dir.file_name().unwrap().to_str().unwrap().to_owned()
}

#[test]
fn only_a_real_directory_under_a_fingerprint_is_a_generation() {
    let root = scratch();
    let store = opened(root.path());
    let generations = root.path().join("generations");
    make_dir(&generations);
    make_dir(&generations.join(HEX));
    make_dir(&generations.join("not-a-fingerprint"));
    fs::write(generations.join("1".repeat(64)), "x").unwrap();
    let listed = store.list().unwrap();
    assert_eq!(
        listed.iter().map(|g| g.fingerprint).collect::<Vec<_>>(),
        [generation()]
    );
    assert!(listed[0].made > 0);
}

// ---- the generations that a proxy uses ----

fn other_rules() -> Bundle {
    bundle(
        &[("rules/other.conf", "SecDebugLogLevel 1\n")],
        &["rules/other.conf"],
    )
}

/// Makes the bundle a generation of the store.
fn made(store: &mut FileStore, bundle: &Bundle) -> Fingerprint {
    store.stage(bundle).unwrap();
    store.commit().unwrap();
    bundle.fingerprint()
}

#[test]
fn a_generation_is_removed_unless_it_is_chosen_held_or_missing() {
    let root = scratch();
    let mut store = opened(root.path());
    let first = made(&mut store, &rules());
    let second = made(&mut store, &other_rules());
    store.activate(first).unwrap();

    assert_eq!(
        refusal(store.remove(first)),
        "the generation is the current one"
    );
    assert_eq!(
        refusal(store.remove(generation())),
        "the generation is not a real directory"
    );
    // Two holds can live together; the generation is in use as long as one of them does.
    let (hold, other) = (store.hold(second).unwrap(), store.hold(second).unwrap());
    let in_use = "the generation is used by a running proxy";
    assert_eq!(refusal(store.remove(second)), in_use);
    drop(hold);
    assert_eq!(refusal(store.remove(second)), in_use);
    drop(other);
    assert!(store.generation_dir(second).is_ok());

    assert_eq!(store.remove(second), Ok(()));
    assert_eq!(
        refusal(store.generation_dir(second)),
        "the generation is not a real directory"
    );
    assert_eq!(store.list().unwrap().len(), 1);
    // Nothing is left of it: no staged copy, no marker, and the lock of the store is free.
    assert!(names(&root.path().join("staging")).is_empty());
    assert!(names(&root.path().join("using")).is_empty());
    assert_eq!(store.activate(first), Ok(()));
}

#[test]
fn a_hold_taken_after_a_removal_is_found_out_by_the_generation_directory() {
    let root = scratch();
    let mut store = opened(root.path());
    let second = made(&mut store, &other_rules());
    store.remove(second).unwrap();
    // The hold itself is given: the caller asks for the directory next, as the proxy does.
    let _late = store.hold(second).unwrap();
    assert_eq!(
        refusal(store.generation_dir(second)),
        "the generation is not a real directory"
    );
}

#[test]
fn nothing_is_removed_when_the_chosen_generation_cannot_be_told() {
    let root = scratch();
    let mut store = opened(root.path());
    let first = made(&mut store, &rules());
    fs::write(root.path().join("current"), "not a record\n").unwrap();
    assert_eq!(
        refusal(store.remove(first)),
        "the current generation record is broken"
    );
    assert!(store.generation_dir(first).is_ok());
}

#[test]
fn a_link_or_a_fifo_in_place_of_the_marker_is_refused_without_waiting() {
    let root = scratch();
    let mut store = opened(root.path());
    let first = made(&mut store, &rules());
    let using = root.path().join("using");
    make_dir(&using);
    let marker = using.join(first.hex());
    symlink(root.path().join("lock"), &marker).unwrap();
    let cannot = "the usage lock of the generation cannot be opened";
    assert_eq!(refusal(store.hold(first)), cannot);
    assert_eq!(refusal(store.remove(first)), cannot);
    // A FIFO that nobody reads cannot be opened for writing without waiting, and the open does not wait.
    fs::remove_file(&marker).unwrap();
    make_fifo(&marker);
    let store = FileStore::open(root.path()).unwrap();
    assert_eq!(within(move || refusal(store.hold(first))), cannot);
}

#[test]
fn the_manifest_of_a_generation_lists_its_files_in_the_order_of_their_paths() {
    let root = scratch();
    let mut store = opened(root.path());
    let fingerprint = made(&mut store, &rules());
    let manifest = store.manifest(fingerprint).unwrap();
    let paths: Vec<&str> = manifest.files().iter().map(|f| f.path.as_str()).collect();
    assert_eq!(
        paths,
        ["crs/rules/a.conf", "crs/rules/a.data", "rules/local.conf"]
    );
    assert_eq!(manifest.load().len(), 2);
    assert_eq!(
        refusal(store.manifest(generation())),
        "the generation is not a real directory"
    );
}

// ---- the record of each engine ----

/// Writes the record file `name` of the store at `root`: the generation and a newline.
fn record(root: &Path, name: &str, generation: Fingerprint) {
    fs::write(root.join(name), format!("{}\n", generation.hex())).unwrap();
}

const DISAGREE: &str = "the current generation records of the engine disagree";

#[test]
fn a_record_of_an_older_version_is_the_choice_of_the_engine_of_its_generation() {
    let root = scratch();
    let mut store = opened(root.path());
    let coraza = made(&mut store, &rules());
    let modsecurity = made(&mut store, &rules_of(Engine::ModSecurity));
    record(root.path(), "current", coraza);
    assert_eq!(store.current(Engine::Coraza), Ok(Some(coraza)));
    assert_eq!(store.current(Engine::ModSecurity), Ok(None));
    record(root.path(), "current", modsecurity);
    assert_eq!(store.current(Engine::Coraza), Ok(None));
    assert_eq!(store.current(Engine::ModSecurity), Ok(Some(modsecurity)));
}

#[test]
fn the_older_record_and_the_record_of_the_engine_are_one_choice_only_if_they_name_one_generation() {
    let root = scratch();
    let mut store = opened(root.path());
    let (first, second) = (made(&mut store, &rules()), made(&mut store, &other_rules()));
    // The same generation twice is one choice.
    record(root.path(), "current", first);
    record(root.path(), "current.coraza", first);
    assert_eq!(store.current(Engine::Coraza), Ok(Some(first)));
    // Two generations are no choice at all, for every reader of the choice, and the other engine is not touched.
    record(root.path(), "current.coraza", second);
    assert_eq!(refusal(store.current(Engine::Coraza)), DISAGREE);
    assert_eq!(store.current(Engine::ModSecurity), Ok(None));
    assert_eq!(
        refusal(store.activate_if_current(Some(first), first)),
        DISAGREE
    );
    assert_eq!(
        refusal(store.activate_if_current(Some(second), first)),
        DISAGREE
    );
    // `activate` does not read the choice, and makes it whole: the older record is gone.
    assert_eq!(store.activate(first), Ok(()));
    assert_eq!(store.current(Engine::Coraza), Ok(Some(first)));
    assert!(!root.path().join("current").exists());
}

#[test]
fn a_record_of_an_engine_that_names_a_generation_of_another_engine_is_broken() {
    let root = scratch();
    let mut store = opened(root.path());
    let coraza = made(&mut store, &rules());
    record(root.path(), "current.modsecurity", coraza);
    assert_eq!(
        refusal(store.current(Engine::ModSecurity)),
        "the current generation record is broken"
    );
    assert_eq!(store.current(Engine::Coraza), Ok(None));
}

#[test]
fn a_choice_replaces_the_older_record_of_its_engine_only() {
    let root = scratch();
    let mut store = opened(root.path());
    let first = made(&mut store, &rules());
    let second = made(&mut store, &other_rules());
    let modsecurity = made(&mut store, &rules_of(Engine::ModSecurity));
    record(root.path(), "current", first);
    // A generation of the other engine leaves the older record, which is the choice of Coraza still.
    assert_eq!(store.activate(modsecurity), Ok(()));
    assert!(root.path().join("current").exists());
    assert_eq!(store.current(Engine::Coraza), Ok(Some(first)));
    assert_eq!(store.current(Engine::ModSecurity), Ok(Some(modsecurity)));
    // A generation of the same engine replaces it, and the older record is removed after the new one is written.
    assert_eq!(store.activate(second), Ok(()));
    assert!(!root.path().join("current").exists());
    assert_eq!(store.current(Engine::Coraza), Ok(Some(second)));
    assert_eq!(store.current(Engine::ModSecurity), Ok(Some(modsecurity)));
}

#[test]
fn a_choice_removes_an_older_record_that_cannot_be_told() {
    let root = scratch();
    let mut store = opened(root.path());
    let first = made(&mut store, &rules());
    // A record that is broken, and one whose generation is not there, are each replaced and not kept.
    for text in ["not a record\n".to_owned(), format!("{HEX}\n")] {
        fs::write(root.path().join("current"), text).unwrap();
        assert!(store.current(Engine::Coraza).is_err());
        assert_eq!(store.activate(first), Ok(()));
        assert!(!root.path().join("current").exists());
        assert_eq!(store.current(Engine::Coraza), Ok(Some(first)));
    }
}

#[test]
fn a_generation_chosen_for_any_engine_is_not_removed() {
    let root = scratch();
    let mut store = opened(root.path());
    let coraza = made(&mut store, &rules());
    let modsecurity = made(&mut store, &rules_of(Engine::ModSecurity));
    let unchosen = made(&mut store, &other_rules());
    store.activate(coraza).unwrap();
    store.activate(modsecurity).unwrap();
    let chosen = "the generation is the current one";
    assert_eq!(refusal(store.remove(coraza)), chosen);
    assert_eq!(refusal(store.remove(modsecurity)), chosen);
    assert_eq!(store.remove(unchosen), Ok(()));
}

#[test]
fn deactivate_leaves_the_engine_with_nothing_chosen_and_the_other_engine_alone() {
    let root = scratch();
    let mut store = opened(root.path());
    let first = made(&mut store, &rules());
    let modsecurity = made(&mut store, &rules_of(Engine::ModSecurity));
    store.activate(first).unwrap();
    store.activate(modsecurity).unwrap();
    // The older record of the engine goes with its own, and an older record of the other engine stays.
    record(root.path(), "current", first);
    assert_eq!(store.deactivate(Engine::Coraza), Ok(Some(first)));
    assert!(!root.path().join("current").exists());
    assert!(!root.path().join("current.coraza").exists());
    assert_eq!(store.current(Engine::Coraza), Ok(None));
    assert_eq!(store.current(Engine::ModSecurity), Ok(Some(modsecurity)));
    // There is nothing left to leave; and the generation can be removed now.
    assert_eq!(store.deactivate(Engine::Coraza), Ok(None));
    assert_eq!(store.remove(first), Ok(()));
    record(root.path(), "current", modsecurity);
    assert_eq!(store.deactivate(Engine::Coraza), Ok(None));
    assert!(root.path().join("current").exists());
    // A choice that cannot be told is not left.
    record(root.path(), "current", generation());
    assert!(store.deactivate(Engine::ModSecurity).is_err());
    assert!(root.path().join("current.modsecurity").exists());
}

// ---- the bundle of a try ----

#[test]
fn a_scratch_bundle_is_written_without_the_lock_and_without_becoming_a_generation_and_goes_away() {
    let root = scratch();
    let mut staging = opened(root.path());
    let mut other = opened(root.path());
    // A bundle is staged and holds the lock; the scratch bundle is written all the same, and the lock is still the stage's.
    staging.stage(&rules()).unwrap();
    let made = rules_of(Engine::Coraza);
    let kept = other.scratch(&made).unwrap();
    assert_eq!(kept.fingerprint, made.fingerprint());
    assert_eq!(kept.dir.parent(), Some(root.path().join("tries").as_path()));
    assert_eq!(mode(&kept.dir), 0o700);
    assert_eq!(mode(&kept.dir.join("manifest.json")), 0o600);
    assert_eq!(
        fs::read(kept.dir.join("manifest.json")).unwrap(),
        made.manifest()
    );
    assert_eq!(
        fs::read(kept.dir.join("rules/engine.conf")).unwrap(),
        b"SecDebugLogLevel 2\n"
    );
    // It is not a generation and no method of the store sees it; the staged bundle is as it was.
    assert!(other.list().unwrap().is_empty());
    assert_eq!(
        refusal(other.verify(kept.fingerprint)),
        "the generation is not a real directory"
    );
    assert_eq!(names(&root.path().join("staging")).len(), 1);
    assert_eq!(
        refusal(other.activate(kept.fingerprint)),
        "the rules store is in use by another command"
    );
    // It goes away, and only the bundles of this kind go that way.
    other.scratch_remove(&kept).unwrap();
    assert!(names(&root.path().join("tries")).is_empty());
    let outside = Staged {
        fingerprint: made.fingerprint(),
        dir: root.path().join("staging").join(store_stage_name(&staging)),
    };
    assert_eq!(
        refusal(other.scratch_remove(&outside)),
        "the bundle is not one of the tries"
    );
    assert!(outside.dir.exists());
    let named = Staged {
        fingerprint: made.fingerprint(),
        dir: root.path().join("tries").join("not-a-bundle"),
    };
    assert_eq!(
        refusal(other.scratch_remove(&named)),
        "the bundle is not one of the tries"
    );
    staging.discard().unwrap();
}

#[test]
fn a_scratch_call_removes_the_bundles_that_an_earlier_one_left_and_nothing_else() {
    let root = scratch();
    let store = opened(root.path());
    let first = store.scratch(&rules_of(Engine::Coraza)).unwrap();
    // A crashed process left it; a stray file, a directory of another name and a link are not bundles of the tries.
    let tries = root.path().join("tries");
    fs::write(tries.join("stray"), b"x").unwrap();
    make_dir(&tries.join("not-a-bundle"));
    symlink("/nonexistent", tries.join("link")).unwrap();
    let second = store.scratch(&rules()).unwrap();
    assert!(!first.dir.exists());
    let mut expected: Vec<String> = ["link", "not-a-bundle", "stray"].map(String::from).to_vec();
    expected.push(second.dir.file_name().unwrap().to_str().unwrap().to_owned());
    expected.sort();
    assert_eq!(names(&tries), expected);
    assert_ne!(first.dir, second.dir);
    // The store of another bundle of the same fingerprint is made again each time: the name is chosen at random.
    let again = store.scratch(&rules()).unwrap();
    assert_ne!(second.dir, again.dir);
    assert!(!second.dir.exists());
}
