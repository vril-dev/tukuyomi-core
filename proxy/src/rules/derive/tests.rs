use super::*;
use crate::rules::collect::{Inputs, collect};
use crate::rules::file_store::FileStore;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};

/// A fresh 0700 directory under the temp directory (`TMPDIR`), removed with everything in it when dropped.
struct TestDir(PathBuf);

impl TestDir {
    fn path(&self) -> &Path {
        &self.0
    }

    /// Writes a file below the directory, with the directories above it.
    fn put(&self, name: &str, data: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, data).unwrap();
        path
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
        "tukuyomi-proxy-derive-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    TestDir(dir)
}

/// A CRS directory with two rule files, a data file and a setup file; `tag` is in the content of each.
fn crs(root: &TestDir, name: &str, tag: &str) -> PathBuf {
    root.put(
        &format!("{name}/crs-setup.conf"),
        format!("setup {tag}\n").as_bytes(),
    );
    for file in ["A-first.conf", "B-second.conf", "words.data"] {
        root.put(
            &format!("{name}/rules/{file}"),
            format!("{file} {tag}\n").as_bytes(),
        );
    }
    root.path().join(name)
}

/// A store with two generations: `id` is made from a CRS, a file of the operator before the CRS (`before.conf`), one
/// after it (`local.conf`) and a data file, detects only and has a route; `plain` has one file and no CRS.
struct Base {
    root: TestDir,
    store: FileStore,
    id: Fingerprint,
    plain: Fingerprint,
}

fn base_of() -> Base {
    let root = scratch();
    let inputs = Inputs {
        crs: Some(crs(&root, "crs", "one")),
        rules_before: vec![root.put("in/before.conf", b"SecRuleEngine On\n")],
        rules: vec![root.put("in/local.conf", b"SecDebugLogLevel 1\n")],
        data: vec![root.put("in/list.data", b"one\n")],
        routes: Some(root.put(
            "in/routes.json",
            br#"[{"path":"/static/","action":"bypass"}]"#,
        )),
        mode: Mode::Detect,
        ..Inputs::default()
    };
    let made = collect(&inputs).unwrap();
    let plain = collect(&Inputs {
        rules: vec![root.put("in/local.conf", b"SecDebugLogLevel 1\n")],
        ..Inputs::default()
    })
    .unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(root.path().join("store"))
        .unwrap();
    let mut store = FileStore::open(&root.path().join("store")).unwrap();
    for bundle in [&made, &plain] {
        store.stage(bundle).unwrap();
        store.commit().unwrap();
    }
    Base {
        root,
        store,
        id: made.fingerprint(),
        plain: plain.fingerprint(),
    }
}

/// Makes the bundle a generation of the store and gives its fingerprint.
fn keep(base: &mut Base, derived: &Derived) -> Fingerprint {
    base.store.stage(&derived.bundle).unwrap();
    base.store.commit().unwrap();
    derived.bundle.fingerprint()
}

fn paths(list: &[BundlePath]) -> Vec<&str> {
    list.iter().map(BundlePath::as_str).collect()
}

fn made(
    base: &Base,
    id: Fingerprint,
    engine: Option<Engine>,
    change: Change,
) -> Result<Derived, Error> {
    let manifest = super::base(&base.store, id)?;
    derive(
        &base.store,
        Request {
            base: id,
            engine,
            change,
        },
        &manifest,
    )
}

fn edit(
    put: &[(&str, &str)],
    remove: &[&str],
    load: Option<&[&str]>,
    routes: Option<&str>,
    mode: Option<Mode>,
) -> Result<Edit, CollectError> {
    Edit::new(
        put.iter()
            .map(|(path, data)| ((*path).to_owned(), data.as_bytes().to_vec()))
            .collect(),
        remove.iter().map(|path| (*path).to_owned()).collect(),
        load.map(|load| load.iter().map(|path| (*path).to_owned()).collect()),
        routes.map(|routes| routes.as_bytes().to_vec()),
        mode,
    )
}

fn edited(base: &Base, put: &[(&str, &str)], remove: &[&str], load: Option<&[&str]>) -> Derived {
    let change = Change::Edit(edit(put, remove, load, None, None).unwrap());
    made(base, base.id, None, change).unwrap()
}

fn manifest_of(derived: &Derived) -> Manifest {
    Manifest::parse(derived.bundle.manifest()).unwrap()
}

/// The reason and the name of a refusal of the input.
fn refusal<T: std::fmt::Debug>(
    result: Result<T, impl Into<Error>>,
) -> (&'static str, Option<String>) {
    match result.map_err(Into::into) {
        Err(Error::Refused(e)) => (e.reason, e.subject.map(|s| s.into_string().unwrap())),
        other => panic!("not a refusal of the input: {other:?}"),
    }
}

const BEFORE: &str = "rules/before.conf";
const LOCAL: &str = "rules/local.conf";
const A: &str = "crs/rules/A-first.conf";
const B: &str = "crs/rules/B-second.conf";

#[test]
fn an_edit_that_changes_nothing_makes_the_base_again() {
    let base = base_of();
    let same = edited(&base, &[], &[], None);
    assert_eq!(same.bundle.fingerprint(), base.id);
    assert_eq!(
        (same.engine, same.mode, same.crs_setup_differs),
        (Engine::Coraza, Mode::Detect, None)
    );
    // The same files in the same places: the CRS is the one of the base, and the files are not read from the host.
    fs::remove_dir_all(base.root.path().join("crs")).unwrap();
    assert_eq!(edited(&base, &[], &[], None).bundle.fingerprint(), base.id);
}

#[test]
fn a_file_that_is_put_is_not_loaded_until_load_names_it_and_a_file_that_is_removed_leaves_the_load_order()
 {
    let base = base_of();
    let new = ("rules/new.conf", "SecDebugLogLevel 2\n");
    let kept = edited(&base, &[new], &[], None);
    let manifest = manifest_of(&kept);
    assert!(manifest.files().iter().any(|f| f.path.as_str() == new.0));
    assert_eq!(
        paths(manifest.load()),
        ["crs/crs-setup.conf", BEFORE, A, B, LOCAL]
    );
    // Before the CRS and after it; the one of the base is replaced.
    let before = ["crs/crs-setup.conf", BEFORE, new.0, A, B, LOCAL];
    let after = ["crs/crs-setup.conf", BEFORE, A, B, LOCAL, new.0];
    for load in [before, after] {
        let derived = edited(
            &base,
            &[new, (LOCAL, "SecDebugLogLevel 9\n")],
            &[],
            Some(&load),
        );
        assert_eq!(paths(manifest_of(&derived).load()), load);
    }
    let setup = edited(&base, &[("crs/crs-setup.conf", "setup other\n")], &[], None);
    assert_ne!(setup.bundle.fingerprint(), base.id);
    // A file that replaces a file of the base keeps its place in the loading order, whatever `load` says or leaves out.
    let replaced = edited(&base, &[(LOCAL, "SecDebugLogLevel 9\n")], &[], None);
    assert_eq!(
        paths(manifest_of(&replaced).load()),
        ["crs/crs-setup.conf", BEFORE, A, B, LOCAL]
    );
    // A file that is removed is gone from the files and from the load order, whatever it was.
    let gone = manifest_of(&edited(&base, &[], &[LOCAL, "rules/list.data"], None));
    assert_eq!(paths(gone.load()), ["crs/crs-setup.conf", BEFORE, A, B]);
    assert!(
        gone.files()
            .iter()
            .all(|f| f.path.as_str() != LOCAL && f.path.as_str() != "rules/list.data")
    );
}

#[test]
fn a_put_or_a_remove_of_a_file_that_may_not_be_changed_is_refused() {
    let base = base_of();
    for path in [
        A,
        "crs/rules/words.data",
        "rules/a/b",
        "manifest.json",
        "../x",
        "rules/",
        "crs/crs-setup.conf.example",
    ] {
        let put = edit(&[(path, "x")], &[], None, None, None);
        assert_eq!(
            refusal(put),
            (PUT_PATH, Some(path.to_owned())),
            "put {path}"
        );
    }
    for path in [A, "crs/crs-setup.conf", "rules/a/b", "manifest.json"] {
        let remove = edit(&[], &[path], None, None, None);
        assert_eq!(
            refusal(remove),
            (REMOVE_PATH, Some(path.to_owned())),
            "remove {path}"
        );
    }
    for (put, remove) in [
        (vec![(LOCAL, "x"), (LOCAL, "y")], vec![]),
        (vec![(LOCAL, "x")], vec![LOCAL]),
        (vec![], vec![LOCAL, LOCAL]),
    ] {
        let both = edit(&put, &remove, None, None, None);
        assert_eq!(refusal(both).0, NAMED_TWICE);
    }
    // What the base has decides the rest: a file to remove that it lacks, and the setup file of a base without a CRS.
    let absent = edit(&[], &["rules/absent.conf"], None, None, None).unwrap();
    let derived = made(&base, base.id, None, Change::Edit(absent));
    assert_eq!(
        refusal(derived),
        (REMOVE_PATH, Some("rules/absent.conf".to_owned()))
    );
    let setup = edit(&[("crs/crs-setup.conf", "x")], &[], None, None, None).unwrap();
    let derived = made(&base, base.plain, None, Change::Edit(setup));
    assert_eq!(
        refusal(derived),
        (PUT_PATH, Some("crs/crs-setup.conf".to_owned()))
    );
}

#[test]
fn load_has_the_order_of_a_crs_bundle_only() {
    let base = base_of();
    let load = |names: &[&str]| edit(&[], &[], Some(names), None, None).map(|_| ());
    let (setup, c) = ("crs/crs-setup.conf", "crs/rules/C.conf");
    // The setup file first, the rules of the operator before and after, the files of the CRS in the order of names.
    assert_eq!(load(&[setup, BEFORE, A, B, LOCAL]), Ok(()));
    assert_eq!(
        load(&[LOCAL, BEFORE, setup]).map_err(|e| e.reason),
        Err(SETUP_FIRST)
    );
    assert_eq!(
        load(&[BEFORE, setup, A]).map_err(|e| e.reason),
        Err(SETUP_FIRST)
    );
    assert_eq!(
        load(&[setup, A, LOCAL, B]).map_err(|e| e.reason),
        Err(RULES_AMONG)
    );
    assert_eq!(load(&[setup, B, A]).map_err(|e| e.reason), Err(CONFS_ORDER));
    // A file of the CRS may be turned off and on again where its name puts it, but not moved.
    assert_eq!(load(&[setup, A, c, LOCAL]), Ok(()));
    assert_eq!(load(&[setup, B, c]), Ok(()));
    assert_eq!(load(&[setup, c, B]).map_err(|e| e.reason), Err(CONFS_ORDER));
    // Any other path is not one of a bundle that is loaded.
    for path in [
        "crs/rules/words.data",
        "rules/a/b",
        "rules/",
        "crs/other.conf",
        "manifest.json",
        "/etc/x",
    ] {
        assert_eq!(
            load(&[setup, path]).map_err(|e| e.reason),
            Err(LOAD_PATH),
            "{path}"
        );
    }
    // Without a file of the CRS the rules of the operator are in any order, and the setup file is still first.
    assert_eq!(load(&[LOCAL, BEFORE]), Ok(()));
    // The order of the base is checked when `load` is left out.
    let hand = {
        let setup = BundlePath::parse("crs/crs-setup.conf").unwrap();
        let (a, b) = (BundlePath::parse(A).unwrap(), BundlePath::parse(B).unwrap());
        let files = vec![
            (setup.clone(), b"s\n".to_vec()),
            (a.clone(), b"a\n".to_vec()),
            (b.clone(), b"b\n".to_vec()),
        ];
        let bundle = Bundle::new(
            Engine::Coraza,
            Mode::Block,
            files,
            vec![setup, b, a],
            Routes::default(),
        )
        .unwrap();
        let mut store = FileStore::open(&base.root.path().join("store")).unwrap();
        store.stage(&bundle).unwrap();
        store.commit().unwrap();
        bundle.fingerprint()
    };
    let none = Change::Edit(edit(&[], &[], None, None, None).unwrap());
    assert_eq!(
        refusal(made(&base, hand, None, none)),
        (CONFS_ORDER, Some(A.to_owned()))
    );
    // An upgrade of such a base is refused too: the order of the base is not the one of a CRS generation.
    let upgrade = Change::Upgrade(Upgrade {
        crs: base.root.path().join("crs"),
        crs_off: Vec::new(),
    });
    assert_eq!(
        refusal(made(&base, hand, None, upgrade)),
        (NOT_CRS_ORDER, None)
    );
}

#[test]
fn an_upgrade_takes_the_files_of_the_new_crs_and_keeps_the_rest_of_the_base() {
    let base = base_of();
    let new = crs(&base.root, "new", "two");
    base.root.put("new/rules/C-third.conf", b"third\n");
    let up = |crs: &Path, off: &[&str]| {
        Change::Upgrade(Upgrade {
            crs: crs.to_path_buf(),
            crs_off: off.iter().map(OsString::from).collect(),
        })
    };
    let upgraded = made(&base, base.id, None, up(&new, &["B-second.conf"])).unwrap();
    assert_eq!(
        (upgraded.mode, upgraded.crs_setup_differs),
        (Mode::Detect, Some(true))
    );
    let manifest = manifest_of(&upgraded);
    // The new files, the file that is turned off among them, and the setup file and the files of the operator as
    // they were.
    assert_eq!(
        paths(manifest.load()),
        [
            "crs/crs-setup.conf",
            BEFORE,
            A,
            "crs/rules/C-third.conf",
            LOCAL
        ]
    );
    let read = |path: &str| {
        let entry = manifest
            .files()
            .iter()
            .find(|f| f.path.as_str() == path)
            .unwrap();
        entry.sha256
    };
    assert_eq!(read(A), crate::rules::bundle::sha256(b"A-first.conf two\n"));
    assert_eq!(
        read(B),
        crate::rules::bundle::sha256(b"B-second.conf two\n")
    );
    assert_eq!(
        read("crs/crs-setup.conf"),
        crate::rules::bundle::sha256(b"setup one\n")
    );
    assert_eq!(
        read(LOCAL),
        crate::rules::bundle::sha256(b"SecDebugLogLevel 1\n")
    );
    assert_eq!(manifest.routes().len(), 1);
    // The same CRS again makes the base again, and its setup file is the one of the base.
    let same = made(&base, base.id, None, up(&base.root.path().join("crs"), &[])).unwrap();
    assert_eq!(
        (same.bundle.fingerprint(), same.crs_setup_differs),
        (base.id, Some(false))
    );
    // A file that an edit turned off is loaded again by an upgrade, unless the upgrade turns it off.
    let mut base = base;
    let turned_off = edited(
        &base,
        &[],
        &[],
        Some(&["crs/crs-setup.conf", BEFORE, A, LOCAL]),
    );
    let turned_off = keep(&mut base, &turned_off);
    let back = made(&base, turned_off, None, up(&new, &[])).unwrap();
    assert_eq!(
        paths(manifest_of(&back).load()),
        [
            "crs/crs-setup.conf",
            BEFORE,
            A,
            B,
            "crs/rules/C-third.conf",
            LOCAL
        ]
    );
    // A name that is no `.conf` file of the new CRS, a base without a CRS and a directory that is no CRS.
    let unknown = made(&base, base.id, None, up(&new, &["D-fourth.conf"]));
    assert_eq!(
        refusal(unknown),
        (
            "a file that is turned off is not a .conf file of the CRS",
            Some("D-fourth.conf".to_owned())
        )
    );
    assert_eq!(
        refusal(made(&base, base.plain, None, up(&new, &[]))),
        (NO_CRS, None)
    );
    base.root.put("empty/rules/x.conf", b"x\n");
    let (reason, name) = refusal(made(
        &base,
        base.id,
        None,
        up(&base.root.path().join("empty"), &[]),
    ));
    assert_eq!(
        (reason, name.as_deref()),
        ("the CRS directory has no crs-setup.conf", Some("empty"))
    );
}

#[test]
fn the_mode_the_routes_and_the_engine_follow_the_change_or_stay_as_they_are() {
    let base = base_of();
    let routes = |routes: Option<&str>, mode: Option<Mode>| {
        let change = Change::Edit(edit(&[], &[], None, routes, mode).unwrap());
        made(&base, base.id, None, change).unwrap()
    };
    let kept = routes(None, None);
    assert_eq!(
        (kept.mode, manifest_of(&kept).routes().len()),
        (Mode::Detect, 1)
    );
    // `[]` leaves the generation without a route, and an array replaces the routes.
    assert_eq!(manifest_of(&routes(Some("[]"), None)).routes().len(), 0);
    let two = r#"[{"path":"/a/","action":"bypass"},{"host":"x.example.test","path":"/b/","action":"bypass"}]"#;
    assert_eq!(manifest_of(&routes(Some(two), None)).routes().len(), 2);
    let block = routes(None, Some(Mode::Block));
    assert_eq!(
        (block.mode, manifest_of(&block).mode()),
        (Mode::Block, Mode::Block)
    );
    for bad in ["null", "{}", r#"[{"path":"/","action":"bypass"}]"#] {
        let refused = edit(&[], &[], None, Some(bad), None);
        assert_eq!(refusal(refused).1.as_deref(), Some("routes"), "{bad}");
    }
    // The engine is the one of the base unless the request names another.
    let change = || Change::Edit(edit(&[], &[], None, None, None).unwrap());
    let other = made(&base, base.id, Some(Engine::ModSecurity), change()).unwrap();
    assert_eq!(
        (other.engine, manifest_of(&other).engine()),
        (Engine::ModSecurity, Engine::ModSecurity)
    );
    assert_ne!(other.bundle.fingerprint(), base.id);
}

#[test]
fn a_base_that_is_not_in_the_store_is_not_found_and_one_that_cannot_be_read_is_a_fault_of_the_store()
 {
    let base = base_of();
    let absent = Fingerprint::of(b"absent");
    assert_eq!(
        super::base(&base.store, absent).unwrap_err(),
        Error::NotFound
    );
    assert!(super::base(&base.store, base.id).is_ok());
    // A file that is not as its manifest says.
    let file = base
        .root
        .path()
        .join("store/generations")
        .join(base.id.hex())
        .join(LOCAL);
    fs::write(file, "SecDebugLogLevel 9\n").unwrap();
    let change = Change::Edit(edit(&[], &[], None, None, None).unwrap());
    assert_eq!(
        made(&base, base.id, None, change).unwrap_err(),
        Error::Store(StoreError(
            "a file of the generation differs from its manifest"
        ))
    );
}
