use std::fs;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use super::*;

struct TestDir(PathBuf);

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scratch(mode: u32) -> TestDir {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tukuyomi-search-socket-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    // Set on its own, because the umask of the user that runs the tests takes bits away from the mode of a new directory.
    fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
    TestDir(dir)
}

#[test]
fn a_directory_that_others_can_use_is_refused_and_nothing_is_made() {
    let dir = scratch(0o755);
    let path = dir.0.join("search.sock");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _enter = runtime.enter();
    assert_eq!(
        bind(&path).err(),
        Some("the directory has group or other permission bits")
    );
    assert!(fs::symlink_metadata(&path).is_err());
    // Something that is not a socket at the path is not taken away either.
    let dir = scratch(0o700);
    let path = dir.0.join("search.sock");
    fs::write(&path, b"x").unwrap();
    assert_eq!(
        bind(&path).err(),
        Some("something other than a socket of this user is at the path")
    );
    assert_eq!(fs::read(&path).unwrap(), b"x");
}

#[test]
fn the_socket_is_made_with_mode_0600_replaces_a_dead_one_and_is_removed_by_its_owner_only() {
    let dir = scratch(0o700);
    let path = dir.0.join("search.sock");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _enter = runtime.enter();
    let first = bind(&path).expect("the sandbox of the test allows a socket");
    let meta = fs::symlink_metadata(&path).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
    // Another bind finds a process that listens, and leaves the socket alone.
    assert_eq!(
        bind(&path).err(),
        Some("the search socket is in use by another process")
    );
    drop(first);
    assert!(fs::symlink_metadata(&path).is_err());
    // A socket that nobody listens at (what a process that was killed leaves) is replaced.
    std::os::unix::net::UnixListener::bind(&path).unwrap();
    assert!(fs::symlink_metadata(&path).unwrap().file_type().is_socket());
    let again = bind(&path).expect("a dead socket is replaced");
    drop(again);
    assert!(fs::symlink_metadata(&path).is_err());
}
