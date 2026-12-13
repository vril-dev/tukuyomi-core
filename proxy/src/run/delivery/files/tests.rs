use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::*;
use crate::admin::file_store::tests::scratch;
use crate::run::host::fs_uid;

/// A file with `bytes` and the mode `mode`.
fn make(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
    let path = dir.join(name);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&path)
        .unwrap();
    file.write_all(bytes).unwrap();
    // A umask can only remove bits: set the mode that the test wants exactly.
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path
}

#[test]
fn a_private_file_is_read_with_one_line_end_taken_off() {
    let dir = scratch();
    let uid = fs_uid().unwrap();
    for (name, bytes, want) in [
        ("plain", &b"abc"[..], &b"abc"[..]),
        ("lf", b"abc\n", b"abc"),
        ("crlf", b"abc\r\n", b"abc"),
        // One line end only: the second makes the content hold a line end, which a caller refuses by its form.
        ("two", b"abc\n\n", b"abc\n"),
        ("cr", b"abc\r", b"abc\r"),
    ] {
        let path = make(dir.path(), name, bytes, 0o600);
        assert_eq!(&**read_secret(&path, uid, 16).unwrap(), want, "{name}");
    }
}

#[test]
fn the_content_is_at_most_the_limit_without_its_line_end_and_not_empty() {
    let dir = scratch();
    let uid = fs_uid().unwrap();
    let at = |name: String, bytes: Vec<u8>| make(dir.path(), &name, &bytes, 0o600);
    // The limit and the first byte past it, with each kind of line end.
    for (name, line_end) in [("a", &b""[..]), ("b", b"\n"), ("c", b"\r\n")] {
        let mut content = vec![b'x'; 8];
        content.extend_from_slice(line_end);
        assert!(read_secret(&at(format!("ok-{name}"), content), uid, 8).is_ok());
        let mut content = vec![b'x'; 9];
        content.extend_from_slice(line_end);
        assert_eq!(
            read_secret(&at(format!("long-{name}"), content), uid, 8).err(),
            Some(Unusable)
        );
    }
    for (name, content) in [("empty", &b""[..]), ("lf", b"\n"), ("crlf", b"\r\n")] {
        let path = make(dir.path(), name, content, 0o600);
        assert_eq!(read_secret(&path, uid, 8).err(), Some(Unusable), "{name}");
    }
}

#[test]
fn a_file_that_is_not_private_to_the_user_is_refused() {
    let dir = scratch();
    let uid = fs_uid().unwrap();
    for mode in [0o400, 0o640, 0o604, 0o660, 0o700, 0o1600] {
        let path = make(dir.path(), &format!("m{mode:o}"), b"abc", mode);
        assert_eq!(read_secret(&path, uid, 8).err(), Some(Unusable), "{mode:o}");
    }
    let path = make(dir.path(), "mine", b"abc", 0o600);
    assert!(read_secret(&path, uid, 8).is_ok());
    // Another owner: the file is the process's, and the check says the process is somebody else.
    assert_eq!(read_secret(&path, uid + 1, 8).err(), Some(Unusable));
}

#[test]
fn a_link_a_second_name_a_fifo_a_directory_and_a_missing_file_are_refused() {
    let dir = scratch();
    let uid = fs_uid().unwrap();
    let real = make(dir.path(), "real", b"abc", 0o600);
    let link = dir.path().join("link");
    symlink(&real, &link).unwrap();
    assert_eq!(read_secret(&link, uid, 8).err(), Some(Unusable));
    let second = dir.path().join("second");
    fs::hard_link(&real, &second).unwrap();
    assert_eq!(read_secret(&real, uid, 8).err(), Some(Unusable));
    assert_eq!(read_secret(&second, uid, 8).err(), Some(Unusable));
    let fifo = dir.path().join("fifo");
    let made = Command::new("mkfifo")
        .arg("-m")
        .arg("600")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    assert_eq!(read_secret(&fifo, uid, 8).err(), Some(Unusable));
    let sub = dir.path().join("sub");
    DirBuilder::new().mode(0o600).create(&sub).unwrap();
    assert_eq!(read_secret(&sub, uid, 8).err(), Some(Unusable));
    assert_eq!(
        read_secret(&dir.path().join("none"), uid, 8).err(),
        Some(Unusable)
    );
}

#[test]
fn a_key_is_exactly_64_lowercase_hexadecimal_digits() {
    let digits = "0123456789abcdef".repeat(4);
    let key = key_of(digits.as_bytes()).unwrap();
    assert_eq!(key[0], 0x01);
    assert_eq!(key[31], 0xef);
    for bad in [
        digits[..63].to_owned(),
        format!("{digits}0"),
        digits.to_uppercase(),
        format!("g{}", &digits[1..]),
        format!(" {}", &digits[1..]),
    ] {
        assert_eq!(key_of(bad.as_bytes()).err(), Some(Unusable), "{bad}");
    }
    assert_eq!(key_of(&[0xff; 64]).err(), Some(Unusable));
}
