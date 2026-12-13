use std::os::unix::fs::{PermissionsExt, symlink};

use super::*;
use crate::admin::file_store::tests::scratch;
use crate::run::host::fs_uid;

fn stored() -> Stored {
    Stored {
        updated_at_ms: 1_800_000_000_000,
        phase: Phase::Running,
        status: Some("normal"),
        inspector: Some("up"),
        refusals: Some("active"),
        last: Some((1_799_999_995_000, "success")),
        waiting: 0,
        failed: 0,
        dropped: 0,
    }
}

const LINE: &str = r#"{"version":1,"updated_at_ms":1800000000000,"phase":"running","status":"normal","inspector":"up","refusals":"active","last_at_ms":1799999995000,"last_result":"success","waiting":0,"failed":0,"dropped":0}"#;

#[test]
fn the_file_is_one_line_of_json_in_this_order_and_is_read_back() {
    let bytes = stored().encode().unwrap();
    assert_eq!(std::str::from_utf8(&bytes).unwrap(), format!("{LINE}\n"));
    assert_eq!(decode(&bytes), Some(stored()));
    // What is not known is left out, and the file with only what is known is read back.
    let least = Stored {
        status: None,
        inspector: None,
        refusals: None,
        last: None,
        phase: Phase::Stopped,
        waiting: 32,
        failed: u64::MAX,
        dropped: 7,
        ..stored()
    };
    let bytes = least.encode().unwrap();
    assert_eq!(
        std::str::from_utf8(&bytes).unwrap(),
        "{\"version\":1,\"updated_at_ms\":1800000000000,\"phase\":\"stopped\",\"waiting\":32,\"failed\":18446744073709551615,\"dropped\":7}\n"
    );
    assert_eq!(decode(&bytes), Some(least));
    // Every word of the files is one that can be written, and the other way.
    for word in ["running", "stopping", "stopped"] {
        assert_eq!(Phase::of(word).unwrap().word(), word);
    }
    for fault in [
        None,
        Some(Fault::Dns),
        Some(Fault::Address),
        Some(Fault::Connect),
        Some(Fault::Tls),
        Some(Fault::Timeout),
        Some(Fault::Http(500)),
        Some(Fault::InvalidResponse),
        Some(Fault::Local),
    ] {
        assert!(RESULTS.contains(&result_word(fault)), "{fault:?}");
    }
}

#[test]
fn a_file_that_the_process_could_not_have_written_is_not_read() {
    let ok = |from: &str, to: &str| {
        decode(
            LINE.replace(from, to)
                .as_bytes()
                .iter()
                .chain(b"\n")
                .copied()
                .collect::<Vec<u8>>()
                .as_slice(),
        )
    };
    assert!(ok("x-no-such", "").is_some());
    for (from, to) in [
        // The version, the words, the numbers.
        ("\"version\":1", "\"version\":2"),
        ("\"phase\":\"running\"", "\"phase\":\"Running\""),
        ("\"status\":\"normal\"", "\"status\":\"unknown\""),
        ("\"inspector\":\"up\"", "\"inspector\":\"normal\""),
        ("\"refusals\":\"active\"", "\"refusals\":\"up\""),
        ("\"last_result\":\"success\"", "\"last_result\":\"ok\""),
        ("\"waiting\":0", "\"waiting\":33"),
        ("\"waiting\":0", "\"waiting\":-1"),
        ("\"failed\":0", "\"failed\":18446744073709551616"),
        ("\"failed\":0", "\"failed\":1.5"),
        ("\"failed\":0", "\"failed\":\"0\""),
        // A key that is not known, a key twice, a value that is `null`, a key that is not there.
        ("\"dropped\":0", "\"dropped\":0,\"extra\":1"),
        ("\"dropped\":0", "\"dropped\":0,\"dropped\":1"),
        ("\"status\":\"normal\"", "\"status\":null"),
        ("\"last_at_ms\":1799999995000,", ""),
        (",\"last_result\":\"success\"", ""),
        ("\"waiting\":0,", ""),
        ("\"version\":1,", ""),
    ] {
        assert!(ok(from, to).is_none(), "{to}");
    }
    // The form: one line, and a line break at its end.
    assert!(decode(LINE.as_bytes()).is_none());
    assert!(decode(format!("{LINE}\n{LINE}\n").as_bytes()).is_none());
    // The order of the keys and the spaces between them are of no matter: the one form is of the keys, not of the bytes.
    assert!(decode(format!(" {LINE}\n").as_bytes()).is_some());
    let spaced = LINE.replace(',', " , ").replace(':', " : ");
    assert!(decode(format!("{spaced}\n").as_bytes()).is_some());
    let reversed = r#"{"dropped":0,"failed":0,"waiting":0,"last_result":"success","last_at_ms":1799999995000,"refusals":"active","inspector":"up","status":"normal","phase":"running","updated_at_ms":1800000000000,"version":1}"#;
    assert_eq!(decode(format!("{reversed}\n").as_bytes()), Some(stored()));
    // The inspection and the refusals are said only with a status that is normal: the other state does not say them.
    for (from, to) in [
        ("\"status\":\"normal\"", "\"status\":\"unreadable\""),
        ("\"status\":\"normal\"", "\"status\":\"starting\""),
        ("\"status\":\"normal\",", ""),
    ] {
        assert!(ok(from, to).is_none(), "{to}");
    }
    let calm = LINE.replace("\"status\":\"normal\"", "\"status\":\"stopping\"");
    let calm = calm.replace(",\"inspector\":\"up\",\"refusals\":\"active\"", "");
    assert!(decode(format!("{calm}\n").as_bytes()).is_some());
    // An array of the eleven values in the order of the keys is not a state either: the file is an object.
    let array =
        br#"[1,1800000000000,"running","normal","up","active",1799999995000,"success",0,0,0]"#;
    assert!(decode(&[array.as_slice(), b"\n"].concat()).is_none());
    assert!(decode(&[0xff, b'\n']).is_none());
}

fn private_dir() -> (crate::admin::file_store::tests::TestDir, u32) {
    (scratch(), fs_uid().unwrap())
}

#[test]
fn the_directory_is_a_real_one_of_mode_0700_of_the_user_and_one_process_holds_the_lock() {
    let (dir, uid) = private_dir();
    let held = Dir::open(dir.path(), uid).unwrap();
    assert_eq!(held.path(), dir.path());
    assert!(dir.path().join("lock").is_file());
    assert_eq!(Dir::open(dir.path(), uid).err(), Some(HELD));
    drop(held);
    assert!(Dir::open(dir.path(), uid).is_ok());
    // Another owner, another mode (more or less open), a link in the place of the directory, and no directory.
    assert_eq!(Dir::open(dir.path(), uid + 1).err(), Some(UNUSABLE));
    for mode in [0o750, 0o705, 0o755, 0o500, 0o600] {
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(Dir::open(dir.path(), uid).err(), Some(UNUSABLE), "{mode:o}");
    }
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let outer = scratch();
    let link = outer.path().join("link");
    symlink(dir.path(), &link).unwrap();
    assert_eq!(Dir::open(&link, uid).err(), Some(UNUSABLE));
    assert_eq!(
        Dir::open(&outer.path().join("none"), uid).err(),
        Some(UNUSABLE)
    );
    // A file of the lock that was there is not taken unless it is private as it is made: the user's, and 0600.
    let (dir, uid) = private_dir();
    fs::write(dir.path().join("lock"), b"").unwrap();
    fs::set_permissions(dir.path().join("lock"), fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(Dir::open(dir.path(), uid).err(), Some(UNUSABLE));
    fs::set_permissions(dir.path().join("lock"), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(Dir::open(dir.path(), uid).is_ok());
    // The reader takes the directory as the writer does: the mode 0700 and no other.
    let (dir, uid) = private_dir();
    write(dir.path(), &stored().encode().unwrap()).unwrap();
    assert!(matches!(read(dir.path(), uid), Ok(Found::Stored(_))));
    for mode in [0o500, 0o2700, 0o600, 0o750] {
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
        assert_eq!(read(dir.path(), uid), Err(()), "{mode:o}");
    }
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    // The file of the lock is not a link either.
    let (dir, uid) = private_dir();
    symlink("/dev/null", dir.path().join("lock")).unwrap();
    assert_eq!(Dir::open(dir.path(), uid).err(), Some(UNUSABLE));
}

#[test]
fn the_state_is_written_whole_by_a_rename_and_what_was_half_made_is_gone() {
    let (dir, uid) = private_dir();
    assert_eq!(read(dir.path(), uid), Ok(Found::Missing));
    let bytes = stored().encode().unwrap();
    // A file that an earlier run left half made does not stand in the way.
    fs::write(dir.path().join("notify.state.new"), b"junk").unwrap();
    write(dir.path(), &bytes).unwrap();
    assert!(!dir.path().join("notify.state.new").exists());
    assert_eq!(read(dir.path(), uid), Ok(Found::Stored(stored())));
    let mode = fs::metadata(dir.path().join("notify.state"))
        .unwrap()
        .mode()
        & 0o7777;
    assert_eq!(mode, 0o600);
    // A newer state takes the place of it.
    let newer = Stored {
        failed: 3,
        ..stored()
    };
    write(dir.path(), &newer.encode().unwrap()).unwrap();
    assert_eq!(read(dir.path(), uid), Ok(Found::Stored(newer)));
    // A name that cannot be taken is a failure, and nothing of the new file stays.
    let (dir, _) = private_dir();
    fs::create_dir(dir.path().join("notify.state.new")).unwrap();
    assert!(write(dir.path(), &bytes).is_err());
    let (dir, _) = private_dir();
    fs::create_dir(dir.path().join("notify.state")).unwrap();
    assert!(write(dir.path(), &bytes).is_err());
    assert!(!dir.path().join("notify.state.new").exists());
}

#[test]
fn the_reader_takes_a_regular_file_of_the_user_with_mode_0600_one_name_and_at_most_8_kib() {
    let (dir, uid) = private_dir();
    let path = dir.path().join("notify.state");
    let bytes = stored().encode().unwrap();
    write(dir.path(), &bytes).unwrap();
    assert!(matches!(read(dir.path(), uid), Ok(Found::Stored(_))));
    assert_eq!(read(dir.path(), uid + 1), Err(()));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(read(dir.path(), uid), Err(()));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    // Two names for the file.
    fs::hard_link(&path, dir.path().join("other")).unwrap();
    assert_eq!(read(dir.path(), uid), Err(()));
    fs::remove_file(dir.path().join("other")).unwrap();
    // A link in the place of the file, a directory, a file that is not what is written, and one that is too long.
    fs::remove_file(&path).unwrap();
    symlink("/etc/hostname", &path).unwrap();
    assert_eq!(read(dir.path(), uid), Err(()));
    fs::remove_file(&path).unwrap();
    fs::create_dir(&path).unwrap();
    assert_eq!(read(dir.path(), uid), Err(()));
    fs::remove_dir(&path).unwrap();
    let _ = fs::remove_file(&path);
    write_new(&path, b"xxxxxxxxxx").unwrap();
    assert_eq!(read(dir.path(), uid), Err(()));
    // The limit is 8192 bytes with the line break: the line that is that long is read, and one byte more is not.
    for (total, taken) in [(8192, true), (8193, false)] {
        let mut line = bytes.clone();
        line.pop();
        line.resize(total - 1, b' ');
        line.push(b'\n');
        let _ = fs::remove_file(&path);
        write_new(&path, &line).unwrap();
        assert_eq!(read(dir.path(), uid).is_ok(), taken, "{total}");
    }
    // The directory is the user's and private too.
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(read(dir.path(), uid), Err(()));
}
