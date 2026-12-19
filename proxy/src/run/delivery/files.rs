//! The files that hold a secret: the URL of the webhook and the key that signs what is sent to it.
//!
//! A file is opened without following a link, and what is looked at is the file that was opened: a regular file
//! with one name, owned by the user the process runs as, with exactly the mode 0600, which holds no more than the
//! secret and one line end. A secret is read into a buffer that is wiped when it is dropped, from the first byte on,
//! so a read that fails halfway leaves nothing behind. The files are read when the process starts and when
//! `notify test` runs, and never again: a secret that is changed is a configuration that is changed, and the
//! process is restarted for it.
//!
//! A refusal is `Unusable`, which says nothing of the file but that it cannot be used; the caller says which one.

use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use zeroize::Zeroizing;

use crate::admin::users::password::unhex;
use crate::rules::file_store::open_read;

/// The bytes of a key, which are 32.
const KEY_BYTES: usize = 32;
/// The digits of a key file: two for each byte.
pub(super) const KEY_DIGITS: usize = 2 * KEY_BYTES;

/// A file that cannot be used as a secret file, whatever the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Unusable;

/// The content of the secret file at `path`, which holds from 1 to `most` bytes (not counting one line end, `\n` or
/// `\r\n`, that is taken off the end), and is owned by `uid`.
pub(super) fn read_secret(
    path: &Path,
    uid: u32,
    most: usize,
) -> Result<Zeroizing<Vec<u8>>, Unusable> {
    let file = open_read(path).map_err(|_| Unusable)?;
    read_opened(file, uid, most)
}

fn read_opened(file: File, uid: u32, most: usize) -> Result<Zeroizing<Vec<u8>>, Unusable> {
    let meta = file.metadata().map_err(|_| Unusable)?;
    // The mode is compared whole, the type bits apart: a file that is more open than 0600, or less, is refused.
    let private = meta.mode() & 0o7777 == 0o600;
    // A secret has one name: another name is another way to the same bytes.
    if !meta.is_file() || meta.uid() != uid || !private || meta.nlink() != 1 {
        return Err(Unusable);
    }
    // The content, and room for the two bytes of a line end.
    let least = most.checked_add(2).ok_or(Unusable)?;
    let length = usize::try_from(meta.len()).map_err(|_| Unusable)?;
    if length > least {
        return Err(Unusable);
    }
    // The room is made before the first byte is read and is never outgrown, so no copy of the secret is left in
    // memory that is given back; and a byte more than the length shows that the file grew while it was read. A file
    // that shrank as it was read is not found (as with every file that the proxy reads), so a file is changed by a
    // rename and never in place.
    let mut bytes = Zeroizing::new(Vec::with_capacity(length + 1));
    file.take(u64::try_from(length).map_err(|_| Unusable)? + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Unusable)?;
    if bytes.len() != length {
        return Err(Unusable);
    }
    let end = if bytes.ends_with(b"\r\n") {
        2
    } else {
        usize::from(bytes.ends_with(b"\n"))
    };
    bytes.truncate(length - end);
    if bytes.is_empty() || bytes.len() > most {
        return Err(Unusable);
    }
    Ok(bytes)
}

/// The key that the digits of a key file give: exactly 64 lowercase hexadecimal digits.
pub(super) fn key_of(digits: &[u8]) -> Result<Zeroizing<[u8; KEY_BYTES]>, Unusable> {
    if digits.len() != KEY_DIGITS {
        return Err(Unusable);
    }
    let text = std::str::from_utf8(digits).map_err(|_| Unusable)?;
    unhex::<KEY_BYTES>(text).map(Zeroizing::new).ok_or(Unusable)
}

#[cfg(test)]
mod tests;
