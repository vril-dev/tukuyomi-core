//! The socket of the search process: the place of it, its making and its removal, as the control socket of the proxy
//! does (`run::control` of the proxy library, which is private to it).
//!
//! The directory of the socket must be a real directory of this user without group or other bits, which keeps others
//! away from the socket also in the moment between its making and the setting of its mode to 0600. A file at the path
//! is removed only if it is a socket of this user that nobody listens at (what a process that was killed leaves: a
//! connection to it is refused); a socket that takes a connection has a process behind it, and that ends the start, as
//! anything else does. The file is removed when the socket is dropped, but only if it is still the one that was made.
//! Nothing but the mode of the file tells clients apart: every process of this user can use it.

use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdStream;
use std::path::{Path, PathBuf};

use tokio::net::UnixListener;

use super::host;

/// The file of the socket, which is removed when this is dropped, if it is still the file that was made (the same
/// device and inode).
struct Guard {
    path: PathBuf,
    id: (u64, u64),
}

impl Drop for Guard {
    fn drop(&mut self) {
        let ours = fs::symlink_metadata(&self.path)
            .is_ok_and(|meta| (meta.dev(), meta.ino()) == self.id && meta.file_type().is_socket());
        if ours {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// The socket, bound.
pub(super) struct Bound {
    pub(super) listener: UnixListener,
    _guard: Guard,
}

/// Looks at the directory, replaces an old socket of this user that nobody listens at, binds the socket and sets its
/// mode to 0600. The runtime has to be entered. A refusal is a sentence.
pub(super) fn bind(path: &Path) -> Result<Bound, &'static str> {
    let uid = host::fs_uid()?;
    let parent = path.parent().ok_or("the path has no directory")?;
    host::private_dir(parent, uid)?;
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() && meta.uid() == uid => {
            match StdStream::connect(path) {
                // A process listens: the file is not taken away from it.
                Ok(_) => return Err("the search socket is in use by another process"),
                Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                    fs::remove_file(path).map_err(|_| "the old socket cannot be removed")?;
                }
                // Anything else: the file stays, and the bind below refuses.
                Err(_) => {}
            }
        }
        Ok(_) => return Err("something other than a socket of this user is at the path"),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(_) => return Err("the path cannot be looked at"),
    }
    let listener = UnixListener::bind(path).map_err(|_| "the socket cannot be bound")?;
    // The directory is closed to others, so nobody else can connect before the mode is set.
    let made = fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .and_then(|()| fs::symlink_metadata(path));
    match made {
        Ok(meta) => Ok(Bound {
            listener,
            _guard: Guard {
                path: path.to_path_buf(),
                id: (meta.dev(), meta.ino()),
            },
        }),
        Err(_) => {
            let _ = fs::remove_file(path);
            Err("the mode of the socket cannot be set")
        }
    }
}

#[cfg(test)]
mod tests;
