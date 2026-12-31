//! The rules store in a directory of the file system.
//!
//! The directory holds one directory per generation, `generations/<64 lowercase hex digits>/`, which is never
//! changed after it was made, and for each engine the file `current.<engine>`, which names the generation chosen for
//! the engine: its 64 digits and a newline (see `current`). `staging/<32 lowercase hex digits>/` is a bundle between
//! `stage` and `commit` or `discard`, and `lock` is the file that a command holds with `File::try_lock` from `stage`
//! (or `activate` or `remove`) to its end, so that only one command changes the store at a time. A choice is made by
//! writing `current.<engine>.new`, syncing it and renaming it over `current.<engine>`, and then syncing the
//! directory; a generation becomes visible by one rename from `staging/` after its files and directories were synced.
//!
//! `using/<64 lowercase hex digits>` is an empty file for a generation that a proxy uses or a command removes. A
//! running proxy holds a shared lock on it (`File::try_lock_shared`) for as long as it uses the generation, and
//! `remove` takes the exclusive lock without waiting, so it never removes a generation that a proxy holds. A proxy
//! asks `generation_dir` after it took the lock: a removal that has finished is found there, and one that is
//! going on holds the exclusive lock. `read` takes no lock on `using/`, which would make the file for a generation that
//! has none: a generation that is removed while it is read makes the read fail, and what is read is the file that the
//! manifest names, with its size and digest, or nothing.
//!
//! Only the store directory itself is examined (a real directory, owned by this process's user, no group or other
//! bits): a user who cannot write there cannot make or replace a name inside it. What is read is opened without
//! following a link and without waiting for a writer. A command that stopped halfway leaves at most a bundle in
//! `staging/`, which the next `stage` removes, or a `current.<engine>.new`, which only the next choice of a
//! generation for the same engine (`activate`) removes; nothing reads it.

use std::collections::BTreeSet;
use std::fs::{self, DirBuilder, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::ops::Deref;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use tukuyomi_kernel::Engine;

use crate::config;
use crate::rules::bundle::{
    Bundle, BundlePath, Entry, Fingerprint, MANIFEST_NAME, MAX_MANIFEST_BYTES, Manifest, Mode,
    sha256,
};
use crate::rules::routes::Routes;
use crate::rules::store::{
    Committed, ENGINES, Generation, Hold, NOT_EXPECTED, RuleStore, Staged, StoreError,
};
use crate::run::host;

mod current;

/// `O_NOFOLLOW` of Linux, which std has no name for. x86_64: the UAPI header `asm-generic/fcntl.h` (and Go's
/// `syscall/zerrors_linux_amd64.go`). aarch64: Go's `syscall/zerrors_linux_arm64.go`, where the value differs.
#[cfg(target_arch = "x86_64")]
pub(crate) const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(target_arch = "aarch64")]
pub(crate) const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
compile_error!("O_NOFOLLOW is only known for x86_64 and aarch64 Linux");
/// `O_NONBLOCK` of Linux, the same on x86_64 and aarch64 (the same sources as for `O_NOFOLLOW`).
pub(crate) const O_NONBLOCK: i32 = 0o4_000;
/// `O_NOCTTY` of Linux, the same on x86_64 and aarch64 (the same sources as for `O_NOFOLLOW`).
pub(crate) const O_NOCTTY: i32 = 0o400;

/// The size of `current`: 64 hexadecimal digits and a newline.
const CURRENT_LEN: u64 = 65;
/// The length of the name of a bundle in `staging/`.
const STAGE_NAME_LEN: usize = 32;
const GENERATIONS: &str = "generations";
const STAGING: &str = "staging";
const TRIES: &str = "tries";
const CURRENT: &str = "current";
const LOCK: &str = "lock";
const USING: &str = "using";

/// A bundle between `stage` and `commit` or `discard`. The lock is held until this is dropped.
struct Import {
    _lock: LockedFile,
    dir: PathBuf,
    fingerprint: Fingerprint,
}

/// A rules store in a directory of the file system.
pub struct FileStore {
    dir: PathBuf,
    import: Option<Import>,
}

impl FileStore {
    /// Opens the store in `dir`, which must be an absolute clean path: this is a public entry, so the form is
    /// checked here too, before anything is looked at. Then only `dir` is examined, by `lstat`: it must be a real
    /// directory (not a link) without group or other permission bits and owned by the user that the file system
    /// sees for this process.
    pub fn open(dir: &Path) -> Result<FileStore, StoreError> {
        if !config::clean_abs(dir) {
            return Err(StoreError(
                "the rules store directory is not an absolute clean path",
            ));
        }
        let uid = host::fs_uid().map_err(StoreError)?;
        FileStore::open_as(dir, uid)
    }

    /// `open` for a directory that must be owned by `uid`, once the form of `dir` is known to be right. The tests
    /// give a user id other than the owner's: a directory of another owner cannot be made without privilege.
    fn open_as(dir: &Path, uid: u32) -> Result<FileStore, StoreError> {
        let meta = fs::symlink_metadata(dir)
            .map_err(|_| StoreError("the rules store directory cannot be read"))?;
        if !meta.file_type().is_dir() {
            return Err(StoreError(
                "the rules store directory is not a real directory",
            ));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(StoreError(
                "the rules store directory has group or other permission bits",
            ));
        }
        if meta.uid() != uid {
            return Err(StoreError(
                "the rules store directory is not owned by this user",
            ));
        }
        Ok(FileStore {
            dir: dir.to_path_buf(),
            import: None,
        })
    }

    /// Takes the lock without waiting; the file is made when it is not there. It is opened like every file that is
    /// read, so a link or a FIFO in its place is refused.
    fn lock(&self) -> Result<LockedFile, StoreError> {
        let file = open_lock_file(
            &self.dir.join(LOCK),
            StoreError("the lock of the rules store cannot be opened"),
            StoreError("the lock of the rules store is not a regular file"),
        )?;
        match LockedFile::try_lock(file) {
            Ok(locked) => Ok(locked),
            Err(TryLockError::WouldBlock) => {
                Err(StoreError("the rules store is in use by another command"))
            }
            Err(TryLockError::Error(_)) => {
                Err(StoreError("the lock of the rules store cannot be taken"))
            }
        }
    }

    /// The file that marks a generation as used, `using/<digits>`; it and `using/` are made when they are not there.
    fn using_file(&self, generation: Fingerprint) -> Result<File, StoreError> {
        let using = self.ensure_dir(USING)?;
        open_lock_file(
            &using.join(generation.hex()),
            StoreError("the usage lock of the generation cannot be opened"),
            StoreError("the usage lock of the generation is not a regular file"),
        )
    }

    /// `<dir>/<name>`, made (0700) when it is not there; whatever else is there is refused.
    fn ensure_dir(&self, name: &str) -> Result<PathBuf, StoreError> {
        let path = self.dir.join(name);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_dir() => Ok(path),
            Ok(_) => Err(StoreError(
                "a directory of the rules store is not a real directory",
            )),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                DirBuilder::new()
                    .mode(0o700)
                    .create(&path)
                    .and_then(|()| sync_dir(&self.dir))
                    .map_err(|_| StoreError("a directory of the rules store cannot be made"))?;
                Ok(path)
            }
            Err(_) => Err(StoreError(
                "a directory of the rules store cannot be looked at",
            )),
        }
    }

    /// Puts the staged bundle at its name in `generations/`, and reports what was there.
    fn place(&self, import: &Import) -> Result<Committed, StoreError> {
        const CANNOT: StoreError = StoreError("the generation cannot be made");
        let generations = self.dir.join(GENERATIONS);
        let target = generations.join(import.fingerprint.hex());
        let found = match fs::symlink_metadata(&target) {
            Ok(_) => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            Err(_) => return Err(CANNOT),
        };
        // A generation that is there is kept when it is sound. A broken one is moved out of the way by one rename
        // (a rename onto a directory that holds files would fail), the new one is moved in, and only then the
        // broken one is removed.
        let mut broken = None;
        if found {
            if self.verify(import.fingerprint).is_ok() {
                return Ok(Committed::Existing);
            }
            let away = self.dir.join(STAGING).join(random_name()?);
            fs::rename(&target, &away).map_err(|_| CANNOT)?;
            broken = Some(away);
        }
        fs::rename(&import.dir, &target).map_err(|_| CANNOT)?;
        sync_dir(&generations).map_err(|_| CANNOT)?;
        Ok(match broken {
            Some(away) => {
                // If it cannot be removed now, it stays in `staging` and the next `stage` removes it.
                let _ = remove_entry(&away);
                Committed::Repaired
            }
            None => Committed::Created,
        })
    }
}

impl RuleStore for FileStore {
    /// See `current`.
    fn current(&self, engine: Engine) -> Result<Option<Fingerprint>, StoreError> {
        self.chosen(engine)
    }

    /// `<dir>/generations/<digits>`, after `lstat` has shown that `generations` and the generation are real
    /// directories. The content of the generation is not looked at.
    fn generation_dir(&self, generation: Fingerprint) -> Result<PathBuf, StoreError> {
        let is_dir = |path: &Path| fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_dir());
        let generations = self.dir.join(GENERATIONS);
        if !is_dir(&generations) {
            return Err(StoreError(
                "the generations directory is not a real directory",
            ));
        }
        let path = generations.join(generation.hex());
        if !is_dir(&path) {
            return Err(StoreError("the generation is not a real directory"));
        }
        Ok(path)
    }

    /// The order: the lock, the directories of the store (the first `stage` of an empty store makes them), the
    /// removal of the bundles an earlier command left, then the bundle under a name that is chosen at random. A
    /// bundle that was written in part is removed again.
    fn stage(&mut self, bundle: &Bundle) -> Result<Staged, StoreError> {
        if self.import.is_some() {
            return Err(StoreError("a bundle is staged already"));
        }
        let lock = self.lock()?;
        self.ensure_dir(GENERATIONS)?;
        let staging = self.ensure_dir(STAGING)?;
        clear_staging(&staging)?;
        let dir = staging.join(random_name()?);
        if write_stage(&dir, bundle).is_err() {
            // The bundle may be in part there; whatever stays is removed by the next `stage`.
            let _ = remove_entry(&dir);
            return Err(StoreError(
                "the bundle cannot be written to the rules store",
            ));
        }
        let fingerprint = bundle.fingerprint();
        self.import = Some(Import {
            _lock: lock,
            dir: dir.clone(),
            fingerprint,
        });
        Ok(Staged { fingerprint, dir })
    }

    /// The order: the directory `tries/` (the first call makes it), the removal of the bundles an earlier process left
    /// in it, then the bundle under a name that is chosen at random. Neither the files nor the directories are synced.
    fn scratch(&self, bundle: &Bundle) -> Result<Staged, StoreError> {
        let tries = self.ensure_dir(TRIES)?;
        clear_staging(&tries)?;
        let dir = tries.join(random_name()?);
        if write_bundle(&dir, bundle, false).is_err() {
            let _ = remove_entry(&dir);
            return Err(StoreError(
                "the bundle cannot be written to the rules store",
            ));
        }
        Ok(Staged {
            fingerprint: bundle.fingerprint(),
            dir,
        })
    }

    fn scratch_remove(&self, staged: &Staged) -> Result<(), StoreError> {
        // Only a directory that `scratch` made: below `tries/`, in the form of its names.
        let tries = self.dir.join(TRIES);
        let ours = staged.dir.parent() == Some(tries.as_path())
            && staged.dir.file_name().is_some_and(is_stage_name);
        if !ours {
            return Err(StoreError("the bundle is not one of the tries"));
        }
        remove_entry(&staged.dir).map_err(|_| StoreError("the bundle cannot be removed"))
    }

    fn commit(&mut self) -> Result<Committed, StoreError> {
        let Some(import) = self.import.take() else {
            return Err(StoreError("no bundle is staged"));
        };
        let committed = self.place(&import);
        // What is left of the staged bundle goes; if it was moved to its name there is nothing at this path.
        let _ = remove_entry(&import.dir);
        committed
    }

    fn discard(&mut self) -> Result<(), StoreError> {
        match self.import.take() {
            Some(import) => remove_entry(&import.dir)
                .map_err(|_| StoreError("the staged bundle cannot be removed")),
            None => Ok(()),
        }
    }

    fn activate(&mut self, generation: Fingerprint) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        self.choose(generation)
    }

    /// The order: the lock, the engine of the generation, the generation chosen for it (a record that cannot be read
    /// is a refusal, as for `remove`), then the choice as `activate` makes it.
    fn activate_if_current(
        &mut self,
        expect: Option<Fingerprint>,
        generation: Fingerprint,
    ) -> Result<(), StoreError> {
        let _lock = self.lock()?;
        let engine = self.engine(generation)?;
        if self.chosen(engine)? != expect {
            return Err(NOT_EXPECTED);
        }
        self.choose(generation)
    }

    fn deactivate(&mut self, engine: Engine) -> Result<Option<Fingerprint>, StoreError> {
        let _lock = self.lock()?;
        self.leave(engine)
    }

    fn list(&self) -> Result<Vec<Generation>, StoreError> {
        const CANNOT: StoreError = StoreError("the generations cannot be listed");
        let generations = self.dir.join(GENERATIONS);
        match fs::symlink_metadata(&generations) {
            Ok(meta) if meta.file_type().is_dir() => {}
            Ok(_) => {
                return Err(StoreError(
                    "the generations directory is not a real directory",
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(_) => return Err(CANNOT),
        }
        let mut found = Vec::new();
        for entry in fs::read_dir(&generations).map_err(|_| CANNOT)? {
            let entry = entry.map_err(|_| CANNOT)?;
            // Only a real directory under the name of a fingerprint is a generation.
            let Some(fingerprint) = Fingerprint::from_hex(entry.file_name().as_bytes()) else {
                continue;
            };
            let meta = entry.metadata().map_err(|_| CANNOT)?;
            if meta.file_type().is_dir() {
                found.push(Generation {
                    fingerprint,
                    made: meta.mtime(),
                });
            }
        }
        found.sort_by_key(|g| (g.made, g.fingerprint));
        Ok(found)
    }

    fn verify(&self, generation: Fingerprint) -> Result<(), StoreError> {
        let dir = self.generation_dir(generation)?;
        let manifest = read_manifest(&dir, generation)?;
        for entry in manifest.files() {
            read_entry(&dir, entry)?;
        }
        Ok(())
    }

    fn manifest(&self, generation: Fingerprint) -> Result<Manifest, StoreError> {
        read_manifest(&self.generation_dir(generation)?, generation)
    }

    fn read(&self, generation: Fingerprint, path: &BundlePath) -> Result<Vec<u8>, StoreError> {
        let dir = self.generation_dir(generation)?;
        let manifest = read_manifest(&dir, generation)?;
        // The files of a manifest are in the order of their paths.
        match manifest
            .files()
            .binary_search_by(|entry| entry.path.cmp(path))
        {
            Ok(at) => read_entry(&dir, &manifest.files()[at]),
            Err(_) => Err(StoreError(
                "the manifest of the generation lists no such file",
            )),
        }
    }

    fn engine(&self, generation: Fingerprint) -> Result<Engine, StoreError> {
        let dir = self.generation_dir(generation)?;
        Ok(read_manifest(&dir, generation)?.engine())
    }

    fn mode(&self, generation: Fingerprint) -> Result<Mode, StoreError> {
        let dir = self.generation_dir(generation)?;
        Ok(read_manifest(&dir, generation)?.mode())
    }

    fn routes(&self, generation: Fingerprint) -> Result<Routes, StoreError> {
        let dir = self.generation_dir(generation)?;
        Ok(read_manifest(&dir, generation)?.routes().clone())
    }

    fn hold(&self, generation: Fingerprint) -> Result<Hold, StoreError> {
        let file = self.using_file(generation)?;
        match LockedFile::try_lock_shared(file) {
            Ok(locked) => Ok(Hold::new(locked)),
            Err(TryLockError::WouldBlock) => Err(StoreError("the generation is being removed")),
            Err(TryLockError::Error(_)) => Err(StoreError(
                "the usage lock of the generation cannot be taken",
            )),
        }
    }

    /// The order: the lock of the store, the generations chosen for the engines (a record that cannot be read leaves
    /// them unknown, and then nothing is removed), the generation, the exclusive lock on its `using` file, then one
    /// rename out of `generations` that is made durable before the files go, as `place` does for a broken generation.
    fn remove(&mut self, generation: Fingerprint) -> Result<(), StoreError> {
        const CANNOT: StoreError = StoreError("the generation cannot be removed");
        let _lock = self.lock()?;
        for engine in ENGINES {
            if self.chosen(engine)? == Some(generation) {
                return Err(StoreError("the generation is the current one"));
            }
        }
        let dir = self.generation_dir(generation)?;
        let using = self.using_file(generation)?;
        let _using = match LockedFile::try_lock(using) {
            Ok(locked) => locked,
            Err(TryLockError::WouldBlock) => {
                return Err(StoreError("the generation is used by a running proxy"));
            }
            Err(TryLockError::Error(_)) => {
                return Err(StoreError(
                    "the usage lock of the generation cannot be taken",
                ));
            }
        };
        let away = self.ensure_dir(STAGING)?.join(random_name()?);
        fs::rename(&dir, &away).map_err(|_| CANNOT)?;
        sync_dir(&self.dir.join(GENERATIONS)).map_err(|_| CANNOT)?;
        // If it cannot be removed now, it stays in `staging` and the next `stage` removes it. The `using` file goes
        // while its lock is still held.
        let _ = remove_entry(&away);
        let _ = fs::remove_file(self.dir.join(USING).join(generation.hex()));
        Ok(())
    }
}

/// The manifest of the generation `generation` in `dir`: read as every file is read and at most 64 KiB, the very
/// bytes that the name of the generation says, and in the form of a manifest.
fn read_manifest(dir: &Path, generation: Fingerprint) -> Result<Manifest, StoreError> {
    let bytes = read_regular(&dir.join(MANIFEST_NAME), MAX_MANIFEST_BYTES, None)
        .map_err(|_| StoreError("the manifest of the generation cannot be read"))?;
    if Fingerprint::of(&bytes) != generation {
        return Err(StoreError(
            "the manifest of the generation does not match its name",
        ));
    }
    Manifest::parse(&bytes).map_err(|e| StoreError(e.0))
}

/// The content of the file that `entry` lists, in the generation directory `dir`: read like every file that is read,
/// and as long as the manifest says and with its digest.
fn read_entry(dir: &Path, entry: &Entry) -> Result<Vec<u8>, StoreError> {
    let data = read_regular(&dir.join(entry.path.as_str()), entry.size, None)
        .map_err(|_| StoreError("a file of the generation cannot be read"))?;
    if u64::try_from(data.len()).ok() != Some(entry.size) || sha256(&data) != entry.sha256 {
        return Err(StoreError(
            "a file of the generation differs from its manifest",
        ));
    }
    Ok(data)
}

/// Opens the file at `path` that a lock is taken on, and makes it (empty, 0600) when it is not there. It is opened
/// like every file that is read: a link is not followed, a FIFO does not make the open wait, a terminal does not
/// become the controlling terminal, and what is not a regular file is refused. `cannot_open` and `not_regular` are the
/// two sentences of the refusal.
pub(crate) fn open_lock_file(
    path: &Path,
    cannot_open: StoreError,
    not_regular: StoreError,
) -> Result<File, StoreError> {
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_NOCTTY)
        .open(path)
        .map_err(|_| cannot_open)?;
    if !file.metadata().is_ok_and(|meta| meta.is_file()) {
        return Err(not_regular);
    }
    Ok(file)
}

/// A file with a lock taken on it without waiting, exclusive (`try_lock`) or shared (`try_lock_shared`). The lock is
/// released when this is dropped, with `File::unlock` before the file is closed. Closing alone is not enough: the lock
/// belongs to the open file description, which a child process that another thread is starting shares until it runs
/// its program, so the lock would stay held for that moment after the drop, and a command right after it would be
/// refused as if another held the lock.
#[derive(Debug)]
pub struct LockedFile(File);

impl LockedFile {
    /// Takes the exclusive lock on `file` without waiting.
    pub(crate) fn try_lock(file: File) -> Result<LockedFile, TryLockError> {
        file.try_lock()?;
        Ok(LockedFile(file))
    }

    /// Takes a shared lock on `file` without waiting.
    pub(crate) fn try_lock_shared(file: File) -> Result<LockedFile, TryLockError> {
        file.try_lock_shared()?;
        Ok(LockedFile(file))
    }
}

impl Deref for LockedFile {
    type Target = File;

    fn deref(&self) -> &File {
        &self.0
    }
}

impl Drop for LockedFile {
    fn drop(&mut self) {
        // If this fails, closing the file still releases the lock, once no child process shares it any more.
        let _ = self.0.unlock();
    }
}

/// Whether `name` is the name of a bundle in `staging/` or `tries/`: 32 lowercase hexadecimal digits.
fn is_stage_name(name: &std::ffi::OsStr) -> bool {
    let name = name.as_bytes();
    name.len() == STAGE_NAME_LEN && name.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Removes the bundles an earlier command left: the entries of `staging` (or `tries`) whose name is 32 lowercase
/// hexadecimal digits and that are real directories (`remove_dir_all` does not follow links either). Other entries
/// are left.
fn clear_staging(staging: &Path) -> Result<(), StoreError> {
    const CANNOT: StoreError =
        StoreError("the staged bundles of the rules store cannot be cleared");
    for entry in fs::read_dir(staging).map_err(|_| CANNOT)? {
        let entry = entry.map_err(|_| CANNOT)?;
        if is_stage_name(&entry.file_name()) && entry.file_type().is_ok_and(|kind| kind.is_dir()) {
            fs::remove_dir_all(entry.path()).map_err(|_| CANNOT)?;
        }
    }
    Ok(())
}

/// 16 bytes from `/dev/urandom` as 32 lowercase hexadecimal digits: a name in `staging`.
fn random_name() -> Result<String, StoreError> {
    let mut bytes = [0u8; STAGE_NAME_LEN / 2];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|_| StoreError("no random number is available"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

/// Writes the bundle below `dir` and makes it durable: `write_bundle`.
fn write_stage(dir: &Path, bundle: &Bundle) -> io::Result<()> {
    write_bundle(dir, bundle, true)
}

/// Writes the bundle below `dir`, which must not be there: every directory 0700 and every file 0600, and with
/// `durable` the files and the manifest synced, then the directories.
fn write_bundle(dir: &Path, bundle: &Bundle, durable: bool) -> io::Result<()> {
    DirBuilder::new().mode(0o700).create(dir)?;
    let mut made = BTreeSet::new();
    for (path, data) in bundle.files() {
        // The shortest first, so that the parent is there.
        for parent in path.parents() {
            if made.insert(parent.to_owned()) {
                DirBuilder::new().mode(0o700).create(dir.join(parent))?;
            }
        }
        write_file(&dir.join(path.as_str()), data, durable)?;
    }
    write_file(&dir.join(MANIFEST_NAME), bundle.manifest(), durable)?;
    if !durable {
        return Ok(());
    }
    for parent in &made {
        sync_dir(&dir.join(parent))?;
    }
    sync_dir(dir)
}

/// A new file of mode 0600 with `data`, synced. It fails if the name is taken, also by a link.
pub(crate) fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(data)?;
    file.sync_all()
}

/// `write_new` without the sync, for what is not kept: a bundle of a try.
fn write_unsynced(path: &Path, data: &[u8]) -> io::Result<()> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?
        .write_all(data)
}

/// A new file of `write_new` or, when it is not `durable`, of `write_unsynced`.
fn write_file(path: &Path, data: &[u8], durable: bool) -> io::Result<()> {
    if durable {
        write_new(path, data)
    } else {
        write_unsynced(path, data)
    }
}

/// Makes the entries of a directory durable.
pub(crate) fn sync_dir(path: &Path) -> io::Result<()> {
    File::open(path)?.sync_all()
}

/// Removes what is at `path` without following a link: a directory with all it holds, anything else as one name.
fn remove_entry(path: &Path) -> io::Result<()> {
    if fs::symlink_metadata(path)?.file_type().is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    }
}

/// The content of the regular file at `path`, which must not be a link and must be at most `limit` bytes: `open_read`
/// and then `read_opened`. When `same_as` is the device and inode that an earlier `lstat` of the path gave, the file
/// that was opened must be that one. The kind of fault is `InvalidData` for a file that is not regular, is another one
/// than `same_as`, is over the limit or changed its size while it was read; the faults of the file system keep their
/// own kind (`NotFound` for an absent file).
pub(crate) fn read_regular(
    path: &Path,
    limit: u64,
    same_as: Option<(u64, u64)>,
) -> io::Result<Vec<u8>> {
    read_opened(&open_read(path)?, limit, same_as)
}

/// Opens the file at `path` to be read, without following a link: what `read_regular` reads, for a caller that does
/// something with the file (takes a lock on it) before it reads it with `read_opened`. Nothing is made.
pub(crate) fn open_read(path: &Path) -> io::Result<File> {
    // O_NONBLOCK: opening a FIFO must not wait for a writer; the check of the file type in `read_opened` then refuses
    // it. It does not affect reads of a regular file. O_NOCTTY: a terminal that is opened before that check is never
    // made the controlling terminal of the process. std adds close-on-exec.
    OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK | O_NOCTTY)
        .open(path)
}

/// The content of `file`, which `open_read` opened and nothing has read from yet, as `read_regular` reads it: a regular
/// file (the one of `same_as`, if it is given) of at most `limit` bytes, read whole.
pub(crate) fn read_opened(
    file: &File,
    limit: u64,
    same_as: Option<(u64, u64)>,
) -> io::Result<Vec<u8>> {
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a regular file",
        ));
    }
    if same_as.is_some_and(|seen| seen != (meta.dev(), meta.ino())) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not the file that was looked at",
        ));
    }
    if meta.len() > limit {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "too large"));
    }
    let mut bytes = Vec::new();
    file.take(meta.len().saturating_add(1))
        .read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).ok() != Some(meta.len()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "size changed while reading",
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
