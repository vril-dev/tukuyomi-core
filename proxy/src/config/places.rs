//! The directories and the control socket of the configuration against each other: the rules store `dir`,
//! `records.dir`, `admin.store.dir` and the directory of `admin.control` (those that are there) are all different and
//! none is inside another, and `admin.control` itself is inside none of the first three. Else one part could replace
//! what another keeps: the rotation of the record files renames over a socket that has the name of a record file in
//! the same directory, for one. A path is inside another when it has the other as a prefix component by component, so
//! `/var/ab` is not inside `/var/a`. The paths are absolute and clean already. `managed.dir`, when it is there, is
//! checked after them against every one of them in the same way, with a sentence of its own.
//!
//! Then `challenge_dir` of `acme`, when it is there, is checked in the same way against every one of those places,
//! `managed.dir` included, with or without `managed`: the command `acme renew` renames files named by the tokens of the
//! CA into it and removes them at the end, and a token can have the name of a file of another place (`current`, for
//! one); and a listener answers a challenge with a file of that directory, which must not be a key that another place
//! keeps. Last, with `managed`, no other path of `acme` (`account_key_file`, `ca_file`) and no file of the certificate
//! of `admin.route` is inside `managed.dir`: the command never writes over a name of the managed store, and the way to
//! the admin process, which the main file keeps (see `admin`), never rests on a file of the store, which is the part
//! to be changed from the admin screens.
//!
//! The directory of `reputation_store`, when it is there, is checked last, with or without `managed`, against every
//! one of the places above (the `managed.dir` and the `challenge_dir` of `acme` included) and against `tmp_root` of the
//! kernel, in the same way: the list and the record of its choice are kept there and nothing else may write there.
//!
//! The directory of the socket of `records.search`, when it is there, is a place of its own, checked first against the
//! rules store, the records dir, the admin store and the directory of admin control and against `tmp_root` of the
//! kernel, and then a place that the checks below keep out of as well.
//!
//! The directory and the files of `notifications` are checked against all of these as well, and against the directory
//! of `reputation_store`, whether the file has `managed` or not (see `delivery`). So are the files of the `feed` of
//! `reputation_store`, with or without `notifications`: the command that fetches the list reads them, and it writes in
//! the directory of `reputation_store`.
//!
//! The directory of `capture`, when it is there, is checked after all of these in the same way, against every one of
//! them (the directory of `reputation_store` and `tmp_root` of the kernel included), with a sentence of its own: the
//! proxy writes the copies of the requests there and nothing else may write there. The directory of `notifications`
//! and its files are checked against it as against the others (see `delivery`).
//!
//! The sockets of the units that the admin process asks (`admin.acme_socket` and `admin.reputation_socket`, see `admin`)
//! are checked with the senders (below), whenever the file has one: neither is the control socket, they are two
//! different files, and neither is inside a working directory of the file or is a file that is kept (a certificate, a
//! key, an account, a connection string, a database, or the authorities that a part checks a server against): the
//! socket is made by systemd, and a directory that another part writes in must not have one.
//!
//! The `managed` object itself, `{"dir"}`, is read here too: its directory is written as the rules store `dir` is.

use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use super::acme::certificates;
use super::{
    AcmeConfig, AdminConfig, AdminRoute, AdminStoreConfig, Capture, ConfigError, ForwardSettings,
    GeoConfig, KernelSettings, ListenerConfig, MAX_STORE_DIR, Notifications, Records,
    ReputationStore, clean_abs, ensure,
};
use crate::forward::tls::Authorities;

/// Where the managed store is, as the file names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManagedConfig {
    pub dir: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawManaged {
    dir: String,
}

/// The `managed` object: the directory as the rules store `dir` is written.
pub(super) fn managed_dir(raw: RawManaged) -> Result<ManagedConfig, ConfigError> {
    let dir = PathBuf::from(raw.dir);
    ensure(clean_abs(&dir), "managed dir is not an absolute clean path")?;
    ensure(
        dir.as_os_str().as_bytes().len() <= MAX_STORE_DIR,
        "managed dir is over 3840 bytes",
    )?;
    Ok(ManagedConfig { dir })
}

/// Whether `a` and `b` are the same path or one is inside the other.
fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

/// Checks the places against each other. `rules` is the rules store `dir`, and `route` the way to the admin process.
// One argument for each object of the file whose places are looked at; a struct of them would only repeat their names.
#[allow(clippy::too_many_arguments)]
pub(super) fn separate(
    rules: &Path,
    records: Option<&Records>,
    capture: Option<&Capture>,
    admin: Option<&AdminConfig>,
    managed: Option<&ManagedConfig>,
    acme: Option<&AcmeConfig>,
    route: Option<&AdminRoute>,
    reputation: Option<&ReputationStore>,
    kernel: &KernelSettings,
) -> Result<(), ConfigError> {
    let mut places = vec![rules];
    places.extend(records.map(|records| records.dir.as_path()));
    if let Some(admin) = admin {
        let AdminStoreConfig::File { dir } = &admin.store;
        places.push(dir);
        ensure(
            !places.iter().any(|place| admin.control.starts_with(place)),
            "admin control is inside the rules store dir, the records dir or the admin store dir",
        )?;
        // A path with a file name has a directory; the root is the fallback that overlaps with every place.
        places.push(admin.control.parent().unwrap_or(Path::new("/")));
    }
    ensure(
        places
            .iter()
            .enumerate()
            .all(|(i, a)| places[i + 1..].iter().all(|b| !overlap(a, b))),
        "the rules store dir, the records dir, the admin store dir and the directory of admin control are the same or inside one another",
    )?;
    // The socket of the search of the records is in a directory of its own, which the search process makes its own
    // and hides from the other units; the work directory of the inspector processes is another place that it keeps out of.
    if let Some(search) = records.and_then(|records| records.search.as_ref()) {
        let dir = search.socket.parent().unwrap_or(Path::new("/"));
        ensure(
            places
                .iter()
                .chain([&kernel.0.tmp_root.as_path()])
                .all(|place| !overlap(dir, place)),
            "the directory of records search socket overlaps another working directory",
        )?;
        places.push(dir);
    }
    if let Some(managed) = managed {
        ensure(
            places.iter().all(|place| !overlap(&managed.dir, place)),
            "the managed dir is the same as, inside or around the rules store dir, the records dir, the admin store dir, the directory of admin control or the directory of records search socket",
        )?;
        places.push(&managed.dir);
    }
    if let Some(acme) = acme {
        ensure(
            places
                .iter()
                .all(|place| !overlap(&acme.challenge_dir, place)),
            "acme challenge_dir is the same as, inside or around the rules store dir, the records dir, the admin store dir, the directory of admin control or the managed dir",
        )?;
        places.push(&acme.challenge_dir);
    }
    if let Some(managed) = managed {
        let commands = acme.map(|acme| [&acme.account_key_file, &acme.ca_file]);
        let route = route.map(|route| [&route.certificate.cert_file, &route.certificate.key_file]);
        ensure(
            commands
                .into_iter()
                .chain(route)
                .flatten()
                .all(|file| !file.starts_with(&managed.dir)),
            "the acme account_key_file or ca_file, or a cert or key file of admin route, is inside the managed dir",
        )?;
    }
    if let Some(reputation) = reputation {
        places.push(&kernel.0.tmp_root);
        ensure(
            places.iter().all(|place| !overlap(&reputation.dir, place)),
            "the reputation_store dir overlaps another working directory",
        )?;
    }
    if let Some(capture) = capture {
        // The directory of `reputation_store` is a place of the file as well, and so is `tmp_root` of the kernel.
        places.extend(reputation.map(|reputation| reputation.dir.as_path()));
        places.push(&kernel.0.tmp_root);
        ensure(
            places.iter().all(|place| !overlap(&capture.dir, place)),
            "the capture dir overlaps another working directory",
        )?;
    }
    Ok(())
}

/// What the places of `notifications` and of the `feed` of `reputation_store` are checked against: the places of the
/// file, each of which is a part of the configuration that is checked already.
pub(super) struct Others<'a> {
    pub rules: &'a Path,
    pub kernel: &'a KernelSettings,
    pub records: Option<&'a Records>,
    pub capture: Option<&'a Capture>,
    pub admin: Option<&'a AdminConfig>,
    pub managed: Option<&'a ManagedConfig>,
    pub acme: Option<&'a AcmeConfig>,
    pub route: Option<&'a AdminRoute>,
    pub geo: Option<&'a GeoConfig>,
    pub listeners: &'a [ListenerConfig],
    /// The groups of a file without `managed`.
    pub forward: Option<&'a ForwardSettings>,
    pub reputation: Option<&'a ReputationStore>,
}

/// What the files of the senders are checked against, found once from `Others`.
struct Held<'a> {
    /// The working directories of the file, the directory of `reputation_store` among them.
    dirs: Vec<&'a Path>,
    /// The files that other parts of the configuration read: secrets, certificates, keys, a database.
    kept: Vec<&'a Path>,
    /// The authorities that a part checks a server against.
    authorities: Vec<&'a Path>,
    /// The directory of the CRS of the admin process.
    crs: Option<&'a Path>,
}

fn held<'a>(others: &Others<'a>) -> Held<'a> {
    let mut dirs: Vec<&Path> = vec![others.rules, &others.kernel.0.tmp_root];
    dirs.extend(others.records.map(|records| records.dir.as_path()));
    dirs.extend(
        others
            .records
            .and_then(|records| records.search.as_ref())
            .and_then(|search| search.socket.parent()),
    );
    dirs.extend(others.capture.map(|capture| capture.dir.as_path()));
    if let Some(admin) = others.admin {
        let AdminStoreConfig::File { dir } = &admin.store;
        dirs.push(dir);
        dirs.push(admin.control.parent().unwrap_or(Path::new("/")));
    }
    dirs.extend(others.managed.map(|managed| managed.dir.as_path()));
    dirs.extend(others.acme.map(|acme| acme.challenge_dir.as_path()));
    dirs.extend(others.reputation.map(|reputation| reputation.dir.as_path()));
    // The files that other parts of the configuration read: secrets, certificates, keys, a database; and, apart, the
    // authorities that a part checks a server against.
    let mut kept: Vec<&Path> = Vec::new();
    let mut authorities: Vec<&Path> = Vec::new();
    kept.extend(
        others
            .records
            .and_then(|records| records.ship.as_ref())
            .map(|ship| ship.dsn_file.as_path()),
    );
    kept.extend(
        others
            .records
            .and_then(|records| records.search.as_ref())
            .map(|search| search.dsn_file.as_path()),
    );
    kept.extend(others.geo.map(|geo| geo.country_db.as_path()));
    if let Some(acme) = others.acme {
        kept.push(&acme.account_key_file);
        authorities.push(&acme.ca_file);
    }
    for certificate in certificates(others.listeners, others.route) {
        kept.push(&certificate.cert_file);
        kept.push(&certificate.key_file);
    }
    if let Some(forward) = others.forward {
        for settings in forward.groups.iter().filter_map(|group| group.tls.as_ref()) {
            if let Authorities::File(file) = &settings.authorities {
                authorities.push(file);
            }
        }
    }
    Held {
        dirs,
        kept,
        authorities,
        crs: others.admin.and_then(|admin| admin.crs_dir.as_deref()),
    }
}

/// The places of the files that the senders read: `notifications` and the `feed` of `reputation_store`, whichever of
/// them the file has. The sentences of `notifications` come first, and are those of a file that has no `feed`.
pub(super) fn delivery(
    notifications: Option<&Notifications>,
    others: &Others<'_>,
) -> Result<(), ConfigError> {
    let held = held(others);
    if let Some(n) = notifications {
        self::notifications(n, &held)?;
    }
    if let Some(reputation) = others.reputation {
        feed(reputation, notifications, &held)?;
    }
    if let Some(admin) = others.admin {
        sockets(admin, &held)?;
    }
    Ok(())
}

/// The sockets of the units that the admin process asks are no working directory's, no kept file, not the control
/// socket, and not one file.
fn sockets(admin: &AdminConfig, held: &Held<'_>) -> Result<(), ConfigError> {
    let files: Vec<&Path> = [&admin.acme_socket, &admin.reputation_socket]
        .into_iter()
        .flatten()
        .map(PathBuf::as_path)
        .collect();
    ensure(
        files
            .iter()
            .enumerate()
            .all(|(i, file)| *file != admin.control.as_path() && !files[i + 1..].contains(file)),
        "an admin socket is the control socket or is used twice",
    )?;
    ensure(
        files.iter().all(|file| {
            !held.dirs.iter().any(|place| file.starts_with(place))
                && !held
                    .kept
                    .iter()
                    .chain(&held.authorities)
                    .any(|kept| kept == file)
        }),
        "an admin socket is inside a working directory or is a file that another part keeps",
    )
}

/// The directory of `notifications` is none of the working directories of the file (the directory of `reputation_store`
/// among them) and not inside or around one, and
/// no file of `notifications` (the file of the URL, the file of the key and the authorities) is inside a working
/// directory or in the directory of `notifications`; the file of the URL and the file of the key are not any other
/// file of the configuration, and the authorities are no file of a certificate, a key, an account, a connection string
/// or a database, but may be authorities that another part of the configuration reads too. And no file of the
/// configuration that is a secret, a certificate or the like is inside the directory of `notifications`.
fn notifications(n: &Notifications, held: &Held<'_>) -> Result<(), ConfigError> {
    let Held {
        dirs,
        kept,
        authorities,
        crs,
    } = held;
    ensure(
        dirs.iter().all(|place| !overlap(&n.dir, place)),
        "the notifications dir overlaps another working directory",
    )?;
    let url = n.webhook.url_file.as_path();
    let ca = n.webhook.ca_file.as_path();
    let secret = match &n.webhook.format {
        crate::config::Format::SignedJson { secret_file } => Some(secret_file.as_path()),
        crate::config::Format::Slack => None,
    };
    let mut files: Vec<&Path> = vec![url, ca];
    files.extend(secret);
    // The files of the URL and of the key are not in the directory of the CRS either: an import takes the `.data` files
    // of it into a generation, which an operator of the admin process can read.
    ensure(
        [Some(url), secret]
            .into_iter()
            .flatten()
            .all(|file| crs.is_none_or(|crs| !file.starts_with(crs)))
            && files.iter().all(|file| {
                !dirs.iter().any(|place| file.starts_with(place)) && !file.starts_with(&n.dir)
            })
            && kept
                .iter()
                .chain(authorities)
                .all(|file| !file.starts_with(&n.dir)),
        "a notification file is inside a working directory",
    )?;
    let secrets: Vec<&Path> = [Some(url), secret].into_iter().flatten().collect();
    ensure(
        secrets.iter().enumerate().all(|(i, file)| {
            !secrets[i + 1..].contains(file)
                && !kept.contains(file)
                && !authorities.contains(file)
                && *file != ca
        }) && !kept.contains(&ca),
        "a notification secret file is used more than once",
    )
}

/// The files of the `feed` of `reputation_store`, if it has one, are checked as those of `notifications` are. The file
/// of the URL and the file of the authorities are inside no working directory (the directory of `reputation_store`,
/// where the command that fetches the list writes, is one) and not inside the directory of `notifications`, and the
/// file of the URL is not inside the directory of the CRS. No file of the configuration that is a secret, a
/// certificate or the like, or authorities, is inside the directory of `reputation_store`. The file of the URL is no
/// other secret (the URL and the key of `notifications` included), no other file that is kept and none of the
/// authorities (those of `notifications` included); the authorities of the feed are none of those secrets or kept
/// files, but may be authorities that another part of the configuration reads too.
fn feed(
    reputation: &ReputationStore,
    notifications: Option<&Notifications>,
    held: &Held<'_>,
) -> Result<(), ConfigError> {
    let Some(feed) = &reputation.feed else {
        return Ok(());
    };
    let Held {
        dirs,
        kept,
        authorities,
        crs,
    } = held;
    let url = feed.url_file.as_path();
    let ca = feed.ca_file.as_path();
    let notified = notifications.map(|n| n.dir.as_path());
    ensure(
        crs.is_none_or(|crs| !url.starts_with(crs))
            && [url, ca].iter().all(|file| {
                !dirs
                    .iter()
                    .chain(&notified)
                    .any(|place| file.starts_with(place))
            })
            && kept
                .iter()
                .chain(authorities)
                .all(|file| !file.starts_with(&reputation.dir)),
        "a reputation file is inside a working directory",
    )?;
    // The URL and the key of `notifications` are secrets too, and its authorities are authorities.
    let secrets: Vec<&Path> = notifications
        .into_iter()
        .flat_map(|n| {
            let key = match &n.webhook.format {
                crate::config::Format::SignedJson { secret_file } => Some(secret_file.as_path()),
                crate::config::Format::Slack => None,
            };
            [Some(n.webhook.url_file.as_path()), key]
        })
        .flatten()
        .collect();
    let notified_ca = notifications.map(|n| n.webhook.ca_file.as_path());
    ensure(
        url != ca
            && !secrets.contains(&url)
            && !secrets.contains(&ca)
            && !kept.contains(&url)
            && !kept.contains(&ca)
            && !authorities.contains(&url)
            && notified_ca != Some(url),
        "a reputation secret file is used more than once",
    )
}
