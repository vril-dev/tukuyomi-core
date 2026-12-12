//! The refusal of a version that a request sent, and the reading of it item by item: `Objection`, which tells the place
//! in the version that a refusal is about, `sent`, which reads the version a request sends, and `check_sent`, which
//! checks it with the main file. The order of the reading and the rules of the places are in the module documentation
//! of `version`.

use std::time::Duration;

use serde::Deserialize;
use serde::de::{self, DeserializeOwned, IgnoredAny};
use serde_json::Value;

use super::{Checked, RawSite, RawVersion, StoredCertificate, encode, parse, stored_tls};
use crate::config::{
    self, At, GeoConfig, Groups, MainFile, Object, RawAccess, RawHostPolicy, RawRateLimit,
    RawResponse, RawRoute, StoredTls, name_ok,
};
use crate::managed::store::MAX_BYTES;

/// The keys at the top of a version: the four that it has, then the seven that it may leave out.
const KEYS: [&str; 11] = [
    "sites",
    "upstreams",
    "routes",
    "default_upstream",
    "access",
    "rate_limit",
    "host_policies",
    "expose_waf_debug_headers",
    "block_response",
    "upstream_error_response",
    "reputation",
];
const REQUIRED: usize = 4;

/// A refusal of a version that a request sent, and the place that it is about (see the module documentation of
/// `version`): what the admin process answers. The place is a path in the version, or `files` or `files[k]` for the
/// files that the request brings (see `import`); none when the refusal is about the version as a whole or about the
/// main file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Objection {
    pub why: &'static str,
    pub at: Option<String>,
}

impl Objection {
    /// A refusal about no place.
    pub(crate) fn whole(why: &'static str) -> Objection {
        Objection { why, at: None }
    }

    /// A refusal about `at`, in a version whose groups are named `groups`, in order.
    pub(crate) fn of(why: &'static str, at: Option<At>, groups: &[String]) -> Objection {
        Objection {
            why,
            at: at.map(|at| path(at, groups)),
        }
    }

    /// A refusal about the files of the request, or about the one at `file` (from 0).
    pub(crate) fn files(why: &'static str, file: Option<usize>) -> Objection {
        let at = match file {
            Some(file) => format!("files[{file}]"),
            None => "files".to_owned(),
        };
        Objection { why, at: Some(at) }
    }
}

/// `at` as a path, a group by its name in `groups`; a group whose name is not a name stops the path at `upstreams`.
fn path(at: At, groups: &[String]) -> String {
    let keyed = |item: String, key: Option<&str>| match key {
        Some(key) => format!("{item}.{key}"),
        None => item,
    };
    let group = |at: usize| groups.get(at).filter(|name| name_ok(name));
    match at {
        At::Top(key, inner) => keyed(key.to_owned(), inner),
        At::Site(site, key) => keyed(format!("sites[{site}]"), key),
        At::Host(site, host) => format!("sites[{site}].hosts[{host}]"),
        At::Group(at, key) => match group(at) {
            Some(name) => keyed(format!("upstreams.{name}"), key),
            None => "upstreams".to_owned(),
        },
        At::Server(at, server, key) => match group(at) {
            Some(name) => format!("upstreams.{name}.servers[{server}].{key}"),
            None => "upstreams".to_owned(),
        },
        At::Route(route, key) => keyed(format!("routes[{route}]"), key),
        At::HostPolicy(at, key, inner) => keyed(keyed(format!("host_policies[{at}]"), key), inner),
        At::PolicyHost(at, host) => format!("host_policies[{at}].hosts[{host}]"),
    }
}

/// The version that a request sends as the value of `version` in its JSON object `body`, in its one written form. The
/// value is read twice: in the form of a version, so that a repeated, unknown or missing key and a value of the wrong
/// type are refused with the sentences of the main file (a value read as JSON keeps the last of two keys of the same
/// name), and then as JSON, which `encode` writes. A refusal of the first reading is looked for item by item (see the
/// module documentation of `version`). The other keys of `body` are not looked at here.
pub(crate) fn sent(body: &[u8]) -> Result<Vec<u8>, Objection> {
    #[derive(Deserialize)]
    struct Typed {
        #[serde(rename = "version")]
        _version: Object<RawVersion>,
    }
    #[derive(Deserialize)]
    struct Untyped {
        version: Value,
    }
    let untyped = || {
        serde_json::from_slice(body)
            .map(|Object(Untyped { version })| version)
            .map_err(|e| Objection::whole(config::refusal(&e).0))
    };
    if let Err(e) = serde_json::from_slice::<Object<Typed>>(body) {
        let why = config::refusal(&e).0;
        // A value read as JSON has lost a repeated key, and a text that is not JSON has no items.
        if matches!(
            why,
            "configuration has a repeated key" | "configuration is not valid JSON"
        ) {
            return Err(Objection::whole(why));
        }
        return Err(item(&untyped()?).unwrap_or(Objection::whole(why)));
    }
    let bytes = encode(&untyped()?).ok_or(Objection::whole(
        "the managed version cannot be written in its one written form",
    ))?;
    if !u64::try_from(bytes.len()).is_ok_and(|n| n <= MAX_BYTES) {
        return Err(Objection::whole("the managed version is over 1 MiB"));
    }
    Ok(bytes)
}

/// The first item of `version` that is refused when it is read in its form, in the order of the module documentation of
/// `version`; none when `version` is not an object, or every item is read.
fn item(version: &Value) -> Option<Objection> {
    let top = version.as_object()?;
    if top.keys().any(|key| !KEYS.contains(&key.as_str())) {
        return Some(Objection::whole(told(de::Error::unknown_field("", &[]))));
    }
    let mut required = KEYS[..REQUIRED].iter().copied();
    if let Some(key) = required.find(|key| !top.contains_key(*key)) {
        let why = told(de::Error::missing_field(key));
        return Some(Objection::of(why, Some(At::Top(key, None)), &[]));
    }
    let one = |key: &'static str, read: Read| {
        let why = top.get(key).and_then(|value| read(value).err())?;
        Some(Objection::of(why, Some(At::Top(key, None)), &[]))
    };
    let list = |key: &'static str, at: Number, read: Read| {
        top.get(key).and_then(|value| entries(value, key, at, read))
    };
    let site = reads::<Object<RawSite<StoredCertificate>>>;
    let route = reads::<Object<RawRoute>>;
    list("sites", At::Site, site)
        .or_else(|| top.get("upstreams").and_then(groups))
        .or_else(|| list("routes", At::Route, route))
        .or_else(|| one("default_upstream", reads::<String>))
        .or_else(|| one("access", reads::<Object<RawAccess>>))
        .or_else(|| one("rate_limit", reads::<Object<RawRateLimit>>))
        .or_else(|| {
            let policy = |at: usize, key: Option<&'static str>| At::HostPolicy(at, key, None);
            list("host_policies", policy, reads::<Object<RawHostPolicy>>)
        })
        .or_else(|| one("expose_waf_debug_headers", reads::<bool>))
        .or_else(|| one("block_response", reads::<Object<RawResponse>>))
        .or_else(|| one("upstream_error_response", reads::<Object<RawResponse>>))
        .or_else(|| one("reputation", reads::<bool>))
}

/// The reading of an item of a version in its form, a refusal as its sentence.
type Read = fn(&Value) -> Result<(), &'static str>;
/// The place of an entry of a list of a version by its number.
type Number = fn(usize, Option<&'static str>) -> At;

/// The first entry of the list `value`, the `key` of a version, that `read` refuses, about its place (`at` with its
/// number); a `value` that is not a list is about `key`.
fn entries(value: &Value, key: &'static str, at: Number, read: Read) -> Option<Objection> {
    let Some(list) = value.as_array() else {
        let why = reads::<Vec<IgnoredAny>>(value).err()?;
        return Some(Objection::of(why, Some(At::Top(key, None)), &[]));
    };
    list.iter().enumerate().find_map(|(number, entry)| {
        let why = read(entry).err()?;
        Some(Objection::of(why, Some(at(number, None)), &[]))
    })
}

/// The first group of `value`, the `upstreams` of a version, that is refused when it is read as a group, in the byte
/// order of the names; a `value` that is not an object is about `upstreams`.
fn groups(value: &Value) -> Option<Objection> {
    let Some(groups) = value.as_object() else {
        let why = reads::<Groups<StoredTls>>(value).err()?;
        return Some(Objection::of(why, Some(At::Top("upstreams", None)), &[]));
    };
    let names: Vec<String> = groups.keys().cloned().collect();
    groups.values().enumerate().find_map(|(at, group)| {
        let why = Groups::<StoredTls>::read_one(group).err()?;
        Some(Objection::of(why.0, Some(At::Group(at, None)), &names))
    })
}

/// Reads `value` as a `T`, a refusal as its sentence.
fn reads<T: DeserializeOwned>(value: &Value) -> Result<(), &'static str> {
    T::deserialize(value)
        .map(drop)
        .map_err(|e| config::refusal(&e).0)
}

/// The sentence of the reading for the fault `e`, which tells a kind of fault and no key.
fn told(e: serde_json::Error) -> &'static str {
    config::refusal(&e).0
}

/// The version `bytes` that a request sent, in its one written form (see `sent`), checked with the main file as
/// `Raw::check` checks it, its refusal with the place it is about: the check of the admin process. The names of the
/// groups for the place are taken before the check uses the version.
pub(crate) fn check_sent(
    bytes: &[u8],
    main: &MainFile,
    resolve_timeout: Duration,
    geo: Option<GeoConfig>,
) -> Result<Checked<[u8; 32]>, Objection> {
    let raw = parse(bytes).map_err(|e| Objection::whole(e.0))?;
    let groups = raw.upstreams.names();
    raw.located(main, resolve_timeout, geo, stored_tls)
        .map_err(|(e, at)| Objection::of(e.0, at, &groups))
}
