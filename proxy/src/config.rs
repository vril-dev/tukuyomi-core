//! The configuration file: one JSON object `{"proxy": {..}, "forward": {..}, "kernel": {..}, "rules": {"store":
//! {..}}, "acme": {..}, "status": {..}, "records": {..}, "access": {..}, "rate_limit": {..}, "host_policies": [..],
//! "expose_waf_debug_headers": true, "block_response": {..}, "upstream_error_response": {..}, "geo": {..},
//! "admin": {..}, "managed": {..}, "reputation_store": {..}, "reputation": true, "notifications": {..}, "capture":
//! {..}}`; every value is chosen by the operator and checked here.
//!
//! The file is read whole (at most 256 KiB, UTF-8) and deserialized into plain structs; the result keeps the
//! SHA-256 of the bytes that were read. Every key must be present (a route may leave out its `host`, its `path`,
//! its `path_regex`, its `priority`, its `access`, its `rewrite`, its `stream` and its `max_body`; `access` and
//! `rewrite` have no key that must be present, see `rewrite`, and a `stream` has all three; an upstream group may
//! leave out its `tls` (which may leave out its `server_name`), its `engine`, its `balance`, its `hash_policy` and
//! `hash_key` (which it has only with a `balance` of `hash`), its `health` (which has to have a `path` and may
//! leave out the rest), and its `sticky` (which may leave out every key); a listener may leave out its `tls`, its
//! `redirect` and its `proxy_protocol`, and the `tls` of a listener may leave out its `http2` and its `http3`, and a
//! certificate of a listener may leave out its `acme`; the file may leave out `acme`, which it must have when a
//! certificate has one, see `acme`, and `status`, which has the one key `listen`, see `listeners::status`, and
//! `records`, `access`, `rate_limit`, `host_policies`, `expose_waf_debug_headers`, `block_response`,
//! `upstream_error_response`, `reputation`, `reputation_store`, `geo` and `admin`, see their files
//! (`access`, `rate_limit`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`,
//! `reputation`, `reputation_store` and `geo` are in `policy`); an unknown or
//! repeated key is refused, and so is a value of the wrong type, an array in place of an object and `null` for a key
//! that may be left out included (such a key is either left out or has a value). A refusal is one fixed sentence per
//! kind of fault and never carries a key or a value from the file. Then the values are checked in a fixed order and the
//! first broken rule is returned: the `proxy` bounds, the `status` object against the listeners (before `forward`, for
//! no server may be at its address), the `rules.store` values and the conversion of the `kernel` object into
//! `tukuyomi_kernel::Config` with that type's own check (before `forward`, for the engine of a group is checked against
//! them), the `forward` values (see `forward`; the names of the servers are not looked up here, `forward::resolve` does
//! that when the proxy starts), the `records` object (and that the `records` of the routes suit it), the `capture`
//! object (and that the `capture` of the routes suits it), the `access`,
//! `rate_limit`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`,
//! `reputation` and `geo` objects (see `policy`), that `geo` is there
//! if a list of countries is and that `reputation_store` is there if `reputation` is `true` anywhere, the `admin`
//! object against the listeners and the status listener, the `acme` object with
//! the certificates that have `acme` (that of `admin.route` included), the directories, the control socket and the
//! files of `acme` against each other (see `places`), and last the relations between the `proxy` and `kernel` objects.
//!
//! `notifications` may be left out; the process that sends the notices reads it (see `build::notifications`: the
//! window, the two counts, the directory of its state and the webhook, whose URL and key are in files of mode 0600). It
//! needs `status`, is the main file's alone with or without `managed`, and cannot change while the proxy runs.
//!
//! `capture` may be left out; when it is there, the proxy keeps a copy of the requests that a rule blocked or detected
//! in files of their own (see `build::capture`: the directory, the sizes of the files and of the queue, the part of the
//! body that is kept, the fields and the body types that are not kept, and `requests`, which a route may say for
//! itself). A route that has `capture` as `judged` needs the object, and the object cannot change while the proxy runs
//! but for its `requests` (see `run::reload`).
//!
//! `reputation_store` may have a `feed`, the two files that the command which fetches the list reads: the one that
//! holds the URL, which is a secret, and the authorities. They are checked against the other places of the file like
//! the files of `notifications` (see `places`), with or without `notifications`, and no part of the proxy opens them
//! but that command.
//!
//! `managed` may be left out. When it is there it is `{"dir"}`, the directory of the managed store (see `managed`),
//! an absolute clean path of at most 3840 bytes, and the file does not write how the proxy routes: `forward` has
//! `resolve_timeout_ms` only, the `tls` of a listener has no `certificates`, and the file has no `access`, no
//! `rate_limit`, no `host_policies`, no `expose_waf_debug_headers`, no `block_response`, no
//! `upstream_error_response` and no `reputation`. The upstream groups, the routes, the default
//! group, the `access`, the `rate_limit`, the host policies, the `expose_waf_debug_headers`, the `block_response`, the
//! `upstream_error_response`, the `reputation` and the sites with
//! their certificates come from a version of the store, which is checked after the values of this file and against
//! them, by the same rules and with the same sentences (see `managed::version`). Its `admin`, if it has one, writes
//! the way to the admin process (`admin.route`, see `admin`). A file without `managed` is read as it always was.
//!
//! There are two readings of the file. `load` reads the whole configuration, which the proxy serves with: the file,
//! with `managed` the version that the store chooses and the files it names (see `managed::load`), and the country
//! database. `load_main` reads the file alone and gives a `MainFile`, which has no routing: the readers that serve no
//! request use it (the shipper, the commands `rules`, `admin bootstrap` and `admin reset`, and the admin process when
//! it starts). A file without `managed` gets the same checks from both, but `load_main` does not read the country
//! database. For a change or a check of a version, the admin process reads the file again with `main_file`, and
//! checks the version with it as `load` would, but without the country database (see `managed::import`).
//!
//! `max_body` (1 KiB to 4 GiB) is the most bytes a request body may have once decoded (a gzip body under a route
//! that skips the inspection is not decoded, so the limit counts its coded bytes), and `inspect_body` (1 KiB up to
//! the body limit of the kernel, 1 MiB, and not above `max_body`) is how many of its first bytes are inspected: a
//! longer body is passed on without being inspected behind those bytes. `max_body_wire` runs from `max_body` to twice
//! `max_body` and 4 MiB, for the framing of a chunked body is on the wire too, and `max_buffered_bytes` from twice
//! `inspect_body`, the most bytes of the fields of a request and the piece that a request holds while the rest of its
//! body is passed on (`STREAM_HOLD`, 32 KiB), up to 4 GiB: that is what one request whose body goes on past the
//! inspected bytes holds at most. Every request that is under way at once holds its share, so the budget is to be
//! sized for the most of them that are expected. The budget does not count the buffer of the connection to the
//! upstream, which is sized by `upstream_max_head_bytes` and holds bytes of a body that goes on as well: that is up
//! to `upstream_max_head_bytes` more for each request under way whose body goes on, whatever the length of the body.
//!
//! `inspect_response_body` (1 KiB to 256 KiB, 16 KiB when left out) is how many of the first bytes of a response body
//! are inspected on a route with `inspect_response` (see `build::response`), and `inspect_response_wait_ms` (1 ms to
//! 60 s, 3 s when left out) how long a response is held for them. Neither is used when no route has
//! `inspect_response`. `kernel.response_queue` (see `kernel`) is the number of responses that wait for an inspection.
//!
//! Times are whole milliseconds under keys that end in `_ms`; the `proxy` times run from 1 ms to 3600 s, except
//! `keepalive_timeout_ms`, which also takes 0 (a connection is not kept after its response), and `conn_total_ms`,
//! which runs up to 24 h.
//! `trusted_proxies` is a list of networks, `address/prefix` in the form `Cidr::parse` takes, and may be empty.
//! `listeners` is a list of 1 to 8 listeners (see `listeners`). `socket_activation` may be left out (false). When it is
//! true, the proxy takes the listening sockets that the service manager passes, one for each listener (see `run`).
//! `rules.store.kind` is `file`, the only kind there is, and `dir` is an absolute clean path of at most 3840 bytes. The
//! `kernel` object has no rules path and no rules fingerprint: the directory and the fingerprint of the chosen
//! generation come from the rules store when the proxy starts (`KernelSettings::for_generation`). Its `inspector` is
//! the one of the engine Coraza; the inspectors of the other engines are in its `engines` object, which may be left
//! out, and its `default_engine`, which may be left out too, is the engine of an upstream group that names none (see
//! `kernel`).

use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::Deserialize;
use serde::de::value::MapAccessDeserializer;
use serde::de::{Deserializer, MapAccess, Visitor};
use serde_json::error::Category;

use self::build::build;
use crate::forward::client_ip::Cidr;
use crate::managed::{self, Choice, Version};
use crate::rules::bundle::sha256;

mod acme;
mod admin;
mod build;
mod forward;
mod kernel;
mod listeners;
mod places;
mod policy;
mod records;
mod rewrite;

pub use acme::AcmeConfig;
pub use admin::{AdminConfig, AdminRoute, AdminStoreConfig, Mfa};
pub(crate) use build::capture::consistent as capture_consistent;
pub use build::capture::{Capture, CaptureMode, FIXED_MAX, REDACTED, longest_line};
pub use build::notifications::{Format, Notifications, Webhook};
pub(crate) use build::response::consistent as response_consistent;
pub use build::response::{BODY_MAX as RESPONSE_BODY_MAX, ResponseMode};
pub use forward::{
    Address, AdminWay, Balance, ForwardConfig, ForwardSettings, GroupConfig, HashKey, Health,
    RouteConfig, SameSite, ServerConfig, Sticky, Stream,
};
pub(crate) use forward::{
    At, Groups, MAX_NAME, MAX_SERVERS, RawRoute, RawTls, StoredTls, located, name_ok,
};
pub use kernel::KernelSettings;
pub use listeners::status::StatusConfig;
pub use listeners::{
    CertificateAcme, CertificateConfig, Http2Config, Http3Config, ListenerConfig, ListenerKind,
    MinVersion, ProxyProtocolConfig, TlsConfig, addresses,
};
pub(crate) use listeners::{MAX_LISTENERS, RawCertificateAcme, certificate_acme, host_ok_for_tls};
pub use places::ManagedConfig;
pub use policy::{
    ContentType, Feed, GeoConfig, HostPolicyConfig, HostRateLimit, HostResponse, ID_PLACE,
    MAX_BODY, MAX_ID, PolicyConfig, RateLimitConfig, ReputationStore, ResponseConfig,
};
pub(crate) use policy::{
    RawHostPolicy, RawRateLimit, RawResponse, countries_at, read_countries, reputation_at, routed,
    uses_countries,
};
pub use records::{Driver, Keep, Records, RouteKeep, Search, Ship};
pub(crate) use records::{MAX_RECORD_FILES, consistent};
pub(crate) use rewrite::RawAccess;

const MAX_FILE: u64 = 256 * 1024;
/// Longest accepted `rules.store.dir` in bytes: the paths below it must stay inside the Linux `PATH_MAX`. A guard
/// against a wrong setting, not a recommendation.
const MAX_STORE_DIR: usize = 3840;
pub(crate) const MAX_MS: u64 = 3_600_000;
/// The longest `conn_total_ms`: the connection time has room for `keepalive_time_ms` and one request after it.
const MAX_CONN_MS: u64 = 86_400_000;
/// The most networks in `trusted_proxies`.
const MAX_TRUSTED: usize = 256;
const KIB: u64 = 1 << 10;
const MIB: u64 = 1 << 20;
const GIB: u64 = 1 << 30;

/// The share of the byte budget that a request holds while the rest of its body is passed on: one piece of it as it
/// is handed from the client to the upstream. A piece is no longer than the read buffer of the connection, which
/// is at most 32 KiB (`max_head_bytes` is no more than that).
pub(crate) const STREAM_HOLD: usize = 32 * 1024;

/// The HTTP side of the configuration. No `Default`: every value comes from the file.
#[derive(Clone, Debug)]
pub struct ProxyConfig {
    pub listeners: Vec<ListenerConfig>,
    pub max_conns: usize,
    pub max_head_bytes: usize,
    /// The most bytes a request body may have, once decoded. A longer one is refused with 413. A gzip body under a
    /// route that skips the inspection is not decoded, and counts as it is sent.
    pub max_body: usize,
    /// The first bytes of a request body that are inspected. The bytes behind them are passed on without being
    /// inspected.
    pub inspect_body: usize,
    /// The first bytes of a response body that are inspected, on a route with `inspect_response`. The bytes behind
    /// them are passed on without being inspected. Left out of the file: 16 KiB.
    pub inspect_response_body: usize,
    /// How long, from the head of the response, a response of such a route is held for those bytes. Left out of the
    /// file: 3 s.
    pub inspect_response_wait: Duration,
    pub max_body_wire: usize,
    pub max_buffered_bytes: usize,
    pub upstream_max_headers: usize,
    pub upstream_max_head_bytes: usize,
    pub upstream_head_wire: usize,
    /// How long the driver steps the kernel in one round. It takes in new requests between the rounds, so this is
    /// the longest a new request waits for it while others are in flight.
    pub drive_slice: Duration,
    pub ready_wait: Duration,
    pub head_read: Duration,
    pub body_read: Duration,
    pub inspect_wait: Duration,
    pub upstream_connect: Duration,
    pub upstream_header: Duration,
    pub request_total: Duration,
    pub response_idle: Duration,
    pub conn_total: Duration,
    pub stop_inspect: Duration,
    pub stop_wait: Duration,
    /// How long a connection waits for its next request after a response. Zero: the connection closes after
    /// every response.
    pub keepalive_timeout: Duration,
    /// The most requests one connection serves. The answer to the last one closes it.
    pub keepalive_requests: usize,
    /// How long a connection may be kept, counted from the accept. A request that is answered after this time
    /// gets the last answer of the connection. A request that starts before it gets its answer or the head of
    /// the upstream's response before `conn_total`; a response body that streams longer is still cut there, unless
    /// the route has a `stream`, which says how long the response may last.
    pub keepalive_time: Duration,
    /// Before the proxy closes a connection after a response: the longest it reads and discards what the client
    /// still sends, the longest it waits for one more read, and the most bytes it discards.
    pub lingering_time: Duration,
    pub lingering_timeout: Duration,
    pub lingering_bytes: usize,
    /// The peers that are believed when they say who the client is, by the `X-Forwarded-For` of a request. Empty:
    /// the client is always the peer.
    pub trusted_proxies: Vec<Cidr>,
    /// The most connections that wait to be used again in each upstream group, to all its servers together. Zero: a
    /// connection is closed after its answer.
    pub upstream_keepalive: usize,
    /// How long a connection to a server waits to be used again.
    pub upstream_keepalive_timeout: Duration,
    /// The most requests one connection to a server carries.
    pub upstream_keepalive_requests: usize,
    /// The listening sockets are passed by the service manager (a socket unit) and are not bound here. False when the
    /// key is left out.
    pub socket_activation: bool,
}

/// A whole configuration that passed every check: the main file, and for a file with `managed` the version of the
/// managed store it was read with. The proxy serves with it.
#[derive(Debug)]
pub struct Loaded {
    pub proxy: ProxyConfig,
    /// From the main file, or from the version for a file with `managed` (`resolve_timeout` is the main file's).
    pub forward: ForwardSettings,
    pub kernel: KernelSettings,
    pub store: StoreConfig,
    /// There if the file has the `acme` object (see `acme` for when it must).
    pub acme: Option<AcmeConfig>,
    /// There if the file has the `status` object.
    pub status: Option<StatusConfig>,
    /// There if the file has the `records` object.
    pub records: Option<Records>,
    /// What turns a request away before its route is looked for, and whether the responses carry `X-WAF-Hit` and
    /// `X-WAF-RuleIDs`, and the bodies of the responses of a rule and of a failure of the upstream: the `access`,
    /// `rate_limit`, `host_policies`, `expose_waf_debug_headers`, `block_response`, `upstream_error_response`,
    /// `reputation` and `geo` objects. For a file with `managed` the first seven are the version's and `geo` is the
    /// main file's.
    pub policy: PolicyConfig,
    /// There if the file has the `admin` object.
    pub admin: Option<AdminConfig>,
    /// The `route` of `admin`, there if the file has `managed` and `admin`.
    pub admin_route: Option<AdminRoute>,
    /// There if the file has the `managed` object.
    pub managed: Option<ManagedConfig>,
    /// There if the file has the `notifications` object. It is the main file's alone, with or without `managed`.
    pub notifications: Option<Notifications>,
    /// There if the file has the `capture` object. It is the main file's alone, with or without `managed`.
    pub capture: Option<Capture>,
    /// The version that was read, there if and only if `managed` is.
    pub version: Option<Version>,
    /// There if the file has the `reputation_store` object.
    pub reputation_store: Option<ReputationStore>,
    /// The SHA-256 of the bytes of the main file that were read: what the running proxy shows of the file it follows.
    pub sha256: [u8; 32],
}

/// The main file that passed every check, without its routing: see the module documentation.
#[derive(Clone, Debug)]
pub struct MainFile {
    pub proxy: ProxyConfig,
    pub kernel: KernelSettings,
    pub store: StoreConfig,
    pub acme: Option<AcmeConfig>,
    pub status: Option<StatusConfig>,
    pub records: Option<Records>,
    pub admin: Option<AdminConfig>,
    pub admin_route: Option<AdminRoute>,
    pub managed: Option<ManagedConfig>,
    pub reputation_store: Option<ReputationStore>,
    pub notifications: Option<Notifications>,
    pub capture: Option<Capture>,
    pub sha256: [u8; 32],
}

/// The main file, checked, with its policy and its routing.
pub(crate) struct Built {
    pub(crate) main: MainFile,
    /// The `access`, the `rate_limit`, the `host_policies`, the `expose_waf_debug_headers`, the `block_response`, the
    /// `upstream_error_response`, the `reputation` and the `geo` of the file; with `managed`, its `geo` only.
    pub(crate) policy: PolicyConfig,
    pub(crate) routing: Routing,
}

pub(crate) enum Routing {
    /// The groups, the routes and the default group of a file without `managed`, checked.
    Own(ForwardSettings),
    /// A file with `managed`: the time to look up the names of the servers of its version.
    Managed { resolve_timeout: Duration },
}

/// Where the rule generations are kept, as the file names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StoreConfig {
    File { dir: PathBuf },
}

/// Why the file was refused: a fixed English sentence, never a value taken from the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfigError(pub &'static str);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawFile {
    proxy: Object<RawProxy>,
    forward: Object<forward::RawForward>,
    kernel: Object<kernel::RawKernel>,
    rules: Object<RawRules>,
    #[serde(default, deserialize_with = "present")]
    acme: Option<Object<acme::RawAcme>>,
    #[serde(default, deserialize_with = "present")]
    status: Option<Object<listeners::status::RawStatus>>,
    #[serde(default, deserialize_with = "present")]
    records: Option<Object<records::RawRecords>>,
    #[serde(default, deserialize_with = "present")]
    access: Option<Object<rewrite::RawAccess>>,
    #[serde(default, deserialize_with = "present")]
    rate_limit: Option<Object<policy::RawRateLimit>>,
    #[serde(default, deserialize_with = "present")]
    host_policies: Option<Vec<Object<policy::RawHostPolicy>>>,
    #[serde(default, deserialize_with = "present")]
    expose_waf_debug_headers: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    block_response: Option<Object<policy::RawResponse>>,
    #[serde(default, deserialize_with = "present")]
    upstream_error_response: Option<Object<policy::RawResponse>>,
    #[serde(default, deserialize_with = "present")]
    geo: Option<Object<policy::RawGeo>>,
    #[serde(default, deserialize_with = "present")]
    admin: Option<Object<admin::RawAdmin>>,
    #[serde(default, deserialize_with = "present")]
    managed: Option<Object<places::RawManaged>>,
    #[serde(default, deserialize_with = "present")]
    reputation_store: Option<Object<policy::RawReputationStore>>,
    #[serde(default, deserialize_with = "present")]
    reputation: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    notifications: Option<Object<build::notifications::RawNotifications>>,
    #[serde(default, deserialize_with = "present")]
    capture: Option<Object<build::capture::RawCapture>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProxy {
    listeners: Vec<Object<listeners::RawListener>>,
    max_conns: usize,
    max_head_bytes: usize,
    max_body: usize,
    inspect_body: usize,
    #[serde(default, deserialize_with = "present")]
    inspect_response_body: Option<usize>,
    #[serde(default, deserialize_with = "present")]
    inspect_response_wait_ms: Option<u64>,
    max_body_wire: usize,
    max_buffered_bytes: usize,
    upstream_max_headers: usize,
    upstream_max_head_bytes: usize,
    upstream_head_wire: usize,
    drive_slice_ms: u64,
    ready_wait_ms: u64,
    head_read_ms: u64,
    body_read_ms: u64,
    inspect_wait_ms: u64,
    upstream_connect_ms: u64,
    upstream_header_ms: u64,
    request_total_ms: u64,
    response_idle_ms: u64,
    conn_total_ms: u64,
    stop_inspect_ms: u64,
    stop_wait_ms: u64,
    keepalive_timeout_ms: u64,
    keepalive_requests: usize,
    keepalive_time_ms: u64,
    lingering_time_ms: u64,
    lingering_timeout_ms: u64,
    lingering_bytes: usize,
    trusted_proxies: Vec<String>,
    upstream_keepalive: usize,
    upstream_keepalive_timeout_ms: u64,
    upstream_keepalive_requests: usize,
    #[serde(default, deserialize_with = "present")]
    socket_activation: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRules {
    store: Object<RawStore>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStore {
    kind: String,
    dir: String,
}

/// For a key that may be left out: the value when the key is there, and never `null`. serde reads `null` as a key
/// that is left out, which would turn TLS off, or drop an access list or a host, without a word. Used as
/// `#[serde(default, deserialize_with = "super::present")]`, where `default` is what a key that is left out gives.
pub(crate) fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

/// Accepts only a JSON object. A derived struct alone would also take an array of its values in field order,
/// which would skip the key names.
pub(crate) struct Object<T>(pub(crate) T);

struct ObjectVisitor<T>(PhantomData<T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
    type Value = Object<T>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Object<T>, A::Error> {
        T::deserialize(MapAccessDeserializer::new(map)).map(Object)
    }
}

/// Reads and checks the whole configuration (see the module documentation): the reading of `managed::load` with the
/// version that the store chooses, every refusal as its sentence.
pub fn load(path: &Path) -> Result<Loaded, ConfigError> {
    managed::load(path, &Choice::Current).map_err(|e| e.sentence())
}

/// Reads and checks the main file alone (see the module documentation).
pub fn load_main(path: &Path) -> Result<MainFile, ConfigError> {
    Ok(main_file(&read(path)?)?.main)
}

/// The bytes of the main file: a regular file of at most 256 KiB, which is checked by `main_file`.
pub(crate) fn read(path: &Path) -> Result<Vec<u8>, ConfigError> {
    const UNREADABLE: ConfigError = ConfigError("configuration file cannot be read");
    let meta = fs::metadata(path).map_err(|_| UNREADABLE)?;
    if !meta.is_file() {
        return Err(ConfigError("configuration file is not a regular file"));
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|_| UNREADABLE)?
        .take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| UNREADABLE)?;
    Ok(bytes)
}

/// The bytes of a main file, checked.
pub(crate) fn main_file(bytes: &[u8]) -> Result<Built, ConfigError> {
    if !u64::try_from(bytes.len()).is_ok_and(|n| n <= MAX_FILE) {
        return Err(ConfigError("configuration file is over 256 KiB"));
    }
    let text =
        std::str::from_utf8(bytes).map_err(|_| ConfigError("configuration file is not UTF-8"))?;
    let Object(file): Object<RawFile> = serde_json::from_str(text).map_err(|e| refusal(&e))?;
    build(file, sha256(bytes))
}

/// A file without `managed`, from its bytes, as `load` reads it but for the country database.
#[cfg(test)]
fn parse(bytes: &[u8]) -> Result<Loaded, ConfigError> {
    match main_file(bytes)? {
        Built {
            main,
            policy,
            routing: Routing::Own(forward),
        } => Ok(managed::whole(main, forward, policy, None)),
        Built {
            routing: Routing::Managed { .. },
            ..
        } => Err(ConfigError("a file with managed is read with its store")),
    }
}

/// The fixed sentence for a deserialization fault. The text of the fault is only used to tell the kinds apart.
pub(crate) fn refusal(e: &serde_json::Error) -> ConfigError {
    ConfigError(match e.classify() {
        Category::Io | Category::Syntax | Category::Eof => "configuration is not valid JSON",
        Category::Data => {
            let text = e.to_string();
            if text.starts_with("missing field") {
                "configuration has a missing key"
            } else if text.starts_with("unknown field") {
                "configuration has an unknown key"
            } else if text.starts_with("duplicate field") {
                "configuration has a repeated key"
            } else {
                "configuration has a value of the wrong type"
            }
        }
    })
}

pub(crate) fn ensure(ok: bool, text: &'static str) -> Result<(), ConfigError> {
    if ok { Ok(()) } else { Err(ConfigError(text)) }
}

/// A list of networks for a `trusted_proxies`: at most `MAX_TRUSTED`, each in the form `Cidr::parse` takes. `many` and
/// `bad` are the two sentences of the refusal.
fn networks(
    list: &[String],
    many: &'static str,
    bad: &'static str,
) -> Result<Vec<Cidr>, ConfigError> {
    ensure(list.len() <= MAX_TRUSTED, many)?;
    list.iter()
        .map(|text| Cidr::parse(text))
        .collect::<Option<Vec<Cidr>>>()
        .ok_or(ConfigError(bad))
}

fn bytes(value: usize) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn within(value: usize, low: u64, high: u64) -> bool {
    (low..=high).contains(&bytes(value))
}

fn millis(ms: u64, text: &'static str) -> Result<Duration, ConfigError> {
    ensure((1..=MAX_MS).contains(&ms), text)?;
    Ok(Duration::from_millis(ms))
}

fn address(text: &str, bad: &'static str, port0: &'static str) -> Result<SocketAddr, ConfigError> {
    let addr: SocketAddr = text.parse().map_err(|_| ConfigError(bad))?;
    ensure(addr.port() != 0, port0)?;
    Ok(addr)
}

/// Whether a server at `b` is the proxy itself when a listener is at `a`: the same address and port, or, when `a` is
/// an unspecified address (the proxy listens at every address of the host), a loopback address at the port.
pub(crate) fn same(a: SocketAddr, b: SocketAddr) -> bool {
    let (own, server) = (a.ip().to_canonical(), b.ip().to_canonical());
    a.port() == b.port() && (own == server || (own.is_unspecified() && server.is_loopback()))
}

/// A path argument or a configured path must be absolute and already clean: no empty, `.` or `..` component, no
/// trailing slash, no NUL, and shorter than the Linux `PATH_MAX`.
pub fn clean_abs(p: &Path) -> bool {
    let b = p.as_os_str().as_bytes();
    b.len() > 1
        && b.len() < 4096
        && b[0] == b'/'
        && !b.contains(&0)
        && b[1..]
            .split(|&c| c == b'/')
            .all(|s| !s.is_empty() && s != b"." && s != b"..")
}

/// A path of a file or of a directory that the file names: absolute and clean (see `clean_abs`), at most 3840 bytes.
/// `bad` is the sentence of the refusal.
fn path(text: String, bad: &'static str) -> Result<PathBuf, ConfigError> {
    let path = PathBuf::from(text);
    ensure(
        clean_abs(&path) && path.as_os_str().as_bytes().len() <= MAX_STORE_DIR,
        bad,
    )?;
    Ok(path)
}

#[cfg(test)]
pub(crate) mod tests;
