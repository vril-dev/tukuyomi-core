//! The `listeners` of the `proxy` object: where the proxy takes connections, and what each listener does with them.
//!
//! There are 1 to 8 listeners, in no order that matters. A listener is
//! `{"address", "tls"?, "redirect"?, "proxy_protocol"?}`: the address is an IP literal and a port (`[..]:port` for
//! IPv6, port 0 is refused). With neither `tls` nor `redirect` the listener is plain: it speaks HTTP and the
//! requests go to the upstream groups. With `tls` it ends TLS first and then does the same. With `redirect` it
//! answers every request it serves with a redirect to https, or 404, or 403 or 429 for a client that the policy
//! turns away (see `policy`), and forwards nothing.
//! `tls` and `redirect` exclude each other. At least one listener is plain or has `tls`, and a `redirect` needs a
//! listener with `tls` to point at. Two listeners may not have the same address, nor may one be an unspecified address
//! (`0.0.0.0`, `::`) at the port of another: the second bind would fail.
//!
//! `proxy_protocol` is `{"trusted_cidrs"}` and goes with any of the three kinds. The listener then serves only the
//! connections that come from `trusted_cidrs`, which are the networks of the load balancers in front of it, and each
//! of them has to start with a PROXY protocol header: the client is the address that the header names (see
//! `inbound::transport::proxy_protocol`). `trusted_cidrs` is 1 to 256 networks in the form `Cidr::parse` takes, and
//! none is `/0` (`0.0.0.0/0`, `::/0`). That refusal guards against a typing mistake and is not a limit: two networks
//! that are half of the addresses each are as wide, and they are not refused.
//!
//! `tls` is `{"min_version", "certificates"}`: `min_version` is `"1.2"` or `"1.3"`, and there are 1 to 16
//! certificates `{"cert_file", "key_file", "hosts"}`. Each file is an absolute clean path of at most 3840 bytes. A
//! certificate has 1 to 64 hosts, each a name (lowercase letters, digits, `-` and `.`, in labels of 1 to 63 bytes of
//! which the last starts with a letter, 253 bytes at most, so no IP literal) or `*.` and a name, which stands for any
//! one label in front of the name. A host is written once in a listener. The files are not read here:
//! `inbound::transport::tls` reads them when the proxy starts and each time it reads the configuration file again. A
//! certificate may also have `acme`, `{"renew_before_days"}` (1 to 60): the command `acme renew` issues it and keeps
//! it renewed (see `acme`, and `acme` of the configuration), so its hosts are names only (no `*.`), and its files may
//! not exist yet when the proxy starts. In a file with `managed`, `tls` has no `certificates`: the certificates are
//! those of the sites of the managed version (see `managed`). `tls` may also have `http2`, an object that turns
//! HTTP/2 on for the listener and has five keys, all of them required: `max_streams` (1 to 256, the streams a client
//! may have open at once), `stream_window` (65535 to 1 MiB, the receive window of a stream), `connection_window`
//! (65535 to 4 MiB, the receive window of the connection), `max_header_list` (1 KiB to four times `max_head_bytes`,
//! the size of the fields of a request once they are decoded) and `send_buffer` (1 KiB to 1 MiB, the bytes of a
//! response that wait to be sent, for each stream). What a connection can hold in these, that is
//! `connection_window` and `max_streams` times `send_buffer` plus 32 KiB, is at most 16 MiB. Each open stream can also
//! hold the fields of its request (up to `max_header_list`) and one chunk of its response as large as the proxy reads
//! from an upstream at once (`upstream_max_head_bytes`), and with them the total is at most 16 MiB too (checked with
//! the values of `proxy`). The windows and the
//! buffers are not part of `max_buffered_bytes`, and every connection can hold that much: with `max_conns`
//! connections the proxy can hold `max_conns` times as much. `tls` may also have `http3`: the listener then opens a UDP
//! socket at its address as well, and takes QUIC connections there (see `inbound::http3`). Its keys are all required:
//! the five of `http2`, with the same bounds and the same limits on what a connection can hold, `idle_timeout_ms` (1 ms
//! to 3600 s, how long a connection may be silent), `max_unvalidated_handshakes` (0 to 65535, how many handshakes
//! of clients whose address is not verified yet the listener has at once; the next client is sent a Retry, and with 0
//! every new client is) and `alt_svc_max_age_ms` (whole seconds from 1 s to 30 days, how long a client may go on
//! trying HTTP/3 at the port of the listener after it has seen `Alt-Svc` in a response: the `ma` of the field, see
//! `inbound::session`). The `max_unvalidated_handshakes` of all the listeners add up to less than `max_conns`. A
//! listener with `proxy_protocol` has no `http3`: the PROXY protocol does not go over UDP. `redirect` is
//! `{"https_port"}`, from 1 to 65535.

use std::net::SocketAddr;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

use serde::Deserialize;

use super::forward::host_ok;
use super::{ConfigError, MAX_STORE_DIR, Object, address, clean_abs, ensure, networks};
use crate::forward::client_ip::Cidr;

pub(super) mod status;

/// The most days before the end of a certificate with `acme` at which it is renewed.
const MAX_RENEW_DAYS: u64 = 60;

/// The most listeners.
pub(crate) const MAX_LISTENERS: usize = 8;
/// The most certificates of one TLS listener, and the most hosts of one certificate.
const MAX_CERTIFICATES: usize = 16;
const MAX_HOSTS: usize = 64;
/// The bounds of the keys of `http2`.
const MAX_STREAMS: u64 = 256;
const WINDOW_LOW: u64 = 65535;
const STREAM_WINDOW_HIGH: u64 = 1 << 20;
const CONNECTION_WINDOW_HIGH: u64 = 4 << 20;
const HEADER_LIST_LOW: u64 = 1024;
/// The most `max_header_list` is, in units of `max_head_bytes`.
const HEADER_LIST_TIMES: usize = 4;
const SEND_BUFFER_LOW: u64 = 1024;
const SEND_BUFFER_HIGH: u64 = 1 << 20;
/// What each open stream holds besides its send buffer: its data in the frame that is being written, and the like.
const STREAM_OVERHEAD: u64 = 32 * 1024;
/// The most that the windows and the buffers of a connection may hold.
const HTTP2_HOLD_HIGH: u64 = 16 << 20;
/// The most `max_unvalidated_handshakes` of a listener may be.
const UNVALIDATED_HIGH: u64 = 65535;
/// The least and the most `alt_svc_max_age_ms` of `http3`: 1 s to 30 days.
const ALT_SVC_AGE_LOW: u64 = 1_000;
const ALT_SVC_AGE_HIGH: u64 = 2_592_000_000;

/// One listener, checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerConfig {
    pub address: SocketAddr,
    pub kind: ListenerKind,
    /// The listener serves only the connections that a load balancer sends, each with a PROXY protocol header.
    pub proxy_protocol: Option<ProxyProtocolConfig>,
}

/// What a listener does with the connections it takes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ListenerKind {
    /// HTTP; the requests go to the upstream groups.
    Plain,
    /// TLS is ended here; the requests go to the upstream groups.
    Tls(TlsConfig),
    /// Every request is answered with a redirect to https at this port, or with 404; a client that the policy turns
    /// away gets 403 or 429 instead.
    Redirect { https_port: u16 },
}

/// The `proxy_protocol` object of a listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyProtocolConfig {
    /// The networks that the connections of the load balancers come from. A connection from anywhere else is closed
    /// without a byte read.
    pub trusted_cidrs: Vec<Cidr>,
}

/// The `tls` object of a listener.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsConfig {
    pub min_version: MinVersion,
    pub certificates: Vec<CertificateConfig>,
    /// HTTP/2 is spoken on the listener, with these settings; without them only HTTP/1.1 is.
    pub http2: Option<Http2Config>,
    /// HTTP/3 is spoken on the UDP port of the listener, with these settings; without them no UDP socket is opened.
    pub http3: Option<Http3Config>,
}

/// The `http2` object of a TLS listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Http2Config {
    /// The streams that a client may have open at once.
    pub max_streams: u32,
    /// The receive window of a stream, and of the connection, in bytes.
    pub stream_window: u32,
    pub connection_window: u32,
    /// The size of the fields of a request once they are decoded, in bytes.
    pub max_header_list: u32,
    /// The bytes of a response that wait to be sent, for each stream.
    pub send_buffer: usize,
}

/// The `http3` object of a TLS listener.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Http3Config {
    /// The request streams that a client may have open at once.
    pub max_streams: u32,
    /// The receive window of a stream, and of the connection, in bytes.
    pub stream_window: u32,
    pub connection_window: u32,
    /// The size of the fields of a request once they are decoded, in bytes.
    pub max_header_list: u32,
    /// The bytes of a response that wait to be sent, for each stream.
    pub send_buffer: usize,
    /// How long a connection may be silent before it is closed, in milliseconds (1 to 3600000).
    pub idle_timeout_ms: u32,
    /// The handshakes that clients whose address is not verified yet may have at once. The next such client is sent
    /// a Retry; with 0 every one is.
    pub max_unvalidated_handshakes: u16,
    /// How long a client may go on trying HTTP/3 at the port of the listener after it has seen the `Alt-Svc` field of a
    /// response, in milliseconds: whole seconds from 1 s to 30 days (the `ma` of the field is this in seconds).
    pub alt_svc_max_age_ms: u32,
}

/// The oldest TLS version a listener speaks. TLS 1.3 is always spoken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MinVersion {
    Tls12,
    Tls13,
}

/// A certificate chain file, its private key file, and the hosts that the certificate serves, in the form the file
/// writes them: a lowercase name, or `*.` and a name. With `acme` the command `acme renew` writes the two files.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateConfig {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub hosts: Vec<String>,
    pub acme: Option<CertificateAcme>,
}

/// The `acme` object of a certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CertificateAcme {
    /// The certificate is renewed when less than this many days are left of its time of validity.
    pub renew_before_days: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawListener {
    address: String,
    #[serde(default, deserialize_with = "super::present")]
    tls: Option<Object<RawTls>>,
    #[serde(default, deserialize_with = "super::present")]
    redirect: Option<Object<RawRedirect>>,
    #[serde(default, deserialize_with = "super::present")]
    proxy_protocol: Option<Object<RawProxyProtocol>>,
}

/// The `tls` of a listener as the file writes it. A file without `managed` gives every TLS listener its
/// `certificates`, and a file with `managed` gives none: the certificates are those of the sites of the managed
/// version (see `managed`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTls {
    min_version: String,
    #[serde(default, deserialize_with = "super::present")]
    certificates: Option<Vec<Object<RawCertificate>>>,
    #[serde(default, deserialize_with = "super::present")]
    http2: Option<Object<RawHttp2>>,
    #[serde(default, deserialize_with = "super::present")]
    http3: Option<Object<RawHttp3>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHttp2 {
    max_streams: u64,
    stream_window: u64,
    connection_window: u64,
    max_header_list: u64,
    send_buffer: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawHttp3 {
    max_streams: u64,
    stream_window: u64,
    connection_window: u64,
    max_header_list: u64,
    send_buffer: u64,
    idle_timeout_ms: u64,
    max_unvalidated_handshakes: u64,
    alt_svc_max_age_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCertificate {
    cert_file: String,
    key_file: String,
    hosts: Vec<String>,
    #[serde(default, deserialize_with = "super::present")]
    acme: Option<Object<RawCertificateAcme>>,
}

/// The `acme` object of a certificate as it is written: of a listener, of `admin.route` (see `admin`) and of a site of
/// a managed version (see `managed`).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawCertificateAcme {
    renew_before_days: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRedirect {
    https_port: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawProxyProtocol {
    trusted_cidrs: Vec<String>,
}

/// The addresses of the listeners, in order.
pub fn addresses(listeners: &[ListenerConfig]) -> Vec<SocketAddr> {
    listeners.iter().map(|listener| listener.address).collect()
}

/// Whether a bind at `b` fails when `a` is bound: the same port, and the same address or one of them unspecified.
pub(super) fn clash(a: SocketAddr, b: SocketAddr) -> bool {
    let (x, y) = (a.ip().to_canonical(), b.ip().to_canonical());
    a.port() == b.port() && (x == y || x.is_unspecified() || y.is_unspecified())
}

/// A path of a certificate or key file.
pub(super) fn file(text: String) -> Result<PathBuf, ConfigError> {
    let path = PathBuf::from(text);
    ensure(
        clean_abs(&path) && path.as_os_str().as_bytes().len() <= MAX_STORE_DIR,
        "a tls cert_file or key_file is not an absolute clean path of at most 3840 bytes",
    )?;
    Ok(path)
}

/// A host: a name, or `*.` and a name. The name has the form of a server name, without `_`.
pub(crate) fn host_ok_for_tls(host: &str) -> bool {
    let name = host.strip_prefix("*.").unwrap_or(host);
    host_ok(name) && !name.contains('_')
}

/// What the windows and the buffers of a connection can hold: the connection window, and for each of `max_streams`
/// streams its send buffer and `STREAM_OVERHEAD`. None: the sum does not fit.
fn window_hold(send_buffer: u64, max_streams: u64, connection_window: u64) -> Option<u64> {
    send_buffer
        .checked_add(STREAM_OVERHEAD)
        .and_then(|per_stream| per_stream.checked_mul(max_streams))
        .and_then(|streams| streams.checked_add(connection_window))
}

/// The `http2` object. `max_header_list` is checked against `max_head_bytes` by `header_lists_fit`, once that is
/// known to be in range.
fn http2(raw: RawHttp2) -> Result<Http2Config, ConfigError> {
    let within = |value: u64, low: u64, high: u64| (low..=high).contains(&value);
    ensure(
        within(raw.max_streams, 1, MAX_STREAMS),
        "http2 max_streams is not 1 to 256",
    )?;
    ensure(
        within(raw.stream_window, WINDOW_LOW, STREAM_WINDOW_HIGH),
        "http2 stream_window is not 65535 to 1 MiB",
    )?;
    ensure(
        within(raw.connection_window, WINDOW_LOW, CONNECTION_WINDOW_HIGH),
        "http2 connection_window is not 65535 to 4 MiB",
    )?;
    ensure(
        raw.max_header_list >= HEADER_LIST_LOW,
        "http2 max_header_list is below 1 KiB",
    )?;
    ensure(
        within(raw.send_buffer, SEND_BUFFER_LOW, SEND_BUFFER_HIGH),
        "http2 send_buffer is not 1 KiB to 1 MiB",
    )?;
    let hold = window_hold(raw.send_buffer, raw.max_streams, raw.connection_window);
    ensure(
        hold.is_some_and(|hold| hold <= HTTP2_HOLD_HIGH),
        "http2 windows and buffers can hold more than 16 MiB",
    )?;
    let too_big = ConfigError("http2 max_header_list is above four times max_head_bytes");
    Ok(Http2Config {
        max_streams: u32::try_from(raw.max_streams).map_err(|_| too_big)?,
        stream_window: u32::try_from(raw.stream_window).map_err(|_| too_big)?,
        connection_window: u32::try_from(raw.connection_window).map_err(|_| too_big)?,
        max_header_list: u32::try_from(raw.max_header_list).map_err(|_| too_big)?,
        send_buffer: usize::try_from(raw.send_buffer).map_err(|_| too_big)?,
    })
}

/// The `http3` object. `max_header_list` is checked against `max_head_bytes` by `header_lists_fit`, once that is
/// known to be in range, and the sum of the `max_unvalidated_handshakes` against `max_conns` by `unvalidated_fit`.
fn http3(raw: RawHttp3) -> Result<Http3Config, ConfigError> {
    let within = |value: u64, low: u64, high: u64| (low..=high).contains(&value);
    ensure(
        within(raw.max_streams, 1, MAX_STREAMS),
        "http3 max_streams is not 1 to 256",
    )?;
    ensure(
        within(raw.stream_window, WINDOW_LOW, STREAM_WINDOW_HIGH),
        "http3 stream_window is not 65535 to 1 MiB",
    )?;
    ensure(
        within(raw.connection_window, WINDOW_LOW, CONNECTION_WINDOW_HIGH),
        "http3 connection_window is not 65535 to 4 MiB",
    )?;
    ensure(
        raw.max_header_list >= HEADER_LIST_LOW,
        "http3 max_header_list is below 1 KiB",
    )?;
    ensure(
        within(raw.send_buffer, SEND_BUFFER_LOW, SEND_BUFFER_HIGH),
        "http3 send_buffer is not 1 KiB to 1 MiB",
    )?;
    let idle_timeout = super::millis(
        raw.idle_timeout_ms,
        "http3 idle_timeout_ms is not 1 ms to 3600 s",
    )?;
    let idle_timeout_ms = u32::try_from(idle_timeout.as_millis())
        .map_err(|_| ConfigError("http3 idle_timeout_ms is not 1 ms to 3600 s"))?;
    ensure(
        raw.max_unvalidated_handshakes <= UNVALIDATED_HIGH,
        "http3 max_unvalidated_handshakes is not 0 to 65535",
    )?;
    let bad_age = "http3 alt_svc_max_age_ms is not whole seconds from 1 s to 30 days";
    ensure(
        within(raw.alt_svc_max_age_ms, ALT_SVC_AGE_LOW, ALT_SVC_AGE_HIGH)
            && raw.alt_svc_max_age_ms.is_multiple_of(1_000),
        bad_age,
    )?;
    let hold = window_hold(raw.send_buffer, raw.max_streams, raw.connection_window);
    ensure(
        hold.is_some_and(|hold| hold <= HTTP2_HOLD_HIGH),
        "http3 windows and buffers can hold more than 16 MiB",
    )?;
    let too_big = ConfigError("http3 max_header_list is above four times max_head_bytes");
    Ok(Http3Config {
        max_streams: u32::try_from(raw.max_streams).map_err(|_| too_big)?,
        stream_window: u32::try_from(raw.stream_window).map_err(|_| too_big)?,
        connection_window: u32::try_from(raw.connection_window).map_err(|_| too_big)?,
        max_header_list: u32::try_from(raw.max_header_list).map_err(|_| too_big)?,
        send_buffer: usize::try_from(raw.send_buffer).map_err(|_| too_big)?,
        idle_timeout_ms,
        max_unvalidated_handshakes: u16::try_from(raw.max_unvalidated_handshakes)
            .map_err(|_| ConfigError("http3 max_unvalidated_handshakes is not 0 to 65535"))?,
        alt_svc_max_age_ms: u32::try_from(raw.alt_svc_max_age_ms)
            .map_err(|_| ConfigError(bad_age))?,
    })
}

/// Whether the `max_header_list` of every listener that has `http2` or `http3` is at most four times
/// `max_head_bytes`; the refusal is the sentence of the first that is not.
pub(super) fn header_lists_fit(
    listeners: &[ListenerConfig],
    max_head_bytes: usize,
) -> Result<(), ConfigError> {
    let high = max_head_bytes.checked_mul(HEADER_LIST_TIMES);
    let fits =
        |list: u32| high.is_some_and(|high| usize::try_from(list).is_ok_and(|list| list <= high));
    for listener in listeners {
        if let ListenerKind::Tls(tls) = &listener.kind {
            ensure(
                tls.http2.is_none_or(|http2| fits(http2.max_header_list)),
                "http2 max_header_list is above four times max_head_bytes",
            )?;
            ensure(
                tls.http3.is_none_or(|http3| fits(http3.max_header_list)),
                "http3 max_header_list is above four times max_head_bytes",
            )?;
        }
    }
    Ok(())
}

/// Whether what each listener with `http2` or `http3` can hold stays at most 16 MiB when every open stream also holds
/// the fields of its request and one chunk of its response as large as an upstream read (`upstream_max_head_bytes`, at
/// least 8 KiB, the size the connections to the upstreams read at once); the refusal is the sentence of the first that
/// is not.
pub(super) fn holds_fit(
    listeners: &[ListenerConfig],
    upstream_max_head_bytes: usize,
) -> Result<(), ConfigError> {
    let chunk = u64::try_from(upstream_max_head_bytes.max(8192)).ok();
    let fits =
        |max_streams: u32, send_buffer: usize, max_header_list: u32, connection_window: u32| {
            chunk.is_some_and(|chunk| {
                u64::try_from(send_buffer)
                    .ok()
                    .and_then(|buffer| buffer.checked_add(STREAM_OVERHEAD))
                    .and_then(|stream| stream.checked_add(chunk))
                    .and_then(|stream| stream.checked_add(u64::from(max_header_list)))
                    .and_then(|stream| stream.checked_mul(u64::from(max_streams)))
                    .and_then(|streams| streams.checked_add(u64::from(connection_window)))
                    .is_some_and(|hold| hold <= HTTP2_HOLD_HIGH)
            })
        };
    for listener in listeners {
        if let ListenerKind::Tls(tls) = &listener.kind {
            ensure(
                tls.http2.is_none_or(|h| {
                    fits(
                        h.max_streams,
                        h.send_buffer,
                        h.max_header_list,
                        h.connection_window,
                    )
                }),
                "http2 streams with their fields and a response chunk can hold more than 16 MiB",
            )?;
            ensure(
                tls.http3.is_none_or(|h| {
                    fits(
                        h.max_streams,
                        h.send_buffer,
                        h.max_header_list,
                        h.connection_window,
                    )
                }),
                "http3 streams with their fields and a response chunk can hold more than 16 MiB",
            )?;
        }
    }
    Ok(())
}

/// Whether the `max_unvalidated_handshakes` of all the listeners add up to less than `max_conns`, so that the
/// handshakes of clients whose address is not verified can never take every permit of the connections: at least one is
/// left for the clients that are verified and for TCP.
pub(super) fn unvalidated_fit(
    listeners: &[ListenerConfig],
    max_conns: usize,
) -> Result<(), ConfigError> {
    let sum: u64 = listeners
        .iter()
        .filter_map(|listener| match &listener.kind {
            ListenerKind::Tls(TlsConfig {
                http3: Some(http3), ..
            }) => Some(u64::from(http3.max_unvalidated_handshakes)),
            _ => None,
        })
        .sum();
    ensure(
        sum < super::bytes(max_conns),
        "http3 max_unvalidated_handshakes of the listeners add up to max_conns or more",
    )
}

/// The `acme` object of a certificate with these hosts. HTTP-01 cannot prove a wildcard name, so there is none.
pub(crate) fn certificate_acme(
    raw: RawCertificateAcme,
    hosts: &[String],
) -> Result<CertificateAcme, ConfigError> {
    ensure(
        (1..=MAX_RENEW_DAYS).contains(&raw.renew_before_days),
        "acme renew_before_days is not 1 to 60",
    )?;
    ensure(
        hosts.iter().all(|host| !host.starts_with("*.")),
        "a certificate with acme has a wildcard host",
    )?;
    Ok(CertificateAcme {
        renew_before_days: u32::try_from(raw.renew_before_days).unwrap_or(u32::MAX),
    })
}

/// The `tls` of a listener. `managed` tells that the file has `managed`, and then the listener has no certificate of
/// its own.
fn tls(raw: RawTls, managed: bool) -> Result<TlsConfig, ConfigError> {
    let min_version = match raw.min_version.as_str() {
        "1.2" => MinVersion::Tls12,
        "1.3" => MinVersion::Tls13,
        _ => return Err(ConfigError("tls min_version is not 1.2 or 1.3")),
    };
    let written = match (raw.certificates, managed) {
        (Some(written), false) => written,
        // The key is required here, as serde requires every key that is not optional.
        (None, false) => return Err(ConfigError("configuration has a missing key")),
        (Some(_), true) => {
            return Err(ConfigError(
                "a tls listener has certificates while the configuration has managed",
            ));
        }
        (None, true) => Vec::new(),
    };
    ensure(
        managed || (1..=MAX_CERTIFICATES).contains(&written.len()),
        "tls has no certificate or more than 16",
    )?;
    let mut certificates: Vec<CertificateConfig> = Vec::with_capacity(written.len());
    for Object(raw) in written {
        ensure(
            (1..=MAX_HOSTS).contains(&raw.hosts.len()),
            "a certificate has no host or more than 64",
        )?;
        for host in &raw.hosts {
            ensure(
                host_ok_for_tls(host),
                "a tls host is not a name, or * and a name",
            )?;
        }
        let acme = raw
            .acme
            .map(|Object(acme)| certificate_acme(acme, &raw.hosts))
            .transpose()?;
        certificates.push(CertificateConfig {
            cert_file: file(raw.cert_file)?,
            key_file: file(raw.key_file)?,
            hosts: raw.hosts,
            acme,
        });
    }
    let mut seen: Vec<&String> = certificates.iter().flat_map(|c| &c.hosts).collect();
    seen.sort();
    ensure(
        seen.windows(2).all(|pair| pair[0] != pair[1]),
        "a tls host is written twice in a listener",
    )?;
    Ok(TlsConfig {
        min_version,
        certificates,
        http2: raw.http2.map(|Object(raw)| http2(raw)).transpose()?,
        http3: raw.http3.map(|Object(raw)| http3(raw)).transpose()?,
    })
}

/// The `proxy_protocol` object: the networks of the load balancers, none of them every address.
fn proxy_protocol(raw: RawProxyProtocol) -> Result<ProxyProtocolConfig, ConfigError> {
    ensure(
        !raw.trusted_cidrs.is_empty(),
        "a listener proxy_protocol trusted_cidrs is empty",
    )?;
    let trusted_cidrs = networks(
        &raw.trusted_cidrs,
        "a listener proxy_protocol trusted_cidrs has more than 256 entries",
        "a listener proxy_protocol trusted_cidrs has an entry that is not a network",
    )?;
    ensure(
        trusted_cidrs.iter().all(|net| !net.is_everything()),
        "a listener proxy_protocol trusted_cidrs has a /0 network",
    )?;
    Ok(ProxyProtocolConfig { trusted_cidrs })
}

fn listener(raw: RawListener, managed: bool) -> Result<ListenerConfig, ConfigError> {
    let address = address(
        &raw.address,
        "a listener address is not an IP address and port",
        "a listener port is 0",
    )?;
    let kind = match (raw.tls, raw.redirect) {
        (Some(_), Some(_)) => return Err(ConfigError("a listener has both tls and redirect")),
        (Some(Object(raw)), None) => ListenerKind::Tls(tls(raw, managed)?),
        (None, Some(Object(raw))) => {
            ensure(
                (1..=65535).contains(&raw.https_port),
                "a redirect https_port is not 1 to 65535",
            )?;
            ListenerKind::Redirect {
                https_port: u16::try_from(raw.https_port).unwrap_or(u16::MAX),
            }
        }
        (None, None) => ListenerKind::Plain,
    };
    let proxy_protocol = raw
        .proxy_protocol
        .map(|Object(raw)| proxy_protocol(raw))
        .transpose()?;
    ensure(
        proxy_protocol.is_none()
            || !matches!(kind, ListenerKind::Tls(TlsConfig { http3: Some(_), .. })),
        "a listener with proxy_protocol has tls http3",
    )?;
    Ok(ListenerConfig {
        address,
        kind,
        proxy_protocol,
    })
}

/// Checks the `listeners` array of a file without `managed`.
pub(super) fn check(raw: Vec<Object<RawListener>>) -> Result<Vec<ListenerConfig>, ConfigError> {
    checked(raw, false)
}

/// Checks the `listeners` array of a file with `managed`: a TLS listener has no `certificates`, and its certificates
/// are left empty here.
pub(super) fn check_managed(
    raw: Vec<Object<RawListener>>,
) -> Result<Vec<ListenerConfig>, ConfigError> {
    checked(raw, true)
}

fn checked(
    raw: Vec<Object<RawListener>>,
    managed: bool,
) -> Result<Vec<ListenerConfig>, ConfigError> {
    ensure(
        (1..=MAX_LISTENERS).contains(&raw.len()),
        "listeners has no listener or more than 8",
    )?;
    let listeners = raw
        .into_iter()
        .map(|Object(raw)| listener(raw, managed))
        .collect::<Result<Vec<_>, _>>()?;
    for (at, first) in listeners.iter().enumerate() {
        ensure(
            listeners[at + 1..]
                .iter()
                .all(|second| !clash(first.address, second.address)),
            "two listeners have the same address, or one is an unspecified address at the port of the other",
        )?;
    }
    ensure(
        listeners
            .iter()
            .any(|l| matches!(l.kind, ListenerKind::Plain | ListenerKind::Tls(_))),
        "no listener is plain or has tls",
    )?;
    ensure(
        listeners
            .iter()
            .all(|l| !matches!(l.kind, ListenerKind::Redirect { .. }))
            || listeners
                .iter()
                .any(|l| matches!(l.kind, ListenerKind::Tls(_))),
        "a redirect listener needs a listener with tls",
    )?;
    Ok(listeners)
}

#[cfg(test)]
mod tests;
