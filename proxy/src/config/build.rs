//! The check of the main file once it is read: `build` takes the values of every object, checks them in the order that
//! the documentation of `config` gives, the first broken rule being the refusal, and makes the `Built` of them.

use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::time::Duration;

use tukuyomi_kernel::limits::{BODY, HEADER_TOTAL};

use super::listeners::{self, status};

pub(super) mod capture;
pub(super) mod notifications;
pub(super) mod response;

use super::{
    Built, ConfigError, GIB, KIB, MAX_CONN_MS, MAX_MS, MAX_STORE_DIR, MIB, MainFile, Object,
    ProxyConfig, RawFile, RawRules, Routing, STREAM_HOLD, StoreConfig, acme, addresses, admin,
    bytes, clean_abs, ensure, forward, kernel, millis, networks, places, policy, records,
    reputation_at, uses_countries, within,
};

pub(super) fn build(file: RawFile, sha256: [u8; 32]) -> Result<Built, ConfigError> {
    let RawFile {
        proxy: Object(p),
        forward: Object(f),
        kernel: Object(k),
        rules: Object(RawRules { store: Object(s) }),
        acme: a,
        status: st,
        records: rec,
        access: ac,
        rate_limit: rl,
        host_policies: hp,
        expose_waf_debug_headers: ex,
        block_response: br,
        upstream_error_response: ue,
        geo: ge,
        admin: ad,
        managed: m,
        reputation_store: rs,
        reputation: rp,
        notifications: nt,
        capture: cp,
    } = file;
    // The routing of a file with `managed` is in its version. Without `managed`, the three keys of the routing are
    // required, and a missing one is found before any value is checked, as serde finds a missing key that is not
    // optional.
    let versioned = m.is_some();
    ensure(
        versioned || f.routes_written() == Some(true),
        "configuration has a missing key",
    )?;
    let listeners = if versioned {
        listeners::check_managed(p.listeners)?
    } else {
        listeners::check(p.listeners)?
    };
    ensure(within(p.max_conns, 1, 65536), "max_conns is out of range")?;
    listeners::unvalidated_fit(&listeners, p.max_conns)?;
    ensure(
        within(p.max_head_bytes, 1024, 32768),
        "max_head_bytes is out of range",
    )?;
    listeners::header_lists_fit(&listeners, p.max_head_bytes)?;
    ensure(within(p.max_body, KIB, 4 * GIB), "max_body is out of range")?;
    ensure(
        within(p.inspect_body, KIB, BODY),
        "inspect_body is out of range",
    )?;
    ensure(
        p.inspect_body <= p.max_body,
        "inspect_body is above max_body",
    )?;
    // The wire holds the framing of a chunked body besides the body.
    let wire_high = bytes(p.max_body)
        .checked_mul(2)
        .and_then(|n| n.checked_add(4 * MIB));
    ensure(
        wire_high.is_some_and(|high| within(p.max_body_wire, bytes(p.max_body), high)),
        "max_body_wire is out of range",
    )?;
    let (inspect_response_body, inspect_response_wait) =
        response::proxy(p.inspect_response_body, p.inspect_response_wait_ms)?;
    // One request holds the inspected bytes, the kernel's copy of them with the fields, and the piece of the rest of
    // the body that is on its way.
    let one_request = bytes(p.inspect_body)
        .checked_mul(2)
        .and_then(|n| n.checked_add(bytes(HEADER_TOTAL)))
        .and_then(|n| n.checked_add(bytes(STREAM_HOLD)));
    ensure(
        one_request.is_some_and(|low| within(p.max_buffered_bytes, low, 4 * GIB)),
        "max_buffered_bytes is out of range",
    )?;
    ensure(
        within(p.upstream_max_headers, 1, 1024),
        "upstream_max_headers is out of range",
    )?;
    ensure(
        within(p.upstream_max_head_bytes, 8192, MIB),
        "upstream_max_head_bytes is out of range",
    )?;
    listeners::holds_fit(&listeners, p.upstream_max_head_bytes)?;
    let head_wire_low = bytes(p.upstream_max_head_bytes.max(8192)).checked_mul(2);
    ensure(
        head_wire_low.is_some_and(|low| within(p.upstream_head_wire, low, 4 * MIB)),
        "upstream_head_wire is out of range",
    )?;
    let drive_slice = millis(p.drive_slice_ms, "drive_slice_ms is out of range")?;
    let ready_wait = millis(p.ready_wait_ms, "ready_wait_ms is out of range")?;
    let head_read = millis(p.head_read_ms, "head_read_ms is out of range")?;
    let body_read = millis(p.body_read_ms, "body_read_ms is out of range")?;
    let inspect_wait = millis(p.inspect_wait_ms, "inspect_wait_ms is out of range")?;
    let upstream_connect = millis(p.upstream_connect_ms, "upstream_connect_ms is out of range")?;
    let upstream_header = millis(p.upstream_header_ms, "upstream_header_ms is out of range")?;
    let request_total = millis(p.request_total_ms, "request_total_ms is out of range")?;
    let response_idle = millis(p.response_idle_ms, "response_idle_ms is out of range")?;
    ensure(
        (1..=MAX_CONN_MS).contains(&p.conn_total_ms),
        "conn_total_ms is out of range",
    )?;
    let conn_total = Duration::from_millis(p.conn_total_ms);
    let stop_inspect = millis(p.stop_inspect_ms, "stop_inspect_ms is out of range")?;
    let stop_wait = millis(p.stop_wait_ms, "stop_wait_ms is out of range")?;
    ensure(
        p.keepalive_timeout_ms <= MAX_MS,
        "keepalive_timeout_ms is out of range",
    )?;
    let keepalive_timeout = Duration::from_millis(p.keepalive_timeout_ms);
    ensure(
        within(p.keepalive_requests, 1, 1_000_000),
        "keepalive_requests is out of range",
    )?;
    let keepalive_time = millis(p.keepalive_time_ms, "keepalive_time_ms is out of range")?;
    let lingering_time = millis(p.lingering_time_ms, "lingering_time_ms is out of range")?;
    let lingering_timeout = millis(
        p.lingering_timeout_ms,
        "lingering_timeout_ms is out of range",
    )?;
    ensure(
        within(p.lingering_bytes, 1, 4 * MIB),
        "lingering_bytes is out of range",
    )?;
    let trusted_proxies = networks(
        &p.trusted_proxies,
        "trusted_proxies has more than 256 entries",
        "trusted_proxies has an entry that is not a network",
    )?;
    ensure(
        within(p.upstream_keepalive, 0, 1024),
        "upstream_keepalive is out of range",
    )?;
    let upstream_keepalive_timeout = millis(
        p.upstream_keepalive_timeout_ms,
        "upstream_keepalive_timeout_ms is out of range",
    )?;
    ensure(
        within(p.upstream_keepalive_requests, 1, 1_000_000),
        "upstream_keepalive_requests is out of range",
    )?;

    let status = status::check(st, &listeners)?;
    // A server may not be at an address the proxy listens on, the one of the status listener included.
    let mut bound = addresses(&listeners);
    bound.extend(status.map(|status| status.listen));
    // The kernel values are checked before the groups, whose engines are checked against them.
    ensure(s.kind == "file", "rules store kind is not supported")?;
    let dir = PathBuf::from(s.dir);
    ensure(
        clean_abs(&dir),
        "rules store dir is not an absolute clean path",
    )?;
    ensure(
        dir.as_os_str().as_bytes().len() <= MAX_STORE_DIR,
        "rules store dir is over 3840 bytes",
    )?;
    let kernel = kernel::settings(k, &dir)?;
    // With `managed`, the routing is checked with the version (see `managed::version`).
    let (forward, resolve_timeout) = if versioned {
        (None, forward::timeout_only(f)?)
    } else {
        let forward = forward::check(f, &bound, p.max_body, &kernel)?;
        let timeout = forward.resolve_timeout;
        (Some(forward), timeout)
    };
    let managed = m.map(|Object(raw)| places::managed_dir(raw)).transpose()?;

    let records = records::check(rec)?;
    if let Some(forward) = &forward {
        records::consistent(records.as_ref(), forward)?;
    }
    let capture = capture::check(cp)?;
    if let Some(forward) = &forward {
        capture::consistent(capture.as_ref(), forward)?;
    }
    ensure(
        managed.is_none() || (ac.is_none() && rl.is_none()),
        "the configuration has access or rate_limit while it has managed",
    )?;
    ensure(
        managed.is_none() || hp.is_none(),
        "the configuration has host_policies while it has managed",
    )?;
    ensure(
        managed.is_none() || ex.is_none(),
        "the configuration has expose_waf_debug_headers while it has managed",
    )?;
    ensure(
        managed.is_none() || br.is_none(),
        "the configuration has block_response while it has managed",
    )?;
    ensure(
        managed.is_none() || ue.is_none(),
        "the configuration has upstream_error_response while it has managed",
    )?;
    ensure(
        managed.is_none() || rp.is_none(),
        "the configuration has reputation while it has managed",
    )?;
    let reputation_store = rs
        .map(|Object(raw)| policy::reputation_store(raw))
        .transpose()?;
    let policy = policy::check(ac, rl, hp, ex, br, ue, rp, ge)?;
    if let Some(forward) = &forward {
        ensure(
            policy.geo.is_some() || !uses_countries(&policy, forward),
            "access has a list of countries while geo is left out",
        )?;
    }
    ensure(
        reputation_store.is_some() || reputation_at(&policy).is_none(),
        "reputation is enabled while reputation_store is left out",
    )?;
    // Unlike the status listener, the admin process may be the server of an upstream: `bound` above does not hold
    // its address.
    let (admin, admin_route) = admin::check(ad, &listeners, status, versioned)?;
    ensure(
        policy.geo.is_some()
            || !admin_route
                .as_ref()
                .is_some_and(|r| r.access.has_countries()),
        "access has a list of countries while geo is left out",
    )?;
    let acme = acme::check(a, &listeners, admin_route.as_ref(), versioned)?;
    let notifications = notifications::check(nt, status.is_some())?;
    places::separate(
        &dir,
        records.as_ref(),
        capture.as_ref(),
        admin.as_ref(),
        managed.as_ref(),
        acme.as_ref(),
        admin_route.as_ref(),
        reputation_store.as_ref(),
        &kernel,
    )?;
    if notifications.is_some()
        || reputation_store
            .as_ref()
            .is_some_and(|store| store.feed.is_some())
        || admin
            .as_ref()
            .is_some_and(|admin| admin.acme_socket.is_some() || admin.reputation_socket.is_some())
    {
        places::delivery(
            notifications.as_ref(),
            &places::Others {
                rules: &dir,
                kernel: &kernel,
                records: records.as_ref(),
                capture: capture.as_ref(),
                admin: admin.as_ref(),
                managed: managed.as_ref(),
                acme: acme.as_ref(),
                route: admin_route.as_ref(),
                geo: policy.geo.as_ref(),
                listeners: &listeners,
                forward: forward.as_ref(),
                reputation: reputation_store.as_ref(),
            },
        )?;
    }

    let proxy = ProxyConfig {
        listeners,
        max_conns: p.max_conns,
        max_head_bytes: p.max_head_bytes,
        max_body: p.max_body,
        inspect_body: p.inspect_body,
        inspect_response_body,
        inspect_response_wait,
        max_body_wire: p.max_body_wire,
        max_buffered_bytes: p.max_buffered_bytes,
        upstream_max_headers: p.upstream_max_headers,
        upstream_max_head_bytes: p.upstream_max_head_bytes,
        upstream_head_wire: p.upstream_head_wire,
        drive_slice,
        ready_wait,
        head_read,
        body_read,
        inspect_wait,
        upstream_connect,
        upstream_header,
        request_total,
        response_idle,
        conn_total,
        stop_inspect,
        stop_wait,
        keepalive_timeout,
        keepalive_requests: p.keepalive_requests,
        keepalive_time,
        lingering_time,
        lingering_timeout,
        lingering_bytes: p.lingering_bytes,
        trusted_proxies,
        upstream_keepalive: p.upstream_keepalive,
        upstream_keepalive_timeout,
        upstream_keepalive_requests: p.upstream_keepalive_requests,
        socket_activation: p.socket_activation.unwrap_or(false),
    };
    kernel::relations(&proxy, &kernel)?;
    if let Some(forward) = &forward {
        response::consistent(&proxy, &kernel, forward, admin.as_ref())?;
    }

    let main = MainFile {
        proxy,
        kernel,
        store: StoreConfig::File { dir },
        acme,
        status,
        records,
        admin,
        admin_route,
        managed,
        reputation_store,
        notifications,
        capture,
        sha256,
    };
    let routing = match forward {
        Some(forward) => Routing::Own(forward),
        None => Routing::Managed { resolve_timeout },
    };
    Ok(Built {
        main,
        policy,
        routing,
    })
}
