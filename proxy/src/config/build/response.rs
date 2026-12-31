//! The inspection of responses: the `inspect_response` of a route, `proxy.inspect_response_body` and
//! `proxy.inspect_response_wait_ms`, and what they have to be consistent with (`consistent`).
//!
//! A route says `off`, `block` or `detect`. With `block` a response that the rules stop is not passed on; with
//! `detect` it is passed on and the rules only say what they found. The first bytes of a response body, as many as
//! `inspect_response_body` (1 KiB to 256 KiB, 16 KiB when left out), are held and inspected before the head of the
//! response is sent, for at most `inspect_response_wait_ms` (1 ms to 60 s, 3 s when left out) from the head of the
//! response; the rest goes on without being inspected. Only the engine Coraza reads a response.

use std::time::Duration;

use tukuyomi_kernel::Engine;
use tukuyomi_kernel::limits::{HEADER_TOTAL, RESPONSE_BODY};

use crate::config::{
    Address, AdminConfig, ConfigError, ForwardSettings, KernelSettings, ProxyConfig, STREAM_HOLD,
    bytes, ensure, within,
};

/// What a route does with the responses of its requests.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ResponseMode {
    /// They are not inspected.
    #[default]
    Off,
    /// A response that a rule stops is answered with the status of the rule, and the response of the upstream is
    /// dropped.
    Block,
    /// A response is passed on whatever the rules find; what they found is for the record.
    Detect,
}

impl ResponseMode {
    pub fn name(self) -> &'static str {
        match self {
            ResponseMode::Off => "off",
            ResponseMode::Block => "block",
            ResponseMode::Detect => "detect",
        }
    }
}

/// The `inspect_response` of a route.
pub(in crate::config) fn route_mode(text: &str) -> Result<ResponseMode, ConfigError> {
    match text {
        "off" => Ok(ResponseMode::Off),
        "block" => Ok(ResponseMode::Block),
        "detect" => Ok(ResponseMode::Detect),
        _ => Err(ConfigError(
            "a route inspect_response is not off, block or detect",
        )),
    }
}

/// The most bytes of a response body that are inspected: the limit of the kernel.
pub const BODY_MAX: usize = RESPONSE_BODY;
/// The first bytes inspected when `inspect_response_body` is left out.
const BODY_DEFAULT: usize = 16 * 1024;
const WAIT_DEFAULT_MS: u64 = 3000;
const WAIT_MAX_MS: u64 = 60_000;

/// What the inspection of a response costs the inspector, in milliseconds: a fixed part for the request that is
/// made for it, and a part for each KiB of the body. The second is the most that was measured (a page that holds
/// the words that the first rule of the SQL errors looks for) with some room.
const FIXED_MS: u64 = 2;
const KIB_MS: u64 = 3;

/// The two keys of `proxy`.
pub(in crate::config) fn proxy(
    body: Option<usize>,
    wait_ms: Option<u64>,
) -> Result<(usize, Duration), ConfigError> {
    let body = body.unwrap_or(BODY_DEFAULT);
    ensure(
        within(body, 1024, bytes(BODY_MAX)),
        "inspect_response_body is out of range",
    )?;
    let wait = wait_ms.unwrap_or(WAIT_DEFAULT_MS);
    ensure(
        (1..=WAIT_MAX_MS).contains(&wait),
        "inspect_response_wait_ms is out of range",
    )?;
    Ok((body, Duration::from_millis(wait)))
}

/// The most time one inspection of `body` bytes can take when `slots` of them run on `gomaxprocs` threads and the
/// others wait: the time of one, as many times as the slots take turns.
fn worst(body: usize, slots: usize, gomaxprocs: u16) -> Option<u64> {
    let one =
        FIXED_MS.checked_add(KIB_MS.checked_mul(u64::try_from(body.div_ceil(1024)).ok()?)?)?;
    let turns = u64::try_from(slots.div_ceil(usize::from(gomaxprocs.max(1)))).ok()?;
    one.checked_mul(turns)
}

/// The routes with `inspect_response` against the rest of the configuration. Nothing is asked when no route has it,
/// so a configuration that never names it is read as it was.
pub(crate) fn consistent(
    proxy: &ProxyConfig,
    kernel: &KernelSettings,
    forward: &ForwardSettings,
    admin: Option<&AdminConfig>,
) -> Result<(), ConfigError> {
    if !forward
        .routes
        .targets()
        .any(|route| route.inspect_response != ResponseMode::Off)
    {
        return Ok(());
    }
    let config = &kernel.0;
    ensure(
        proxy.inspect_response_wait <= proxy.request_total,
        "inspect_response_wait_ms is above request_total_ms",
    )?;
    // The bytes of the response that are held, and the kernel's copy of them, come on top of what a request holds.
    let request = bytes(proxy.inspect_body)
        .checked_mul(2)
        .and_then(|n| n.checked_add(bytes(HEADER_TOTAL)))
        .and_then(|n| n.checked_add(bytes(STREAM_HOLD)));
    let low =
        request.and_then(|n| n.checked_add(bytes(proxy.inspect_response_body).checked_mul(2)?));
    ensure(
        low.is_some_and(|low| bytes(proxy.max_buffered_bytes) >= low),
        "max_buffered_bytes is below what a request and its response hold",
    )?;
    ensure(
        worst(proxy.inspect_response_body, config.slots, config.gomaxprocs)
            .and_then(|worst| worst.checked_mul(2))
            .is_some_and(|need| u128::from(need) <= config.verdict_wait.as_millis()),
        "inspect_response_body is too long for verdict_wait_ms",
    )?;
    // A route that goes to the admin process would answer with the attacks that its screens show.
    if let Some(admin) = admin {
        for route in forward.routes.targets() {
            let group = &forward.groups[route.group];
            ensure(
                route.inspect_response == ResponseMode::Off
                    || !group.servers.iter().any(|server| {
                        matches!(server.address, Address::Literal(address) if address == admin.listen)
                    }),
                "a route has inspect_response and a server at the address of the admin process",
            )?;
        }
    }
    Ok(())
}

/// The checks of one route that need its group and the kernel: only the engine Coraza reads a response, a route with a
/// `stream` is not held, and the responses need `kernel.response_queue`.
pub(in crate::config) fn route(
    mode: ResponseMode,
    engine: Engine,
    stream: bool,
    kernel: &KernelSettings,
) -> Result<(), ConfigError> {
    if mode == ResponseMode::Off {
        return Ok(());
    }
    ensure(
        engine == Engine::Coraza,
        "a route has inspect_response while its upstream has the engine modsecurity",
    )?;
    ensure(!stream, "a route has inspect_response and a stream")?;
    ensure(
        kernel.response_queue() > 0,
        "a route has inspect_response while kernel.response_queue is 0",
    )
}
