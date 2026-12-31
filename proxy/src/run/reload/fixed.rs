//! The values of the configuration that a running proxy does not change when it reads the file again.
//!
//! They are the sizes and the times that the main loop, the byte budget and the driver took at the start
//! (`proxy.max_conns`, `max_buffered_bytes`, `drive_slice_ms`, `ready_wait_ms`, `stop_inspect_ms` and
//! `stop_wait_ms`), `proxy.socket_activation`, and the objects that the other processes read from the same file when
//! they start: `records` (everything but its `keep`, which each setup has of its own), `capture` (everything but its
//! `requests`, which each setup has of its own), `status`, `admin`, the `host` of `admin.route` (the admin process
//! takes `admin.origin` once and is never told of another host; the certificate and the access list of the route may
//! change), `rules.store`, `managed` (whether it is there, and its `dir`; the version it reads may change), `kernel`,
//! `reputation_store` (whether it is there, its `dir`, `max_age_ms`, `exempt_cidrs` and `feed`) and `notifications`
//! (the process that sends them reads the file once). A file that has another value for one of them is refused whole,
//! and the refusal names the first of them, in this order, by its place in the file. It never shows a value.
//!
//! The listeners are not among them: a file may add, remove and reorder them (see `config`). The exception is a file
//! with `proxy.socket_activation` true. Its sockets are the service manager's, so the set of the addresses of the
//! listeners is fixed too (`proxy.listeners`, right after `proxy.socket_activation`); their order is not.

use std::net::SocketAddr;
use std::time::Duration;

use crate::config::{
    AdminConfig, Capture, CaptureMode, Keep, KernelSettings, Loaded, ManagedConfig, Notifications,
    Records, ReputationStore, StatusConfig, StoreConfig, addresses,
};

/// The values of one configuration file that a reading of the file again may not change.
pub(in crate::run) struct Fixed {
    max_conns: usize,
    max_buffered_bytes: usize,
    drive_slice: Duration,
    ready_wait: Duration,
    stop_inspect: Duration,
    stop_wait: Duration,
    socket_activation: bool,
    /// The addresses of the listeners, sorted, when `socket_activation` is true: the sockets are the service manager's,
    /// so none is added or left out while the proxy runs. Empty otherwise, where the listeners may change.
    listening: Vec<SocketAddr>,
    /// With `keep` made the same in every file, so that a file that differs in nothing else is the same.
    records: Option<Records>,
    /// With `requests` made the same in every file, for the same reason.
    capture: Option<Capture>,
    status: Option<StatusConfig>,
    admin: Option<AdminConfig>,
    admin_host: Option<String>,
    store: StoreConfig,
    managed: Option<ManagedConfig>,
    kernel: KernelSettings,
    reputation_store: Option<ReputationStore>,
    notifications: Option<Notifications>,
}

impl Fixed {
    /// The values of `loaded`.
    pub(in crate::run) fn of(loaded: &Loaded) -> Fixed {
        let proxy = &loaded.proxy;
        Fixed {
            max_conns: proxy.max_conns,
            max_buffered_bytes: proxy.max_buffered_bytes,
            drive_slice: proxy.drive_slice,
            ready_wait: proxy.ready_wait,
            stop_inspect: proxy.stop_inspect,
            stop_wait: proxy.stop_wait,
            socket_activation: proxy.socket_activation,
            listening: if proxy.socket_activation {
                let mut listening = addresses(&proxy.listeners);
                listening.sort();
                listening
            } else {
                Vec::new()
            },
            records: loaded.records.clone().map(|records| Records {
                keep: Keep::BestEffort,
                ..records
            }),
            capture: loaded.capture.clone().map(|capture| Capture {
                requests: CaptureMode::Off,
                ..capture
            }),
            status: loaded.status,
            admin: loaded.admin.clone(),
            admin_host: loaded.admin_route.as_ref().map(|route| route.host.clone()),
            store: loaded.store.clone(),
            managed: loaded.managed.clone(),
            kernel: loaded.kernel.clone(),
            reputation_store: loaded.reputation_store.clone(),
            notifications: loaded.notifications.clone(),
        }
    }

    /// The `kernel.response_queue`: the permits of the responses are made once, with the kernel.
    pub(in crate::run) fn response_queue(&self) -> usize {
        self.kernel.response_queue()
    }

    /// The first key, in the order of the module comment, that has another value in `other` than here.
    pub(in crate::run) fn first_difference(&self, other: &Fixed) -> Option<&'static str> {
        [
            ("proxy.max_conns", self.max_conns == other.max_conns),
            (
                "proxy.max_buffered_bytes",
                self.max_buffered_bytes == other.max_buffered_bytes,
            ),
            (
                "proxy.drive_slice_ms",
                self.drive_slice == other.drive_slice,
            ),
            ("proxy.ready_wait_ms", self.ready_wait == other.ready_wait),
            (
                "proxy.stop_inspect_ms",
                self.stop_inspect == other.stop_inspect,
            ),
            ("proxy.stop_wait_ms", self.stop_wait == other.stop_wait),
            (
                "proxy.socket_activation",
                self.socket_activation == other.socket_activation,
            ),
            ("proxy.listeners", self.listening == other.listening),
            ("records", self.records == other.records),
            ("capture", self.capture == other.capture),
            ("status", self.status == other.status),
            ("admin", self.admin == other.admin),
            ("admin.route.host", self.admin_host == other.admin_host),
            ("rules.store", self.store == other.store),
            ("managed", self.managed == other.managed),
            ("kernel", self.kernel == other.kernel),
            (
                "reputation_store",
                self.reputation_store == other.reputation_store,
            ),
            ("notifications", self.notifications == other.notifications),
        ]
        .into_iter()
        .find_map(|(key, same)| (!same).then_some(key))
    }
}

#[cfg(test)]
mod tests;
