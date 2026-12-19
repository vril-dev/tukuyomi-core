//! Where one attempt goes: the URL turned into a name and an address that are good to connect to.
//!
//! The URL is `https` and nothing else, at the port 443, which the file of the URL may leave out. It is read once
//! (`Endpoint::parse`): the authority, the target of the request and the name that the certificate is checked for
//! all come from that one reading. A host that is an IP address has to be written in full (four decimal parts for IPv4,
//! brackets for IPv6, no zone, an IPv4-mapped address as the IPv4 address that it holds, everywhere it is used); a name
//! has to be one that a server name can be (as a name of the admin route has to be), and one that the system reads as
//! a number (`0x7f.1`) is no more than a name that leads to the address that it is, which is looked at as every
//! address is.
//!
//! The address is made for each attempt (`Endpoint::address`). A name is looked up once, on a thread of the blocking
//! pool, behind the one slot of a `Lookup`, which stays taken while the system looks, so a name that is slow to answer
//! cannot pile threads up: the attempt that finds the slot taken is over at once, and so is the one whose time runs out.
//! The addresses that come back (at most 16) are all looked at, and when one of them is an address that is not sent to
//! the attempt connects to none: a name that has one good address and one that is inside the network of the host is
//! the way to a request of a stranger to that network. The attempt connects to the first of them, as an address, never
//! as a name, so nothing is looked up again after the check.
//!
//! The addresses that are not sent to are those of the special-purpose ranges (private, loopback, link-local,
//! multicast, documentation and the rest, as the reputation list keeps them out of a block), the part of IPv6 that is
//! not global unicast (`2000::/3`), `2002::/16` (the way of IPv4 through 6to4), and an address and port that the proxy,
//! its status listener or the admin process listens on. An address that is the host's own on the public side cannot be
//! told from the configuration; the rules of the host's firewall hold the rest of that boundary.

use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::str::FromStr;
use std::sync::Arc;

use http::Uri;
use rustls::pki_types::ServerName;
use tokio::sync::Semaphore;
use tokio::time::{Instant, timeout_at};

use super::Fault;
use crate::config::{MainFile, addresses, host_ok_for_tls, same};
use crate::forward::tls::dns_name;
use crate::policy::special::is_special_purpose;

/// The longest URL in bytes.
pub(super) const MAX_URL: usize = 2048;
/// The one port that is sent to.
const PORT: u16 = 443;
/// The most addresses a name may have.
const MAX_ADDRESSES: usize = 16;

/// A URL that cannot be sent to. It says nothing of the URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Invalid;

enum Host {
    Ip(IpAddr),
    /// A name in lower case.
    Name(String),
}

/// A URL, read once. It shows nothing of itself, not even by `Debug`.
pub(super) struct Endpoint {
    host: Host,
    /// The host and the port as the `Host` field has them.
    authority: String,
    /// The path and the query of the request line.
    target: String,
    name: ServerName<'static>,
}

impl fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Endpoint(..)")
    }
}

impl Endpoint {
    /// The URL in `text`, the content of its file.
    pub(super) fn parse(text: &[u8]) -> Result<Endpoint, Invalid> {
        if !(1..=MAX_URL).contains(&text.len())
            || !text.iter().all(|b| (0x21..=0x7e).contains(b))
            || text.contains(&b'\\')
            || text.contains(&b'#')
        {
            return Err(Invalid);
        }
        let text = std::str::from_utf8(text).map_err(|_| Invalid)?;
        let rest = text.strip_prefix("https://").ok_or(Invalid)?;
        let (written, tail) = rest.split_at(rest.find(['/', '?']).unwrap_or(rest.len()));
        if written.is_empty() || written.contains('@') {
            return Err(Invalid);
        }
        let (host, authority) = host_of(written)?;
        let target = target_of(tail)?;
        // The URL has to be one that the HTTP types read as well, with the authority that was read here.
        let uri: Uri = text.parse().map_err(|_| Invalid)?;
        if uri.authority().map(|a| a.as_str().to_ascii_lowercase())
            != Some(written.to_ascii_lowercase())
        {
            return Err(Invalid);
        }
        let name = match &host {
            Host::Ip(ip) => ServerName::IpAddress((*ip).into()),
            Host::Name(name) => dns_name(name).ok_or(Invalid)?,
        };
        Ok(Endpoint {
            host,
            authority,
            target,
            name,
        })
    }

    /// The `Host` of the request.
    pub(super) fn authority(&self) -> &str {
        &self.authority
    }

    /// The path and the query of the request line.
    pub(super) fn target(&self) -> &str {
        &self.target
    }

    /// The name that the certificate of the other end is checked for: the name of the URL, or its address.
    pub(super) fn name(&self) -> &ServerName<'static> {
        &self.name
    }

    /// The address that a URL written as an IP address has, so that a process can refuse it before it starts.
    pub(super) fn literal(&self) -> Option<IpAddr> {
        match self.host {
            Host::Ip(ip) => Some(ip),
            Host::Name(_) => None,
        }
    }

    /// The address to connect to now: the URL's own, or the first of the addresses of its name, found before
    /// `deadline`. `own` are the addresses that the proxy and its helpers listen on. The check of the addresses is
    /// that of the head of this file.
    pub(super) async fn address(
        &self,
        lookup: &Lookup,
        own: &[SocketAddr],
        deadline: Instant,
    ) -> Result<SocketAddr, Fault> {
        let found: Vec<IpAddr> = match &self.host {
            Host::Ip(ip) => vec![*ip],
            Host::Name(name) => lookup.addresses(name, deadline).await?,
        };
        let first = found.first().copied().ok_or(Fault::Dns)?;
        if found.len() > MAX_ADDRESSES || found.iter().any(|ip| refused(*ip, own)) {
            return Err(Fault::Address);
        }
        Ok(SocketAddr::new(first, PORT))
    }
}

/// The addresses that the proxy listens on, those of the status listener and of the admin process.
pub(super) fn own_addresses(main: &MainFile) -> Vec<SocketAddr> {
    let mut own = addresses(&main.proxy.listeners);
    own.extend(main.status.map(|status| status.listen));
    own.extend(main.admin.as_ref().map(|admin| admin.listen));
    own
}

/// Whether an address is one that is not sent to.
pub(super) fn refused(ip: IpAddr, own: &[SocketAddr]) -> bool {
    let ip = ip.to_canonical();
    if is_special_purpose(ip) {
        return true;
    }
    if let IpAddr::V6(v6) = ip {
        let first = v6.segments()[0];
        // Only global unicast is sent to, and not the way of 6to4, which carries an IPv4 address inside.
        if first & 0xe000 != 0x2000 || first == 0x2002 {
            return true;
        }
    }
    let to = SocketAddr::new(ip, PORT);
    own.iter().any(|listening| same(*listening, to))
}

/// The host and the authority of a URL: its address or its name in lower case, and the text of the `Host` field.
fn host_of(authority: &str) -> Result<(Host, String), Invalid> {
    if let Some(inside) = authority.strip_prefix('[') {
        let (address, after) = inside.split_once(']').ok_or(Invalid)?;
        let address = Ipv6Addr::from_str(address).map_err(|_| Invalid)?;
        let port = port_of(after)?;
        // An address that is a mapped one is the IPv4 address that it holds: the check, the connection, the name that
        // the certificate is checked for and the `Host` are made of the same one.
        return Ok(match IpAddr::V6(address).to_canonical() {
            IpAddr::V4(v4) => (Host::Ip(IpAddr::V4(v4)), format!("{v4}{port}")),
            ip => (Host::Ip(ip), format!("[{address}]{port}")),
        });
    }
    let end = authority.find(':').unwrap_or(authority.len());
    let (host, after) = authority.split_at(end);
    let port = port_of(after)?;
    let host = host.to_ascii_lowercase();
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        // A number: only the full form of four decimal parts, which the standard library reads strictly.
        let address = Ipv4Addr::from_str(&host).map_err(|_| Invalid)?;
        return Ok((Host::Ip(IpAddr::V4(address)), format!("{host}{port}")));
    }
    if host.starts_with("*.") || !host_ok_for_tls(&host) {
        return Err(Invalid);
    }
    Ok((Host::Name(host.clone()), format!("{host}{port}")))
}

/// What follows the host: nothing, or `:443` and no other form of the port (not `:`, not `:0443`).
fn port_of(after: &str) -> Result<&'static str, Invalid> {
    match after {
        "" => Ok(""),
        ":443" => Ok(":443"),
        _ => Err(Invalid),
    }
}

/// The path and the query that follow the authority, as the request line has them: an empty path is `/`. A `%` has to
/// be followed by two hexadecimal digits, and nothing is decoded or put in another form.
fn target_of(tail: &str) -> Result<String, Invalid> {
    let bytes = tail.as_bytes();
    let escapes = bytes.iter().enumerate().all(|(at, &b)| {
        b != b'%'
            || bytes
                .get(at + 1..at + 3)
                .is_some_and(|two| two.iter().all(u8::is_ascii_hexdigit))
    });
    if !escapes {
        return Err(Invalid);
    }
    Ok(match tail.as_bytes().first() {
        None => "/".to_owned(),
        Some(b'?') => format!("/{tail}"),
        Some(_) => tail.to_owned(),
    })
}

/// The lookup of a name: the system's, or a stand-in that a test gives.
pub(super) type Resolve = fn(&str) -> io::Result<Vec<SocketAddr>>;

/// The one slot for looking up a name, and the lookup.
pub(super) struct Lookup {
    slot: Arc<Semaphore>,
    resolve: Resolve,
}

impl Lookup {
    pub(super) fn new(resolve: Resolve) -> Lookup {
        Lookup {
            slot: Arc::new(Semaphore::new(1)),
            resolve,
        }
    }

    /// The lookup of the system.
    pub(super) fn system() -> Lookup {
        Lookup::new(system)
    }

    /// The addresses of `name`, found before `deadline`: one call of the lookup, at most one more than the most that
    /// is sent to are kept, in the order they came. An address that needs a zone is no address that can be sent to.
    async fn addresses(&self, name: &str, deadline: Instant) -> Result<Vec<IpAddr>, Fault> {
        // The slot goes into the thread of the lookup and is given back when the system is done, not when this
        // attempt is: a name that never answers keeps the slot and the next attempt ends at once.
        let permit = self
            .slot
            .clone()
            .try_acquire_owned()
            .map_err(|_| Fault::Dns)?;
        let (resolve, name) = (self.resolve, name.to_owned());
        let task = tokio::task::spawn_blocking(move || {
            let found = resolve(&name);
            drop(permit);
            found
        });
        let found = match timeout_at(deadline, task).await {
            Ok(Ok(Ok(found))) => found,
            Ok(Ok(Err(_))) => return Err(Fault::Dns),
            Ok(Err(_)) => return Err(Fault::Local),
            Err(_) => return Err(Fault::Timeout),
        };
        let mut addresses = Vec::new();
        for found in found.into_iter().take(MAX_ADDRESSES + 1) {
            match found {
                SocketAddr::V6(v6) if v6.scope_id() != 0 => return Err(Fault::Address),
                other => addresses.push(other.ip().to_canonical()),
            }
        }
        Ok(addresses)
    }
}

fn system(name: &str) -> io::Result<Vec<SocketAddr>> {
    (name, PORT)
        .to_socket_addrs()
        .map(|found| found.take(MAX_ADDRESSES + 1).collect())
}

#[cfg(test)]
mod tests;
