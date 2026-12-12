//! The addresses that are not reachable from the Internet, which a program of this proxy must not take for the address
//! of a host out there: the list of addresses to turn away never turns one of them away (see `reputation`), and an
//! address of a notification is not one of them (see `run::delivery`). The set is fixed: it is not changed by the
//! configuration.
//!
//! It is the ranges of the registries of special-purpose addresses of IANA for IPv4 (as of 2026-12-08) and for IPv6
//! (as of 2025-10-09) whose "Globally Reachable" value is False, with the multicast ranges and the ranges that were
//! given up (the site-local range of IPv6, the reserved top of IPv4). The ranges of these registries that are
//! reachable from outside (for example AS112, AMT, 6to4 relays and NAT64 of the Internet) are not in it. This is not
//! the `unnamed` of `country`, which finds the addresses that no country is given to.
//!
//! An IPv4-mapped IPv6 address is the IPv4 address it holds, as everywhere in the proxy.

use std::net::IpAddr;

/// The IPv4 ranges as the first address and the length of the prefix.
const V4: [(u32, u32); 14] = [
    (0x0000_0000, 8),  // 0.0.0.0/8, this network
    (0x0a00_0000, 8),  // 10.0.0.0/8, private
    (0x6440_0000, 10), // 100.64.0.0/10, shared address space
    (0x7f00_0000, 8),  // 127.0.0.0/8, loopback
    (0xa9fe_0000, 16), // 169.254.0.0/16, link local
    (0xac10_0000, 12), // 172.16.0.0/12, private
    (0xc000_0000, 24), // 192.0.0.0/24, protocol assignments
    (0xc000_0200, 24), // 192.0.2.0/24, documentation
    (0xc058_6300, 24), // 192.88.99.0/24, the former 6to4 relays
    (0xc0a8_0000, 16), // 192.168.0.0/16, private
    (0xc612_0000, 15), // 198.18.0.0/15, benchmarking
    (0xc633_6400, 24), // 198.51.100.0/24, documentation
    (0xcb00_7100, 24), // 203.0.113.0/24, documentation
    (0xe000_0000, 3),  // 224.0.0.0/3, multicast and the reserved top
];

/// The IPv6 ranges as the first address and the length of the prefix.
const V6: [(u128, u32); 11] = [
    (0x0000_0000_0000_0000_0000_0000_0000_0000, 127), // ::/127, unspecified and loopback
    (0x0064_ff9b_0001_0000_0000_0000_0000_0000, 48),  // 64:ff9b:1::/48, local NAT64
    (0x0100_0000_0000_0000_0000_0000_0000_0000, 63),  // 100::/63, discard and dummy
    (0x2001_0000_0000_0000_0000_0000_0000_0000, 23),  // 2001::/23, protocol assignments
    (0x2001_0db8_0000_0000_0000_0000_0000_0000, 32),  // 2001:db8::/32, documentation
    (0x3fff_0000_0000_0000_0000_0000_0000_0000, 20),  // 3fff::/20, documentation
    (0x5f00_0000_0000_0000_0000_0000_0000_0000, 16),  // 5f00::/16, segment routing
    (0xfc00_0000_0000_0000_0000_0000_0000_0000, 7),   // fc00::/7, unique local
    (0xfe80_0000_0000_0000_0000_0000_0000_0000, 10),  // fe80::/10, link local
    (0xfec0_0000_0000_0000_0000_0000_0000_0000, 10),  // fec0::/10, site local, given up
    (0xff00_0000_0000_0000_0000_0000_0000_0000, 8),   // ff00::/8, multicast
];

/// The last address of the IPv4 range that starts at `first`.
fn last_v4(first: u32, prefix: u32) -> u32 {
    first | u32::MAX.checked_shr(prefix).unwrap_or(0)
}

/// The last address of the IPv6 range that starts at `first`.
fn last_v6(first: u128, prefix: u32) -> u128 {
    first | u128::MAX.checked_shr(prefix).unwrap_or(0)
}

/// Whether `ip` is in the set. An IPv4-mapped IPv6 address is looked at as the IPv4 address it holds.
pub fn is_special_purpose(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => covers_v4(u32::from(v4), u32::from(v4)),
        IpAddr::V6(v6) => covers_v6(u128::from(v6), u128::from(v6)),
    }
}

/// Whether every address from `lo` to `hi` (both included) of IPv4 is in the set. The ranges do not overlap, and
/// two that meet are as one.
pub(super) fn covers_v4(lo: u32, hi: u32) -> bool {
    let mut at = lo;
    loop {
        let Some(end) = V4
            .iter()
            .map(|&(first, prefix)| (first, last_v4(first, prefix)))
            .find_map(|(first, last)| (first <= at && at <= last).then_some(last))
        else {
            return false;
        };
        if end >= hi {
            return true;
        }
        // `end` is below `hi`, so it is not the last address.
        at = end + 1;
    }
}

/// The same for IPv6.
pub(super) fn covers_v6(lo: u128, hi: u128) -> bool {
    let mut at = lo;
    loop {
        let Some(end) = V6
            .iter()
            .map(|&(first, prefix)| (first, last_v6(first, prefix)))
            .find_map(|(first, last)| (first <= at && at <= last).then_some(last))
        else {
            return false;
        };
        if end >= hi {
            return true;
        }
        at = end + 1;
    }
}

#[cfg(test)]
mod tests;
