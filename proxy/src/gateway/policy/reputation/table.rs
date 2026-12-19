//! The reader of a list of addresses to turn away, and the table that it makes.
//!
//! A list is text, at most 8 MiB, of at most 200000 lines of at most 256 bytes each, of the characters 0x20 to 0x7e and
//! HTAB, the lines ending with LF or CRLF (a CR anywhere else, and any other control or non-ASCII byte, is a fault, a
//! comment included). A `#` or a `;` starts a comment that runs to the end of the line, and what is left of the line,
//! without the SP and the HTAB at its ends, is nothing, or an entry. There are at most 100000 entries (one that the
//! table does not keep counts too).
//!
//! An entry is a single IP address or a network `address/prefix`, read as `Cidr::parse` reads one (an IPv4-mapped IPv6
//! address is refused, in both forms), or such an address or network after `!`, which is an allow line: it is read as
//! strictly, counted and set aside, and it takes nothing out of the addresses that other lines turn away. Anything
//! else, the words of a line, a range, a port, a host name, is a fault, and so is a `!` that is not followed at once by
//! an address or a network.
//!
//! An entry that lies wholly in the special-purpose addresses (see `special`) is not kept and is counted as such: a
//! list may hold the private ranges, as the lists of the Internet do, and they turn nobody away. Any other entry is
//! kept as it is: a network that is only in part in them is kept whole, and the check at the request asks `special`
//! for an address that the table holds (see `Table::blocks`). A network of IPv4 shorter than `/8` and one of IPv6
//! shorter than `/16` is a fault, as is a list whose IPv4 networks together hold more than 2^26 addresses or whose IPv6
//! networks hold more than 2^112. A list that keeps no network is a fault.
//!
//! The networks of each family are sorted, and those that overlap or meet are made one, so that the table is a list
//! of ranges that do not touch and is searched by bisection. Nothing is kept of a line but its range.
//!
//! A list that is fetched replaces the one in use only when it is near it (`Counts::replaces`): the ranges and the
//! addresses of each family are more than half and less than twice of those of the list in use.

use std::fmt;
use std::net::IpAddr;

use super::super::special;
use crate::forward::client_ip::Cidr;
use crate::inbound::head::trim_ows;

/// The most bytes, lines, bytes of a line and entries of a list.
pub const MAX_BYTES: usize = 8 << 20;
const MAX_LINES: usize = 200_000;
const MAX_LINE: usize = 256;
const MAX_ENTRIES: usize = 100_000;
/// The shortest prefix of a network of each family.
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 16;
/// The most addresses of each family that the networks of a list hold together.
const MAX_SPAN_V4: u128 = 1 << 26;
const MAX_SPAN_V6: u128 = 1 << 112;

/// Why a list was refused: a fixed English sentence, and the number of the line (from 1) it was found at if it is
/// about a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListError {
    pub why: &'static str,
    pub line: Option<usize>,
}

const TOO_LARGE: &str = "the reputation list is over 8 MiB";
const TOO_MANY_LINES: &str = "the reputation list has more than 200000 lines";
const LONG_LINE: &str = "a reputation list line is over 256 bytes";
const TOO_MANY_ENTRIES: &str = "the reputation list has more than 100000 entries";
const MALFORMED: &str = "a reputation list entry is malformed";
const TOO_WIDE: &str = "a reputation list network is too wide";
const TOO_MANY_ADDRESSES: &str = "the reputation list covers too many addresses";
const EMPTY: &str = "the reputation list has no blocked address";
const TOO_DIFFERENT: &str = "the reputation list differs too much from the current list";

impl fmt::Display for ListError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "{} (line {line})", self.why),
            None => f.write_str(self.why),
        }
    }
}

/// What a list held: its entries, those that it turns away by, the allow lines and the entries that lie in the
/// special-purpose addresses, which were set aside, and the ranges that the table keeps for each family and how many
/// addresses they hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub entries: usize,
    pub blocked: usize,
    pub allowed: usize,
    pub special: usize,
    pub v4_ranges: usize,
    pub v6_ranges: usize,
    pub v4_addresses: u128,
    pub v6_addresses: u128,
}

impl Counts {
    /// Whether a list that has these counts may take the place of the one that had `old`, when it is fetched: for the
    /// ranges and for the addresses of each family, it has more than half of what `old` had and less than twice of
    /// it. Where both have none, nothing is compared; where one side has none, it is too different. The counts are
    /// those of the table, so lines that are blank, repeated or inside another line change nothing.
    pub(super) fn replaces(&self, old: &Counts) -> Result<(), ListError> {
        let wide = |count: usize| u128::try_from(count).unwrap_or(u128::MAX);
        let counts = [
            (wide(old.v4_ranges), wide(self.v4_ranges)),
            (old.v4_addresses, self.v4_addresses),
            (wide(old.v6_ranges), wide(self.v6_ranges)),
            (old.v6_addresses, self.v6_addresses),
        ];
        // A count is at most 2^112, so twice it is no overflow; the saturation is for a count that is not.
        let near = |(old, new): (u128, u128)| {
            (old == 0 && new == 0) || (new.saturating_mul(2) > old && new < old.saturating_mul(2))
        };
        if counts.into_iter().all(near) {
            Ok(())
        } else {
            Err(ListError {
                why: TOO_DIFFERENT,
                line: None,
            })
        }
    }
}

/// The addresses that a list turns away, as ranges (first and last address, both included) that do not touch, in
/// order.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Table {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

/// An entry that the table keeps, or one that was set aside.
enum Entry {
    V4(u32, u32),
    V6(u128, u128),
}

impl Table {
    /// Reads `bytes` as a list (see the module documentation).
    pub fn parse(bytes: &[u8]) -> Result<(Table, Counts), ListError> {
        if bytes.len() > MAX_BYTES {
            return Err(ListError {
                why: TOO_LARGE,
                line: None,
            });
        }
        let mut table = Table::default();
        let mut counts = Counts::default();
        let mut rest = bytes;
        let mut number = 0usize;
        while !rest.is_empty() {
            let (line, ended) = match rest.iter().position(|&b| b == b'\n') {
                Some(at) => (&rest[..at], true),
                None => (rest, false),
            };
            rest = rest.get(line.len() + usize::from(ended)..).unwrap_or(&[]);
            number += 1;
            let at = |why| ListError {
                why,
                line: Some(number),
            };
            if number > MAX_LINES {
                return Err(at(TOO_MANY_LINES));
            }
            // The CR of a CRLF is part of the end of the line; any other CR is a fault below.
            let line = match line.strip_suffix(b"\r") {
                Some(line) if ended => line,
                _ => line,
            };
            if line.len() > MAX_LINE {
                return Err(at(LONG_LINE));
            }
            if !line
                .iter()
                .all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b))
            {
                return Err(at(MALFORMED));
            }
            let text = &line[..line
                .iter()
                .position(|&b| b == b'#' || b == b';')
                .unwrap_or(line.len())];
            let text = trim_ows(text);
            if text.is_empty() {
                continue;
            }
            counts.entries += 1;
            if counts.entries > MAX_ENTRIES {
                return Err(at(TOO_MANY_ENTRIES));
            }
            let (allow, text) = match text.strip_prefix(b"!") {
                Some(text) => (true, text),
                None => (false, text),
            };
            let Some(entry) = std::str::from_utf8(text).ok().and_then(entry) else {
                return Err(at(MALFORMED));
            };
            if allow {
                counts.allowed += 1;
                continue;
            }
            counts.blocked += 1;
            match entry {
                (Entry::V4(lo, hi), _) if special::covers_v4(lo, hi) => counts.special += 1,
                (Entry::V6(lo, hi), _) if special::covers_v6(lo, hi) => counts.special += 1,
                (Entry::V4(lo, hi), prefix) => {
                    if prefix < MIN_PREFIX_V4 {
                        return Err(at(TOO_WIDE));
                    }
                    table.v4.push((lo, hi));
                }
                (Entry::V6(lo, hi), prefix) => {
                    if prefix < MIN_PREFIX_V6 {
                        return Err(at(TOO_WIDE));
                    }
                    table.v6.push((lo, hi));
                }
            }
        }
        let whole = |why| ListError { why, line: None };
        counts.v4_addresses = join(&mut table.v4, MAX_SPAN_V4).map_err(whole)?;
        counts.v6_addresses = join(&mut table.v6, MAX_SPAN_V6).map_err(whole)?;
        if table.v4.is_empty() && table.v6.is_empty() {
            return Err(whole(EMPTY));
        }
        counts.v4_ranges = table.v4.len();
        counts.v6_ranges = table.v6.len();
        Ok((table, counts))
    }

    /// Whether the table turns `ip` away: it is in a range, and is not one of the special-purpose addresses. An
    /// IPv4-mapped IPv6 address is the IPv4 address it holds.
    pub fn blocks(&self, ip: IpAddr) -> bool {
        let found = match ip.to_canonical() {
            IpAddr::V4(v4) => found(&self.v4, u32::from(v4)),
            IpAddr::V6(v6) => found(&self.v6, u128::from(v6)),
        };
        found && !special::is_special_purpose(ip)
    }
}

/// The entry that `text` is, and the length of its prefix: a single address or `address/prefix`.
fn entry(text: &str) -> Option<(Entry, u8)> {
    if !text.contains('/') {
        // A single address is the network of all its bits, an IPv4-mapped one is refused as `Cidr::parse` refuses it.
        return match text.parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) => Some((Entry::V4(u32::from(v4), u32::from(v4)), 32)),
            IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none() => {
                Some((Entry::V6(u128::from(v6), u128::from(v6)), 128))
            }
            IpAddr::V6(_) => None,
        };
    }
    let (v6, net, bits) = Cidr::parse(text)?.parts();
    Some(if v6 {
        let last = net | u128::MAX.checked_shr(u32::from(bits)).unwrap_or(0);
        (Entry::V6(net, last), bits)
    } else {
        // An IPv4 address is held from the top bit of 128.
        let first = u32::try_from(net >> 96).ok()?;
        let last = first | u32::MAX.checked_shr(u32::from(bits)).unwrap_or(0);
        (Entry::V4(first, last), bits)
    })
}

/// Sorts `ranges`, makes those that overlap or meet one, and checks that together they hold at most `limit`
/// addresses. Returns how many they hold.
fn join<T>(ranges: &mut Vec<(T, T)>, limit: u128) -> Result<u128, &'static str>
where
    T: Copy + Ord + Into<u128>,
{
    ranges.sort_unstable();
    let mut kept = 0;
    for at in 1..ranges.len() {
        let (lo, hi) = ranges[at];
        // The address after the end of the range that is kept (at the end of the family, the end itself).
        let after: u128 = ranges[kept].1.into();
        if lo.into() <= after.saturating_add(1) {
            ranges[kept].1 = ranges[kept].1.max(hi);
        } else {
            kept += 1;
            ranges[kept] = (lo, hi);
        }
    }
    if !ranges.is_empty() {
        ranges.truncate(kept + 1);
    }
    let mut left = limit;
    for &(lo, hi) in ranges.iter() {
        // `span + 1` addresses are held; a range of all 2^128 is `span` of `u128::MAX` and is never added.
        let span = hi.into() - lo.into();
        if span >= left {
            return Err(TOO_MANY_ADDRESSES);
        }
        left -= span + 1;
    }
    ranges.shrink_to_fit();
    Ok(limit - left)
}

/// Whether `ip` is in one of `ranges`: the last that starts at or before it, if it ends at or after it.
fn found<T: Copy + Ord>(ranges: &[(T, T)], ip: T) -> bool {
    let end = ranges.partition_point(|&(lo, _)| lo <= ip);
    end.checked_sub(1).is_some_and(|at| ip <= ranges[at].1)
}

#[cfg(test)]
mod tests;
