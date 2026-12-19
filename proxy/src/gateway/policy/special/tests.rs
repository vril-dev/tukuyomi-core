use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::*;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

#[test]
fn the_ranges_have_no_bit_below_their_prefix_and_do_not_overlap() {
    let v4: Vec<(u32, u32)> = V4
        .iter()
        .map(|&(first, prefix)| (first, last_v4(first, prefix)))
        .collect();
    let v6: Vec<(u128, u128)> = V6
        .iter()
        .map(|&(first, prefix)| (first, last_v6(first, prefix)))
        .collect();
    for &(first, prefix) in &V4 {
        assert_eq!(
            first & u32::MAX.checked_shr(prefix).unwrap_or(0),
            0,
            "{first:x}/{prefix}"
        );
    }
    for &(first, prefix) in &V6 {
        assert_eq!(
            first & u128::MAX.checked_shr(prefix).unwrap_or(0),
            0,
            "{first:x}/{prefix}"
        );
    }
    for (i, a) in v4.iter().enumerate() {
        assert!(v4[i + 1..].iter().all(|b| a.1 < b.0 || b.1 < a.0), "{a:x?}");
    }
    for (i, a) in v6.iter().enumerate() {
        assert!(v6[i + 1..].iter().all(|b| a.1 < b.0 || b.1 < a.0), "{a:x?}");
    }
}

#[test]
fn an_address_is_special_inside_a_range_and_not_next_to_it() {
    for inside in [
        "0.0.0.0",
        "0.255.255.255",
        "10.1.2.3",
        "100.64.0.1",
        "100.127.255.255",
        "127.0.0.1",
        "169.254.1.1",
        "172.16.0.0",
        "172.31.255.255",
        "192.0.0.8",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.19.255.255",
        "198.51.100.7",
        "203.0.113.9",
        "224.0.0.1",
        "239.1.2.3",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "64:ff9b:1::1",
        "100::1",
        "100:0:0:1::1",
        "2001::1",
        "2001:1ff::1",
        "2001:db8::1",
        "3fff::1",
        "3fff:fff:ffff::1",
        "5f00::1",
        "fc00::1",
        "fdff::1",
        "fe80::1",
        "febf::1",
        "fec0::1",
        "feff::1",
        "ff02::1",
    ] {
        assert!(is_special_purpose(ip(inside)), "{inside}");
    }
    for outside in [
        "1.1.1.1",
        "8.8.8.8",
        "9.255.255.255",
        "11.0.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "126.255.255.255",
        "128.0.0.0",
        "169.253.255.255",
        "169.255.0.0",
        "172.15.255.255",
        "172.32.0.0",
        "192.0.1.1",
        "192.0.3.0",
        "192.88.98.255",
        "192.88.100.0",
        "192.167.255.255",
        "192.169.0.0",
        "198.17.255.255",
        "198.20.0.0",
        "198.51.99.255",
        "198.51.101.0",
        "203.0.112.255",
        "203.0.114.0",
        "223.255.255.255",
        "::2",
        "2001:200::1",
        "2001:db9::1",
        "2002::1",
        "2606:4700::1",
        "3ffe::1",
        "4000::1",
        "5eff:ffff::1",
        "5f01::1",
        "fbff::1",
        "2a00::1",
    ] {
        assert!(!is_special_purpose(ip(outside)), "{outside}");
    }
}

#[test]
fn an_ipv4_mapped_address_is_the_ipv4_address_it_holds() {
    let mapped = |v4: Ipv4Addr| IpAddr::V6(v4.to_ipv6_mapped());
    assert!(is_special_purpose(mapped(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(!is_special_purpose(mapped(Ipv4Addr::new(8, 8, 8, 8))));
    // The same text as an IPv6 address whose last 32 bits are the same is not one of IPv4.
    assert!(!is_special_purpose(IpAddr::V6(Ipv6Addr::new(
        0x2606, 0, 0, 0, 0, 0xffff, 0x0a00, 1
    ))));
}

#[test]
fn a_range_is_covered_when_it_is_inside_one_range_or_inside_two_that_meet() {
    // Inside one, the whole of one, one address, the ends of the last range of IPv4.
    assert!(covers_v4(0x0a00_0000, 0x0aff_ffff));
    assert!(covers_v4(0x0a01_0000, 0x0a01_00ff));
    assert!(covers_v4(0x7f00_0001, 0x7f00_0001));
    assert!(covers_v4(0xe000_0000, u32::MAX));
    assert!(covers_v4(u32::MAX, u32::MAX));
    // One address out on either side, or a range that is wider than the one it starts in.
    assert!(!covers_v4(0x09ff_ffff, 0x0a00_0000));
    assert!(!covers_v4(0x0aff_ffff, 0x0b00_0000));
    assert!(!covers_v4(0x0000_0000, 0x00ff_ffff + 0x0100_0000));
    // 172.16.0.0/12 and 192.168.0.0/16 do not meet; 224.0.0.0/3 starts where nothing ends.
    assert!(!covers_v4(0xac10_0000, 0xc0a8_ffff));
    assert!(!covers_v4(0xdfff_ffff, 0xe000_0000));
    // `fe80::/10` and `fec0::/10` meet: a range over both is covered.
    let first = 0xfe80_0000_0000_0000_0000_0000_0000_0000u128;
    assert!(covers_v6(first, first | (u128::MAX >> 10)));
    assert!(covers_v6(
        first,
        0xfeff_ffff_ffff_ffff_ffff_ffff_ffff_ffffu128
    ));
    assert!(!covers_v6(first - 1, first));
    // They meet `ff00::/8` too, which ends at the last address.
    assert!(covers_v6(first, u128::MAX));
    // The whole space is not covered; the first two addresses are, and the third is not.
    assert!(!covers_v6(0, u128::MAX));
    assert!(covers_v6(0, 1));
    assert!(!covers_v6(0, 2));
}
