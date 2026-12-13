use super::*;

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

fn read(text: &str) -> Result<(Table, Counts), ListError> {
    Table::parse(text.as_bytes())
}

/// The sentence and the line of the refusal of `text`.
fn refused(text: &str) -> (&'static str, Option<usize>) {
    let e = read(text).expect_err("a refusal");
    (e.why, e.line)
}

#[test]
fn the_two_kinds_of_comment_and_the_ends_of_a_line_are_read() {
    let (table, counts) = read(
        "; header\r\n # header\r\n\t1.10.16.0/20 ; SBL256894\n1.10.32.1#note\n\n2606:4700::1\t\r\n  \r\n8.8.8.0/24",
    )
    .unwrap();
    assert_eq!(counts.entries, 4);
    assert!(table.blocks(ip("1.10.16.255")) && table.blocks(ip("1.10.32.1")));
    assert!(table.blocks(ip("2606:4700::1")) && table.blocks(ip("8.8.8.8")));
    assert!(!table.blocks(ip("1.10.32.2")) && !table.blocks(ip("2606:4700::2")));
    // No end of line at the end, and an end of line that is not followed by a line, are the same list.
    for text in ["1.2.3.4", "1.2.3.4\n", "1.2.3.4\r\n"] {
        assert_eq!(read(text).unwrap().1.entries, 1, "{text:?}");
    }
}

#[test]
fn a_byte_that_is_not_text_is_refused_wherever_it_is() {
    let bad = (MALFORMED, Some(1));
    for text in [
        "1.2.3.4\rx",
        "1.2.3.4\r",
        "\r1.2.3.4",
        "1.2.3.4\0",
        "# \0",
        "# \u{7f}",
        "1.2.3.4 # \u{e9}",
        "\u{b}1.2.3.4",
        "1.2.3.4\u{c}",
    ] {
        assert_eq!(refused(text), bad, "{text:?}");
    }
    // The number of the line is the line of the fault.
    assert_eq!(refused("1.2.3.4\n\n; ok\n1.2.3.5/33"), (MALFORMED, Some(4)));
}

#[test]
fn only_an_address_or_a_network_is_an_entry() {
    for text in [
        "allow 1.2.3.4",
        "example.test",
        "1.2.3.4-1.2.3.9",
        "a.b.c.d-e.f.g.h",
        "1.2.3.4 1.2.3.5",
        "1.2.3.4,1.2.3.5",
        "1.2.3.4:80",
        "[::1]:80",
        "{\"ip\":\"1.2.3.4\"}",
        "1.2.3.4/24",
        "1.2.3.0/024",
        "1.2.3.0/+24",
        "1.2.3.0/33",
        "1.2.3.0/",
        "1.2.3.4/32/32",
        "::ffff:1.2.3.4",
        "::ffff:102:304",
        "::ffff:1.2.0.0/112",
        "256.1.1.1",
        "01.2.3.4",
        "fe80::1%eth0",
        "!",
        "! 1.2.3.4",
        "!bad",
        "!!1.2.3.4",
        "! host",
        "!1.2.3.4/24",
    ] {
        assert_eq!(refused(text), (MALFORMED, Some(1)), "{text:?}");
    }
    // A single address is the network of all its bits, and the family of an address is its own.
    let (table, counts) = read("1.2.3.4\n2606:4700::1/128\n2606:4700:1::/48").unwrap();
    assert_eq!((counts.v4_ranges, counts.v6_ranges), (1, 2));
    assert!(table.blocks(ip("1.2.3.4")) && !table.blocks(ip("1.2.3.5")));
    assert!(table.blocks(ip("2606:4700:1:ffff::1")));
}

#[test]
fn an_allow_line_is_read_strictly_counted_and_takes_nothing_away() {
    let (table, counts) =
        read("!1.10.16.1\n!1.10.16.0/20\n!0.0.0.0/0\n1.10.16.0/20\n!2606:4700::/32").unwrap();
    assert_eq!((counts.entries, counts.allowed, counts.blocked), (5, 4, 1));
    // The address of an allow line that a network turns away is turned away.
    assert!(table.blocks(ip("1.10.16.1")));
    // A list of allow lines alone turns nothing away.
    assert_eq!(refused("!1.10.16.1"), (EMPTY, None));
}

#[test]
fn the_networks_that_overlap_or_meet_are_one_and_the_ends_of_the_table_are_searched() {
    let (table, counts) = read(
        "10.0.0.0/8\n11.0.0.0/9\n11.128.0.0/9\n20.0.0.0/8\n20.1.0.0/16\n20.0.0.0/8\n30.0.0.0/8",
    )
    .unwrap();
    // 10/8 is special-purpose and not kept; 11/9 and 11.128/9 are kept and are one; 20/8 holds 20.1/16 and itself twice.
    assert_eq!(
        counts,
        Counts {
            entries: 7,
            blocked: 7,
            allowed: 0,
            special: 1,
            v4_ranges: 3,
            v6_ranges: 0,
            v4_addresses: 3 << 24,
            v6_addresses: 0
        }
    );
    assert_eq!(
        table.v4,
        [
            (0x0b00_0000, 0x0bff_ffff),
            (0x1400_0000, 0x14ff_ffff),
            (0x1e00_0000, 0x1eff_ffff)
        ]
    );
    // The ends of the ranges and the addresses before and after, in front of the first and after the last.
    for (text, want) in [
        ("10.255.255.255", false),
        ("11.0.0.0", true),
        ("11.255.255.255", true),
        ("12.0.0.0", false),
        ("19.255.255.255", false),
        ("20.0.0.0", true),
        ("20.255.255.255", true),
        ("21.0.0.0", false),
        ("30.0.0.0", true),
        ("30.255.255.255", true),
        ("31.0.0.0", false),
        ("1.1.1.1", false),
        ("255.255.255.254", false),
        ("2606:4700::1", false),
    ] {
        assert_eq!(table.blocks(ip(text)), want, "{text}");
    }
    // An IPv4-mapped address asks the IPv4 table.
    assert!(read("20.0.0.0/8").unwrap().0.blocks(ip("::ffff:20.1.2.3")));
}

#[test]
fn the_entries_in_the_special_purpose_addresses_are_not_kept_and_the_ones_partly_in_them_are() {
    let (table, counts) = read(
        "10.0.0.0/8\n127.0.0.1\n224.0.0.0/4\n240.0.0.0/4\n224.0.0.0/3\nfc00::/7\nff00::/8\nfe80::/10\n8.8.8.0/24",
    )
    .unwrap();
    assert_eq!(
        (
            counts.entries,
            counts.special,
            counts.v4_ranges,
            counts.v6_ranges
        ),
        (9, 8, 1, 0)
    );
    assert!(table.blocks(ip("8.8.8.8")));
    // `203.0.112.0/23` is partly in `203.0.113.0/24`: it is kept whole, and the special-purpose part is let through.
    let (table, counts) = read("203.0.112.0/23\n192.0.0.0/8").unwrap();
    assert_eq!((counts.special, counts.v4_ranges), (0, 2));
    assert!(table.blocks(ip("203.0.112.5")));
    assert!(!table.blocks(ip("203.0.113.5")));
    assert!(table.blocks(ip("192.1.2.3")));
    assert!(!table.blocks(ip("192.168.1.1")) && !table.blocks(ip("192.0.2.9")));
    // A list of the special-purpose addresses alone has none to turn away.
    assert_eq!(refused("10.0.0.0/8\n224.0.0.0/3\n!8.8.8.8"), (EMPTY, None));
}

#[test]
fn a_network_that_is_too_short_is_refused_unless_all_of_it_is_special_purpose() {
    let wide = (TOO_WIDE, Some(1));
    for text in [
        "0.0.0.0/4",
        "0.0.0.0/7",
        "8.0.0.0/7",
        "192.0.0.0/7",
        "::/15",
        "2000::/15",
        "0.0.0.0/0",
        "::/0",
    ] {
        assert_eq!(refused(text), wide, "{text}");
    }
    assert!(read("8.0.0.0/8").is_ok() && read("2606::/16").is_ok());
    // `224.0.0.0/3` and `fc00::/7` are shorter than the shortest and are wholly special-purpose.
    assert_eq!(read("224.0.0.0/3\n8.0.0.0/8").unwrap().1.special, 1);
    assert_eq!(read("fc00::/7\n2606::/16").unwrap().1.special, 1);
}

#[test]
fn the_networks_of_a_family_hold_at_most_2_to_the_26_and_2_to_the_112_addresses() {
    // 2^26 addresses of IPv4 are four networks of /8, which are not special-purpose.
    let four = "20.0.0.0/8\n21.0.0.0/8\n22.0.0.0/8\n23.0.0.0/8";
    assert_eq!(read(four).unwrap().1.v4_ranges, 1);
    // One address more is over, however it is written, and no line is told.
    for more in ["24.0.0.1", "24.0.0.0/32", "19.255.255.255"] {
        assert_eq!(
            refused(&format!("{four}\n{more}")),
            (TOO_MANY_ADDRESSES, None),
            "{more}"
        );
    }
    // The same networks twice, or inside one another, are not more.
    assert!(read(&format!("{four}\n{four}\n20.1.0.0/16")).is_ok());
    // IPv6: one /16 holds 2^112 addresses, the most there may be, and a second is over.
    assert!(read("2a00::/16").is_ok());
    assert_eq!(refused("2a00::/16\n2a01::/16"), (TOO_MANY_ADDRESSES, None));
    assert_eq!(refused("2a00::/16\n2a01::/128"), (TOO_MANY_ADDRESSES, None));
}

#[test]
fn the_limits_of_the_size_the_lines_their_length_and_the_entries_are_exact() {
    // 8 MiB of text, which is a list, and one more byte.
    let mut big = String::from("1.2.3.4\n");
    for _ in 0..32767 {
        big.push('#');
        big.push_str(&"x".repeat(254));
        big.push('\n');
    }
    big.push('#');
    big.push_str(&"x".repeat(246));
    big.push('\n');
    assert_eq!(big.len(), MAX_BYTES);
    assert!(read(&big).is_ok());
    big.push('\n');
    assert_eq!(
        Table::parse(big.as_bytes()).unwrap_err(),
        ListError {
            why: TOO_LARGE,
            line: None
        }
    );
    // 200000 lines (blank ones too) and 200001.
    let lines = |n: usize| format!("1.2.3.4{}", "\n".repeat(n));
    assert!(read(&lines(MAX_LINES)).is_ok());
    assert_eq!(
        refused(&lines(MAX_LINES + 1)),
        (TOO_MANY_LINES, Some(MAX_LINES + 1))
    );
    // 256 bytes of a line, the end of line not counted, and 257.
    let long = |n: usize| format!("1.2.3.4 #{}", "x".repeat(n - 9));
    assert!(read(&long(256)).is_ok());
    assert!(read(&format!("{}\r\n", long(256))).is_ok());
    assert_eq!(refused(&long(257)), (LONG_LINE, Some(1)));
    // 100000 entries and one more: single addresses of IPv4, each in a range of its own.
    let entries = |n: usize| {
        (0..n)
            .map(|i| format!("{}.{}.{}.1\n", 20 + (i >> 16), (i >> 8) & 255, i & 255))
            .collect::<String>()
    };
    let (_, counts) = read(&entries(MAX_ENTRIES)).unwrap();
    assert_eq!(
        (counts.entries, counts.v4_ranges),
        (MAX_ENTRIES, MAX_ENTRIES)
    );
    assert_eq!(
        refused(&entries(MAX_ENTRIES + 1)),
        (TOO_MANY_ENTRIES, Some(MAX_ENTRIES + 1))
    );
    // Comments and blank lines are not entries; the allow lines and the special-purpose ones are.
    let mut text = entries(MAX_ENTRIES - 2);
    text.push_str("!1.2.3.4\n10.0.0.1\n# one\n\n");
    assert!(read(&text).is_ok());
    text.push_str("10.0.0.2\n");
    assert_eq!(refused(&text).0, TOO_MANY_ENTRIES);
}

#[test]
fn the_numbers_of_the_join_do_not_overflow_at_the_ends() {
    // The widest ranges a type has are over, however the limit is counted.
    let mut v6 = vec![(0u128, u128::MAX)];
    assert_eq!(join(&mut v6, MAX_SPAN_V6), Err(TOO_MANY_ADDRESSES));
    let mut v4 = vec![(0u32, u32::MAX)];
    assert_eq!(join(&mut v4, MAX_SPAN_V4), Err(TOO_MANY_ADDRESSES));
    // Ranges at both ends of IPv6 are kept apart and joined with what they touch.
    let mut v6 = vec![(u128::MAX - 1, u128::MAX), (0, 1), (2, 5)];
    assert_eq!(join(&mut v6, MAX_SPAN_V6), Ok(8));
    assert_eq!(v6, [(0, 5), (u128::MAX - 1, u128::MAX)]);
    // A range that ends at the last address meets nothing after it, and swallows what is inside it.
    let mut v4 = vec![(10u32, u32::MAX), (20, 30), (u32::MAX, u32::MAX)];
    assert_eq!(join(&mut v4, u128::MAX), Ok(u128::from(u32::MAX) - 9));
    assert_eq!(v4, [(10, u32::MAX)]);
    // Nothing to join is nothing.
    let mut none: Vec<(u32, u32)> = Vec::new();
    assert_eq!(join(&mut none, MAX_SPAN_V4), Ok(0));
}

#[test]
fn a_list_that_keeps_no_network_is_refused() {
    for text in [
        "",
        "\n\n",
        "# only comments\n; and more\n",
        "!1.2.3.4\n10.0.0.0/8\n",
    ] {
        assert_eq!(refused(text), (EMPTY, None), "{text:?}");
    }
}

#[test]
fn a_list_replaces_another_only_if_each_count_is_over_half_and_under_twice_of_it_and_none_comes_from_nothing()
 {
    let old = Counts {
        v4_ranges: 10,
        v4_addresses: 1000,
        v6_ranges: 4,
        v6_addresses: 400,
        ..Counts::default()
    };
    let near = |new: Counts| new.replaces(&old).is_ok();
    assert!(near(old));
    // Half is too few and one more is not; one under twice is not too many and twice is: each of the four counts.
    assert!(
        !near(Counts {
            v4_ranges: 5,
            ..old
        }) && near(Counts {
            v4_ranges: 6,
            ..old
        })
    );
    assert!(
        near(Counts {
            v4_ranges: 19,
            ..old
        }) && !near(Counts {
            v4_ranges: 20,
            ..old
        })
    );
    assert!(
        !near(Counts {
            v4_addresses: 500,
            ..old
        }) && near(Counts {
            v4_addresses: 501,
            ..old
        })
    );
    assert!(
        near(Counts {
            v4_addresses: 1999,
            ..old
        }) && !near(Counts {
            v4_addresses: 2000,
            ..old
        })
    );
    assert!(
        !near(Counts {
            v6_ranges: 2,
            ..old
        }) && near(Counts {
            v6_ranges: 3,
            ..old
        })
    );
    assert!(
        near(Counts {
            v6_ranges: 7,
            ..old
        }) && !near(Counts {
            v6_ranges: 8,
            ..old
        })
    );
    assert!(
        !near(Counts {
            v6_addresses: 200,
            ..old
        }) && near(Counts {
            v6_addresses: 201,
            ..old
        })
    );
    assert!(
        near(Counts {
            v6_addresses: 799,
            ..old
        }) && !near(Counts {
            v6_addresses: 800,
            ..old
        })
    );
    let refusal = Counts {
        v4_ranges: 20,
        ..old
    }
    .replaces(&old)
    .unwrap_err();
    assert_eq!(
        (refusal.why, refusal.line),
        (
            "the reputation list differs too much from the current list",
            None
        )
    );
    // A family that had none and has none is not compared, and one that comes from nothing or goes to nothing is
    // too different, whatever the other family does.
    let v4 = Counts {
        v6_ranges: 0,
        v6_addresses: 0,
        ..old
    };
    assert!(v4.replaces(&v4).is_ok());
    assert!(v4.replaces(&old).is_err() && old.replaces(&v4).is_err());
    // The most that a count is, which is twice no overflow, and half of it.
    let most = Counts {
        v6_ranges: 1,
        v6_addresses: 1 << 112,
        ..old
    };
    assert!(
        Counts {
            v6_addresses: (1 << 111) + 1,
            ..most
        }
        .replaces(&most)
        .is_ok()
    );
    assert!(
        Counts {
            v6_addresses: 1 << 111,
            ..most
        }
        .replaces(&most)
        .is_err()
    );
    assert!(
        most.replaces(&Counts {
            v6_addresses: 1 << 111,
            ..most
        })
        .is_err()
    );
    // What the counts are of is the table: lines that are repeated, inside another or only blank are no more ranges.
    let (_, one) = read("20.0.0.0/8\n").unwrap();
    let (_, padded) = read("20.0.0.0/8\n\n20.0.0.0/8\n20.1.0.0/16\n; x\n").unwrap();
    assert_ne!(one.entries, padded.entries);
    assert!(padded.replaces(&one).is_ok());
}
