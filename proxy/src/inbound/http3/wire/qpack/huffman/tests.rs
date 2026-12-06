use super::*;

/// The string that the code `input` stands for, of `limit` bytes at most.
fn decode(input: &[u8], limit: usize) -> Result<Vec<u8>, Fault> {
    let mut out = Vec::new();
    decode_into(input, limit, &mut out)?;
    Ok(out)
}

/// The bytes of `text`, written in hexadecimal.
fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

#[test]
fn the_table_is_a_complete_prefix_code_of_257_symbols_and_the_tree_holds_them_all() {
    assert_eq!(CODES.len(), 257);
    // Each code fits its length, which is 5 to 30 bits, and `EOS` is 30 bits of 1.
    for &(code, len) in &CODES {
        assert!((5..=30).contains(&len) && u64::from(code) < 1 << len);
    }
    assert_eq!(CODES[256], (0x3fff_ffff, 30));
    // The lengths fill the code exactly (the sum of 2^-length is 1), and no code opens another.
    assert_eq!(
        CODES
            .iter()
            .map(|&(_, len)| 1u64 << (30 - len))
            .sum::<u64>(),
        1 << 30
    );
    for (at, &(code, len)) in CODES.iter().enumerate() {
        for (other_at, &(other, other_len)) in CODES.iter().enumerate() {
            assert!(
                at == other_at || other_len < len || other >> (other_len - len) != code,
                "{at} opens {other_at}"
            );
        }
    }
    // The tree has 256 nodes that all have two children, 255 of them nodes and 257 of them each of the symbols once.
    let children: Vec<u16> = TREE.iter().flatten().copied().collect();
    assert!(children.iter().all(|&child| child != UNSET));
    let mut leaves: Vec<u16> = children.iter().copied().filter(|&c| c >= LEAF).collect();
    leaves.sort_unstable();
    assert_eq!(leaves, (LEAF..LEAF + 257).collect::<Vec<_>>());
    assert_eq!(children.iter().filter(|&&c| c < LEAF).count(), 255);
}

#[test]
fn the_strings_of_the_examples_of_rfc_7541_are_decoded() {
    // Appendix C.4 (the values and the name of the requests) and C.6 (the values of the responses).
    for (code, text) in [
        ("f1e3c2e5f23a6ba0ab90f4ff", "www.example.com"),
        ("a8eb10649cbf", "no-cache"),
        ("25a849e95ba97d7f", "custom-key"),
        ("25a849e95bb8e8b4bf", "custom-value"),
        ("6402", "302"),
        ("640eff", "307"),
        ("aec3771a4b", "private"),
        (
            "d07abe941054d444a8200595040b8166e082a62d1bff",
            "Mon, 21 Oct 2013 20:13:21 GMT",
        ),
        (
            "9d29ad171863c78f0b97c8e9ae82ae43d3",
            "https://www.example.com",
        ),
        ("9bd9ab", "gzip"),
        (
            "94e7821dd7f2e6c7b335dfdfcd5b3960d5af27087f3672c1ab270fb5291f9587316065c003ed4ee5b1063d5007",
            "foo=ASDJKHQKBZXOQWEOPIUAXQWEOIU; max-age=3600; version=1",
        ),
    ] {
        assert_eq!(
            decode(&hex(code), 1000),
            Ok(text.as_bytes().to_vec()),
            "{text}"
        );
        // The limit is the length of the string, to the byte.
        assert_eq!(decode(&hex(code), text.len()), Ok(text.as_bytes().to_vec()));
        assert_eq!(decode(&hex(code), text.len() - 1), Err(Fault::TooLarge));
        // A cut of the code is the start of the string, if what is left of the last code can be padding, and is not
        // a string otherwise.
        let bytes = hex(code);
        for cut in 0..bytes.len() {
            match decode(&bytes[..cut], 1000) {
                Ok(start) => assert!(text.as_bytes().starts_with(&start), "{text} cut at {cut}"),
                Err(failure) => assert_eq!(failure, Fault::Invalid, "{text} cut at {cut}"),
            }
        }
    }
    assert_eq!(decode(&[], 0), Ok(vec![]));
}

#[test]
fn an_eos_in_the_string_and_a_padding_that_is_long_or_not_made_of_ones_are_invalid() {
    for code in [
        // 30 bits of 1 are `EOS`, with 2 bits of padding.
        "ffffffff",
        // The string `302` has no padding: a byte of 1 after it is 8 bits of it. So is a byte of 1 and nothing else.
        "6402ff",
        "ff",
        // `a` is 5 bits: the 3 bits that follow are 1 (as they are to be), or 0, or 101.
        "1f",
        "18",
        "1d",
        // `no-cache` with 5 bits of padding that end in a 0 (and that no symbol has the 4 first of).
        "a8eb10649cbe",
    ] {
        let want = if code == "1f" {
            Ok(b"a".to_vec())
        } else {
            Err(Fault::Invalid)
        };
        assert_eq!(decode(&hex(code), 100), want, "{code}");
    }
}

#[test]
fn a_string_of_the_shortest_codes_stops_at_the_limit_with_no_more_made() {
    // A byte of 0 bits is a symbol `0` of 5 bits and part of the next: 5 bytes are 8 symbols.
    assert_eq!(decode(&[0; 5], 8), Ok(vec![b'0'; 8]));
    assert_eq!(decode(&[0; 5], 7), Err(Fault::TooLarge));
    assert_eq!(decode(&vec![0; 100_000], 100), Err(Fault::TooLarge));
    assert_eq!(decode(&[0], 0), Err(Fault::TooLarge));
}

#[test]
fn a_string_is_coded_as_the_rfc_has_it_and_is_decoded_back() {
    // RFC 7541, Appendix C.4 and C.6.
    for (text, code) in [
        ("www.example.com", "f1e3c2e5f23a6ba0ab90f4ff"),
        ("no-cache", "a8eb10649cbf"),
        ("custom-key", "25a849e95ba97d7f"),
        ("302", "6402"),
        ("gzip", "9bd9ab"),
    ] {
        let mut out = Vec::new();
        encode(text.as_bytes(), &mut out);
        assert_eq!(out, hex(code), "{text}");
        assert_eq!(encoded_len(text.as_bytes()), out.len());
    }
    // Every byte, and every pair of bytes of the extremes: the code that is longest and the one that is shortest.
    let all: Vec<u8> = (0..=255u8).collect();
    for input in [
        all.clone(),
        vec![0xff; 5],
        vec![b'0'; 7],
        [all.clone(), all].concat(),
        vec![],
    ] {
        let mut out = Vec::new();
        encode(&input, &mut out);
        assert_eq!(out.len(), encoded_len(&input));
        assert_eq!(decode(&out, input.len()), Ok(input));
    }
}
