use super::*;

/// A field line, as the tests see it.
#[derive(Debug, PartialEq, Eq)]
struct Field {
    name: Vec<u8>,
    value: Vec<u8>,
}

/// The failures of a decode whose caller refuses nothing.
type Failure = super::Failure<()>;

/// Decodes `block` into `fields`, which keep the lines that were made before a failure.
fn decode_into(block: &[u8], budget: usize, fields: &mut Vec<Field>) -> Result<(), Failure> {
    super::decode(block, budget, |name, value| {
        fields.push(Field {
            name: name.to_vec(),
            value: value.to_vec(),
        });
        Ok(())
    })
}

fn decode(block: &[u8], budget: usize) -> Result<Vec<Field>, Failure> {
    let mut fields = Vec::new();
    decode_into(block, budget, &mut fields)?;
    Ok(fields)
}

/// The prefix of a section that needs nothing of the dynamic table (a Required Insert Count 0, a Base 0), and `lines`.
fn section(lines: &[u8]) -> Vec<u8> {
    [&[0, 0][..], lines].concat()
}

fn field(name: &str, value: &str) -> Field {
    Field {
        name: name.as_bytes().to_vec(),
        value: value.as_bytes().to_vec(),
    }
}

/// The bytes of a string of Huffman codes, from RFC 7541, Appendix C.
fn hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect()
}

/// A budget that no test section comes near.
const BIG: usize = 1 << 20;

/// The size of a field line for the budget.
fn size(field: &Field) -> usize {
    field.name.len() + field.value.len() + OVERHEAD
}

/// What `Input::integer` makes of `bytes`, with a prefix of `bits` bits in the first one, and the bytes that are left.
fn integer(bytes: &[u8], bits: u32) -> (Result<u64, Fault>, usize) {
    let mut input = Input {
        rest: &bytes[1..],
        left: 0,
    };
    let value = input.integer(bytes[0], bits);
    (value, input.rest.len())
}

#[test]
fn the_examples_of_the_rfcs_are_decoded() {
    // RFC 9204, Appendix B.1: a literal value for the name of an entry of the static table.
    let b1 = hex("0000510b2f696e6465782e68746d6c");
    assert_eq!(decode(&b1, BIG), Ok(vec![field(":path", "/index.html")]));
    // The values and the name of RFC 7541, Appendix C.4, with Huffman codes, as a name and a value of their own and as
    // a value for the name of an entry (`:authority`, entry 0).
    let custom = hex("2f0125a849e95ba97d7f8925a849e95bb8e8b4bf");
    assert_eq!(
        decode(&section(&custom), BIG),
        Ok(vec![field("custom-key", "custom-value")])
    );
    let authority = hex("508cf1e3c2e5f23a6ba0ab90f4ff");
    assert_eq!(
        decode(&section(&authority), BIG),
        Ok(vec![field(":authority", "www.example.com")])
    );
    // Entries of the static table by their numbers: the first, 17 (`:method GET`), 85 (the longest) and the last. The
    // number of the last two does not fit the 6 bits of the prefix.
    let indexed = section(&[0xc0, 0xd1, 0xff, 0x16, 0xff, 0x23]);
    assert_eq!(
        decode(&indexed, BIG),
        Ok(vec![
            field(":authority", ""),
            field(":method", "GET"),
            field(
                "content-security-policy",
                "script-src 'none'; object-src 'none'; base-uri 'none'"
            ),
            field("x-frame-options", "sameorigin"),
        ])
    );
    // The name of the last entry, with a number that does not fit the 4 bits of the prefix, and no value.
    assert_eq!(
        decode(&section(&[0x5f, 0x53, 0x00]), BIG),
        Ok(vec![field("x-frame-options", "")])
    );
    // The bit that tells that a line may not be indexed is read and has no effect.
    assert_eq!(
        decode(&section(&[0x71, 0x01, b'a', 0x31, b'n', 0x01, b'v']), BIG),
        Ok(vec![field(":path", "a"), field("n", "v")])
    );
}

#[test]
fn a_section_that_needs_the_dynamic_table_is_invalid() {
    for block in [
        // A Required Insert Count that is not 0: the sections of RFC 9204, Appendix B.2 and B.4.
        hex("03811011"),
        hex("050080c181"),
        hex("0100"),
        // A Base below 0: the sign, with a Required Insert Count of 0.
        hex("0080"),
        hex("00ff00"),
        // An indexed line, a line with a name, and a line with a post-base index, in the dynamic table.
        section(&[0x80]),
        section(&[0xbf, 0x01]),
        section(&[0x41, 0x01, b'a']),
        section(&[0x10]),
        section(&[0x00, 0x01, b'a']),
        // A section with no prefix, and with half of it.
        vec![],
        vec![0],
    ] {
        assert_eq!(decode(&block, BIG), Err(Failure::Invalid), "{block:?}");
    }
    // A Base above the Required Insert Count is of no use and is read: with 0 it is nothing.
    assert_eq!(decode(&[0, 0x05], BIG), Ok(vec![]));
}

#[test]
fn an_index_past_the_static_table_and_a_line_that_stops_inside_are_invalid() {
    for block in [
        // The entry 99, as an indexed line and as a name, and 2^62 - 1.
        section(&[0xff, 0x24]),
        section(&[0x5f, 0x54, 0x00]),
        section(&[0xff, 0x80, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f]),
        // An index with a prefix and no end, a name with no value, a value that is not whole.
        section(&[0xff]),
        section(&[0x51]),
        section(&[0x51, 0x02, b'a']),
        section(&[
            0x27, 0x03, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h', b'i', b'j',
        ]),
        // A Huffman string that is not whole.
        section(&[0x50, 0x8c, 0xf1, 0xe3]),
    ] {
        assert_eq!(decode(&block, BIG), Err(Failure::Invalid), "{block:?}");
    }
}

#[test]
fn an_integer_has_at_most_62_bits_in_nine_bytes_of_continuation() {
    // RFC 7541, Appendix C.1: 10 with a prefix of 5 bits (the 3 bits above it are not part of it), 1337 with a prefix
    // of 5 bits, 42 with a prefix of 8.
    assert_eq!(integer(&[0xea], 5), (Ok(10), 0));
    assert_eq!(integer(&[0x1f, 0x9a, 0x0a], 5), (Ok(1337), 0));
    assert_eq!(integer(&[0x2a], 8), (Ok(42), 0));
    // A byte that is not part of it is left. A zero in 9 bytes is the longest form.
    assert_eq!(integer(&[0x3f, 0x01, 0xaa], 6), (Ok(64), 1));
    let mut long = vec![0xff];
    long.extend([0x80; 8]);
    long.push(0x00);
    assert_eq!(integer(&long, 8), (Ok(255), 0));
    // 2^62 - 1 is the most, with a prefix of 8, 7 or 3 bits, and 2^62 is more.
    let most = [0xff, 0x80, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f];
    assert_eq!(integer(&most, 8), (Ok((1 << 62) - 1), 0));
    assert_eq!(
        integer(
            &[0x7f, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f],
            7
        ),
        (Ok((1 << 62) - 1), 0)
    );
    assert_eq!(
        integer(
            &[0x07, 0xf8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f],
            3
        ),
        (Ok((1 << 62) - 1), 0)
    );
    let over = [0xff, 0x81, 0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f];
    assert_eq!(integer(&over, 8).0, Err(Fault::Invalid));
    // A tenth byte of continuation, a value that would not fit 64 bits, bytes that stop, and a continuation with no
    // end.
    let mut ten = vec![0xff];
    ten.extend([0x80; 9]);
    ten.push(0x00);
    assert_eq!(integer(&ten, 8).0, Err(Fault::Invalid));
    let mut wide = vec![0xff];
    wide.extend([0xff; 8]);
    wide.push(0x7f);
    assert_eq!(integer(&wide, 8).0, Err(Fault::Invalid));
    assert_eq!(integer(&[0xff, 0x80], 8).0, Err(Fault::Invalid));
    assert_eq!(integer(&[0xff; 12], 8).0, Err(Fault::Invalid));
}

#[test]
fn a_string_is_compared_with_the_budget_before_it_is_made() {
    // A value of 2^62 - 1 bytes, with nothing after the length: the budget stops it before the section is looked at.
    let huge = section(&[
        0x51, 0x7f, 0x80, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x3f,
    ]);
    assert_eq!(decode(&huge, BIG), Err(Failure::TooLarge));
    // The same for a name of its own (a name of 70 bytes with a budget of 100 and a line that costs 32 more).
    let mut long = vec![0x27, 70 - 7];
    long.extend([b'n'; 70]);
    long.extend([0x01, b'v']);
    assert_eq!(decode(&section(&long), 100), Err(Failure::TooLarge));
    assert_eq!(decode(&section(&long), 32 + 70 + 1).map(|f| f.len()), Ok(1));
    // Within the budget, a string that is not in the section is not a string.
    assert_eq!(
        decode(&section(&[0x51, 0x03, b'a', b'b']), BIG),
        Err(Failure::Invalid)
    );
}

#[test]
fn the_budget_is_met_to_the_byte_and_a_byte_less_is_too_little() {
    let cases: [(Vec<u8>, usize); 6] = [
        // `:path` and `/index.html`, `n` and `v`, and `:method GET` twice, and a value of 8 bytes in Huffman codes (the
        // symbol `0`, which has the shortest code, 5 bits of 0).
        (hex("510b2f696e6465782e68746d6c"), 32 + 5 + 11),
        (vec![0x21, b'n', 0x01, b'v'], 32 + 1 + 1),
        (vec![0xd1], 32 + 7 + 3),
        (vec![0xd1, 0xd1], 2 * (32 + 7 + 3)),
        (vec![0x21, b'n', 0x85, 0, 0, 0, 0, 0], 32 + 1 + 8),
        (vec![0x21, b'n', 0x00], 32 + 1),
    ];
    for (lines, size) in cases {
        let block = section(&lines);
        assert!(decode(&block, size).is_ok(), "{lines:?}");
        assert_eq!(
            decode(&block, size - 1),
            Err(Failure::TooLarge),
            "{lines:?}"
        );
    }
    // A section with no line has no size.
    assert_eq!(decode(&section(&[]), 0), Ok(vec![]));
}

#[test]
fn a_run_of_lines_of_one_or_two_bytes_stops_at_the_budget_and_makes_no_more() {
    // The longest entry of the table (85) and the first (0): 2 bytes and 1 byte for 108 and 42 of the budget.
    for (line, cost) in [(&[0xffu8, 0x16][..], 108), (&[0xc0][..], 42)] {
        let block = section(&line.repeat(10_000));
        let mut fields = Vec::new();
        assert_eq!(
            decode_into(&block, 1000, &mut fields),
            Err(Failure::TooLarge)
        );
        // The lines that fit, and not a line of the 9 000 that came after.
        assert_eq!(fields.len(), 1000 / cost);
        assert!(fields.iter().map(size).sum::<usize>() <= 1000);
    }
    // The codes of the shortest length (5 bits) make 8 bytes of each 5: a value of 200 bytes of them is 320 bytes, and
    // is stopped where the budget is, before it is all made.
    let mut value = vec![0x21, b'n', 0xff, 200 - 127];
    value.extend([0u8; 200]);
    let mut fields = Vec::new();
    assert_eq!(
        decode_into(&section(&value), 100, &mut fields),
        Err(Failure::TooLarge)
    );
    assert!(fields.is_empty());
}

#[test]
fn a_cut_section_is_an_error_or_a_shorter_section_and_never_a_panic() {
    let whole = section(
        &[
            vec![0xd1, 0xff, 0x16, 0xff, 0x23],
            hex("510b2f696e6465782e68746d6c"),
            hex("508cf1e3c2e5f23a6ba0ab90f4ff"),
            hex("2f0125a849e95ba97d7f8925a849e95bb8e8b4bf"),
            vec![0x21, b'n', 0x01, b'v', 0x31, b'N', 0x85, 0, 0, 0, 0, 0],
        ]
        .concat(),
    );
    let all = decode(&whole, BIG).unwrap();
    assert_eq!(all.len(), 8);
    for cut in 0..whole.len() {
        for budget in [BIG, 100] {
            match decode(&whole[..cut], budget) {
                Ok(fields) => assert!(all.starts_with(&fields), "cut at {cut}"),
                Err(failure) => assert!(
                    failure == Failure::Invalid || budget < BIG,
                    "cut at {cut}: {failure:?}"
                ),
            }
        }
    }
}

#[test]
fn a_line_that_the_caller_refuses_ends_the_section_and_the_lines_before_it_were_given() {
    // `:path /index.html` and two more lines; the caller refuses the second.
    let block = section(&[hex("510b2f696e6465782e68746d6c"), vec![0xd1], vec![0xc0]].concat());
    let mut seen = Vec::new();
    let decoded = super::decode(&block, BIG, |name, _| {
        seen.push(name.to_vec());
        if seen.len() == 2 { Err("no") } else { Ok(()) }
    });
    assert_eq!(decoded, Err(super::Failure::Refused("no")));
    assert_eq!(seen, [b":path".to_vec(), b":method".to_vec()]);
}

#[test]
fn the_decoder_stream_of_the_client_holds_stream_cancellations_and_nothing_else() {
    let mut cancellations = Cancellations::new();
    // The stream 0, the stream 62, and the stream 63 and a number that goes on in two bytes (and in the next read).
    assert!(cancellations.accepts(&[0x40, 0x7e, 0x7f, 0x81]));
    assert!(cancellations.accepts(&[0x01, 0x40]));
    // A Section Acknowledgment (1...) and an Insert Count Increment (00...), the first byte of an instruction.
    assert!(!Cancellations::new().accepts(&[0x80]));
    assert!(!Cancellations::new().accepts(&[0x00]));
    assert!(!Cancellations::new().accepts(&[0x40, 0x01]));
    // A number of more than 9 bytes of continuation.
    let mut long = vec![0x7f];
    long.extend([0xff; 10]);
    assert!(!Cancellations::new().accepts(&long));
    let mut nine = vec![0x7f];
    nine.extend([0xff; 8]);
    nine.push(0x01);
    assert!(Cancellations::new().accepts(&nine));
}

#[test]
fn the_encoder_stream_of_the_client_may_say_only_that_the_table_has_no_size() {
    assert!(is_empty_table(&[]));
    assert!(is_empty_table(&[0x20, 0x20, 0x20]));
    // A capacity that is not 0, an insertion, and a duplicate.
    for byte in [0x21, 0x3f, 0x80, 0xc1, 0x40, 0x00] {
        assert!(!is_empty_table(&[0x20, byte]), "{byte:#x}");
    }
}

#[test]
fn the_static_table_has_99_lines_from_the_authority_to_the_last_frame_option() {
    use super::table::ENTRIES;
    assert_eq!(ENTRIES.len(), 99);
    assert_eq!(ENTRIES[0], (&b":authority"[..], &b""[..]));
    assert_eq!(ENTRIES[98], (&b"x-frame-options"[..], &b"sameorigin"[..]));
    // A few of the others, as the RFC numbers them: `:path /`, `:method GET`, `:status 200`.
    assert_eq!(ENTRIES[1], (&b":path"[..], &b"/"[..]));
    assert_eq!(ENTRIES[17], (&b":method"[..], &b"GET"[..]));
    assert_eq!(ENTRIES[25], (&b":status"[..], &b"200"[..]));
    // A name has no upper-case letter and a value no byte that is not printable.
    for (name, value) in &ENTRIES {
        assert!(!name.is_empty() && !name.iter().any(u8::is_ascii_uppercase));
        assert!(name.iter().chain(*value).all(|b| (0x20..0x7f).contains(b)));
    }
}
