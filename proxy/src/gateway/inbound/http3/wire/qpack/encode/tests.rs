use super::*;
use crate::inbound::http3::wire::qpack::decode;

/// The fields that `section` says, as name and value, if it is one that the decoder takes.
fn fields(section: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    decode(section, 1 << 20, |name, value| {
        out.push((name.to_vec(), value.to_vec()));
        Ok::<(), ()>(())
    })
    .expect("a section that decodes");
    out
}

fn line(name: &str, value: &str) -> Vec<u8> {
    let mut out = Vec::new();
    field(&mut out, name.as_bytes(), value.as_bytes());
    out
}

#[test]
fn a_line_that_the_static_table_has_is_one_byte_and_one_that_has_the_name_is_a_name_with_a_value() {
    // RFC 9204, Appendix A: `:status 200` is 25, `:status 204` is 64 (which does not fit the 6 bits), the field
    // `content-length: 0` is 4, and `content-type: text/html; charset=utf-8` is 52.
    assert_eq!(line(":status", "200"), [0xd9]);
    assert_eq!(line(":status", "204"), [0xff, 0x01]);
    assert_eq!(line("content-length", "0"), [0xc4]);
    assert_eq!(line("content-type", "text/html; charset=utf-8"), [0xf4]);
    // The name of the first entry of its name, with a value that is not in the table: 24 is `:status`, and a 502 is
    // coded in 2 bytes (the digits 5, 0 and 2 have 6, 5 and 5 bits), so the length 2 has the bit of the code.
    assert_eq!(line(":status", "502")[..3], [0x5f, 0x09, 0x82]);
    // `age` is the 2nd entry; the string has as many bytes as it is, for its code is longer.
    assert_eq!(line("age", "~~~"), [0x52, 0x03, b'~', b'~', b'~']);
}

#[test]
fn a_name_that_the_table_has_not_is_written_with_its_own_name_and_a_string_is_coded_when_that_is_shorter()
 {
    // `x-request-id` has no entry. The name has 12 bytes, which a prefix of 3 bits holds as 7 and one more byte; its
    // code is shorter than it, so it is coded.
    let written = line("x-request-id", "a8981a9d32f09c90-1");
    let mut back = Vec::new();
    begin(&mut back);
    back.extend_from_slice(&written);
    assert_eq!(
        fields(&back),
        [(b"x-request-id".to_vec(), b"a8981a9d32f09c90-1".to_vec())]
    );
    assert!(written.len() < 2 + 12 + 1 + 18);
    // A value that coding does not make shorter stays as it is.
    let raw = line("x-a", "~~~~");
    assert_eq!(&raw[raw.len() - 5..], [0x04, b'~', b'~', b'~', b'~']);
}

#[test]
fn a_section_is_read_back_by_the_decoder_whatever_the_lines_are() {
    let lines = [
        (":status", "200"),
        (":status", "418"),
        ("server", "core"),
        ("date", "Sun, 06 Nov 1994 08:49:37 GMT"),
        ("set-cookie", "a=b; Path=/; Secure"),
        ("x-long", &"v".repeat(300)),
        ("x-empty", ""),
        ("accept-ranges", "none"),
        (
            "content-security-policy",
            "script-src 'none'; object-src 'none'; base-uri 'none'",
        ),
    ];
    let mut section = Vec::new();
    begin(&mut section);
    for (name, value) in lines {
        field(&mut section, name.as_bytes(), value.as_bytes());
    }
    let want: Vec<(Vec<u8>, Vec<u8>)> = lines
        .iter()
        .map(|(name, value)| (name.as_bytes().to_vec(), value.as_bytes().to_vec()))
        .collect();
    assert_eq!(fields(&section), want);
}
