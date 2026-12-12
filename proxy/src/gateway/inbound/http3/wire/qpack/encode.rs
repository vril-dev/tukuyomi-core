//! The field sections of a response (QPACK, RFC 9204), written with the static table and no dynamic table.
//!
//! A section begins with a Required Insert Count of 0 and a Base of 0 (section 4.5.1), which tell that no line refers
//! to the dynamic table. A line is an entry of the static table by its number when the name and the value are those
//! of an entry (section 4.5.2), else the name of an entry by its number with a value of its own (section 4.5.4), else
//! a name and a value of its own (section 4.5.6). The "never indexed" bit is 0 on every line: nothing is put into a
//! table. A string is Huffman coded when that takes fewer bytes, as it is, otherwise.

use super::huffman::{encode as huffman_encode, encoded_len};
use super::table::ENTRIES;

/// The start of a section that refers to no dynamic table.
pub fn begin(out: &mut Vec<u8>) {
    out.extend_from_slice(&[0, 0]);
}

/// Adds the line of the field `name` (lower-case) with `value`.
pub fn field(out: &mut Vec<u8>, name: &[u8], value: &[u8]) {
    let mut by_name = None;
    for (index, (entry_name, entry_value)) in ENTRIES.iter().enumerate() {
        if *entry_name == name {
            if *entry_value == value {
                // An indexed line from the static table: `11` and the number with a prefix of 6 bits.
                integer(out, 0xc0, 6, index);
                return;
            }
            by_name.get_or_insert(index);
        }
    }
    match by_name {
        // A line with the name of an entry: `0101` and the number with a prefix of 4 bits, and the value.
        Some(index) => {
            integer(out, 0x50, 4, index);
        }
        // A line with a name of its own: `0010` and then the name as a string with a prefix of 3 bits.
        None => string(out, 0x20, 3, name),
    }
    string(out, 0x00, 7, value);
}

/// Adds `value` as an integer with a prefix of `bits` bits; `first` has the bits before the prefix (RFC 7541, 5.1).
fn integer(out: &mut Vec<u8>, first: u8, bits: u32, value: usize) {
    let max = (1usize << bits) - 1;
    if value < max {
        out.push(first | u8::try_from(value).unwrap_or(0));
        return;
    }
    out.push(first | u8::try_from(max).unwrap_or(0));
    let mut rest = value - max;
    while rest >= 0x80 {
        out.push(0x80 | u8::try_from(rest & 0x7f).unwrap_or(0));
        rest >>= 7;
    }
    out.push(u8::try_from(rest).unwrap_or(0));
}

/// Adds `bytes` as a string whose length has a prefix of `bits` bits, with the bits `first` before the one that tells
/// whether it is coded (that bit is the one just above the prefix).
fn string(out: &mut Vec<u8>, first: u8, bits: u32, bytes: &[u8]) {
    let coded = encoded_len(bytes) < bytes.len();
    let flag = if coded { 1u8 << bits } else { 0 };
    if coded {
        integer(out, first | flag, bits, encoded_len(bytes));
        huffman_encode(bytes, out);
    } else {
        integer(out, first, bits, bytes.len());
        out.extend_from_slice(bytes);
    }
}

#[cfg(test)]
mod tests;
