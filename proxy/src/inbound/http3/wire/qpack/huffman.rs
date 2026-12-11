//! The Huffman code of the strings of HPACK and QPACK (RFC 7541, section 5.2 and Appendix B), for decoding and for
//! encoding.
//!
//! `decode` walks a tree of the 257 codes (the 256 octets and the end of the string, `EOS`), bit by bit, which the
//! compiler builds from the table. It counts the bytes that it makes as it makes them, and stops at the limit that it
//! is given, so a string of the shortest codes (5 bits, which make 1.6 bytes of each byte) has no more room than the
//! caller left it. What follows the last code is padding: at most 7 bits, all of them 1 (the bits that open `EOS`). A
//! string with more padding, with other bits in it, or with `EOS` inside is not a string.
//!
//! `encode` writes the codes one after the other and fills the last byte with the bits of `EOS`; `encoded_len` says how
//! many bytes that takes, for the one who writes a string to choose between the code and the string as it is.

use self::codes::CODES;
use super::Fault;

mod codes;

/// A node of the tree that has no child there yet, and the number that is added to a symbol to make a leaf. The symbol
/// 256 is `EOS`, which may not be in a string.
const UNSET: u16 = u16::MAX;
const LEAF: u16 = 256;
/// The code is complete, so the tree has a node less than it has leaves.
const NODES: usize = 256;

/// The tree: each node has the child for a bit 0 and the child for a bit 1, which is the number of a node, or `LEAF`
/// and the symbol. The root is node 0.
static TREE: [[u16; 2]; NODES] = tree();

/// Makes the tree from `CODES`. The compiler stops if the table does not fit it.
const fn tree() -> [[u16; 2]; NODES] {
    let mut tree = [[UNSET; 2]; NODES];
    // The nodes that have a number so far; the root is the first.
    let mut used: u16 = 1;
    let mut symbol: u16 = 0;
    while (symbol as usize) < CODES.len() {
        let (code, len) = CODES[symbol as usize];
        let mut node = 0usize;
        let mut bit = len;
        // The bits of the code but the last lead to nodes; the last one leads to the leaf.
        while bit > 1 {
            bit -= 1;
            let side = ((code >> bit) & 1) as usize;
            if tree[node][side] == UNSET {
                tree[node][side] = used;
                used += 1;
            }
            node = tree[node][side] as usize;
        }
        tree[node][(code & 1) as usize] = LEAF + symbol;
        symbol += 1;
    }
    tree
}

/// The string that the Huffman code `input` stands for, of `limit` bytes at most, as `out` (what it held is dropped).
pub(super) fn decode_into(input: &[u8], limit: usize, out: &mut Vec<u8>) -> Result<(), Fault> {
    out.clear();
    // The shortest code has 5 bits, so `input` makes 8/5 of its length at most.
    out.reserve(limit.min(input.len().saturating_mul(8) / 5));
    let mut node = 0usize;
    // The bits after the last symbol, and whether all of them are 1.
    let mut tail = 0u8;
    let mut ones = true;
    for &byte in input {
        for shift in (0..8).rev() {
            let bit = usize::from((byte >> shift) & 1);
            let next = TREE[node][bit];
            if next < LEAF {
                node = usize::from(next);
                tail += 1;
                ones &= bit == 1;
                continue;
            }
            // The symbol of a leaf is below 256 but for `EOS`.
            let symbol = u8::try_from(next - LEAF).map_err(|_| Fault::Invalid)?;
            if out.len() >= limit {
                return Err(Fault::TooLarge);
            }
            out.push(symbol);
            node = 0;
            tail = 0;
            ones = true;
        }
    }
    if tail > 7 || !ones {
        return Err(Fault::Invalid);
    }
    Ok(())
}

/// The bytes that the Huffman code of `input` takes.
pub(super) fn encoded_len(input: &[u8]) -> usize {
    let bits: usize = input
        .iter()
        .map(|&byte| usize::from(CODES[usize::from(byte)].1))
        .sum();
    bits.div_ceil(8)
}

/// Adds the Huffman code of `input` to `out`: the codes one after the other, and the bits of `EOS` that fill the last
/// byte (RFC 7541, section 5.2).
pub(super) fn encode(input: &[u8], out: &mut Vec<u8>) {
    // Fewer than 8 bits are kept between the symbols, and a code has 30 at most, so 37 bits are the most.
    let mut bits: u64 = 0;
    let mut count: u32 = 0;
    for &byte in input {
        let (code, len) = CODES[usize::from(byte)];
        bits = (bits << len) | u64::from(code);
        count += u32::from(len);
        while count >= 8 {
            count -= 8;
            out.push(u8::try_from((bits >> count) & 0xff).unwrap_or(0));
        }
        bits &= (1 << count) - 1;
    }
    if count > 0 {
        let fill = 8 - count;
        out.push(u8::try_from(((bits << fill) | ((1 << fill) - 1)) & 0xff).unwrap_or(0));
    }
}

#[cfg(test)]
mod tests;
