//! The field sections of HTTP/3 (QPACK, RFC 9204), with the static table and without a dynamic table.
//!
//! This is the decoder of an endpoint that tells its peer `SETTINGS_QPACK_MAX_TABLE_CAPACITY` 0 and
//! `SETTINGS_QPACK_BLOCKED_STREAMS` 0: no section waits for anything, and none refers to what an earlier one sent.
//! `decode` reads one whole section, the payload of a HEADERS frame that the frame reader has held, and gives its field
//! lines, one at a time and in order, to the one who asked for them. A line is an entry of the static table by its
//! number, or the name of such an entry with a value of its own, or a name and a value of its own; a string is as it is
//! or Huffman coded. A section that needs the dynamic table is refused: a Required Insert Count that is not 0, a line
//! that names an entry of that table (by its number or for its name), and a line with a post-base index, which can
//! only refer to it. The bit that tells that a line may not be indexed is read and has no effect, for no line is put
//! into a table here. An index past the static table is refused, as is a section that stops inside a line.
//!
//! A section has a budget, the `max_header_list` of the caller, counted as RFC 9114 counts a field section (section
//! 4.2.2): the length of the name and of the value of each line, and 32 more. It is counted from the first byte of a
//! line: the 32 and then each string are taken from what is left before the string is read or made, so the line that
//! does not fit ends the section there (`Failure::TooLarge`). A line that names an entry of the static table is charged
//! the length of that entry's name and value, as a line with strings of that length is, so a run of lines of one or two
//! bytes cannot make more than the budget. A Huffman string is counted as it is decoded (see `huffman`), for its length
//! is that of its code and not of what it makes. The lines are not collected: the name and the value that are handed
//! over are the entry of the table, or the bytes of the section, or one of two buffers that the next line makes use of
//! again.
//!
//! An integer has a prefix of 3 to 8 bits (RFC 7541, section 5.1). It is read to 62 bits at most, in at most 9 bytes
//! after the prefix: a longer one and a value over 2^62 - 1 are refused, and no sum of its bytes can run over.
//!
//! What a name or a value may hold (lower-case names, the pseudo-header fields, the fields that belong to one HTTP/1.1
//! connection, the bytes that a value may not have) is not looked at: that is for the one who is given the lines.
//!
//! The streams of QPACK that the client opens are read here too: its encoder stream may say nothing but that the
//! dynamic table has no size, and its decoder stream nothing but that it gave up a stream (`Cancellations`).

use self::huffman::decode_into;
use self::table::ENTRIES;

pub mod encode;
mod huffman;
mod table;

/// The bytes that RFC 9114 adds to the name and the value of a field line for the size of a field section.
const OVERHEAD: usize = 32;
/// The largest value of an integer that is accepted, and the most bytes of continuation that it may have.
const INTEGER_MAX: u64 = (1 << 62) - 1;
const CONTINUATIONS: u32 = 9;

/// Why a section was not decoded, or why the one who was given its lines stopped it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure<E> {
    /// What came is not accepted: the dynamic table, an index past the static table, bytes that stop inside a line,
    /// a string whose Huffman code is not right, an integer past its limits.
    Invalid,
    /// The section is over the budget.
    TooLarge,
    /// The one who was given a line refused it.
    Refused(E),
}

/// What is wrong with a section, as far as the decoder knows (it has no `E`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    Invalid,
    TooLarge,
}

impl<E> From<Fault> for Failure<E> {
    fn from(fault: Fault) -> Failure<E> {
        match fault {
            Fault::Invalid => Failure::Invalid,
            Fault::TooLarge => Failure::TooLarge,
        }
    }
}

/// Gives each field line of the encoded section `block` to `each`, as a name and a value, in order, if their size is
/// `budget` at most. `each` may refuse a line, and that ends the section.
pub fn decode<E, F>(block: &[u8], budget: usize, mut each: F) -> Result<(), Failure<E>>
where
    F: FnMut(&[u8], &[u8]) -> Result<(), E>,
{
    let mut input = Input {
        rest: block,
        left: budget,
    };
    input.prefix()?;
    let (mut name, mut value) = (Vec::new(), Vec::new());
    // Every turn reads a byte at least.
    while let Some((&first, rest)) = input.rest.split_first() {
        input.rest = rest;
        input.charge(OVERHEAD)?;
        let given = if first & 0x80 != 0 {
            let (name, value) = input.indexed(first)?;
            each(name, value)
        } else if first & 0x40 != 0 {
            let name = input.name_reference(first)?;
            let value = input.value(&mut value)?;
            each(name, value)
        } else if first & 0x20 != 0 {
            let name = input.string(first, 0x08, 3, &mut name)?;
            let value = input.value(&mut value)?;
            each(name, value)
        } else {
            // A post-base index: the dynamic table.
            return Err(Failure::Invalid);
        };
        given.map_err(Failure::Refused)?;
    }
    Ok(())
}

/// The entry of the static table with the number `index`.
fn entry(index: u64) -> Result<(&'static [u8], &'static [u8]), Fault> {
    usize::try_from(index)
        .ok()
        .and_then(|index| ENTRIES.get(index))
        .copied()
        .ok_or(Fault::Invalid)
}

/// What is left to read of a section, and what is left of its budget.
struct Input<'a> {
    rest: &'a [u8],
    left: usize,
}

impl<'a> Input<'a> {
    /// Takes `size` from the budget.
    fn charge(&mut self, size: usize) -> Result<(), Fault> {
        self.left = self.left.checked_sub(size).ok_or(Fault::TooLarge)?;
        Ok(())
    }

    /// The next byte.
    fn byte(&mut self) -> Result<u8, Fault> {
        let (&first, rest) = self.rest.split_first().ok_or(Fault::Invalid)?;
        self.rest = rest;
        Ok(first)
    }

    /// The prefix of a section (RFC 9204, section 4.5.1): a Required Insert Count, which is 0 when nothing of the
    /// dynamic table is needed, and the Base, a sign and a number, which is of no use then.
    fn prefix(&mut self) -> Result<(), Fault> {
        let first = self.byte()?;
        if self.integer(first, 8)? != 0 {
            return Err(Fault::Invalid);
        }
        let second = self.byte()?;
        self.integer(second, 7)?;
        // A Base that is less than the Required Insert Count: it would be below 0 (section 4.5.1.2).
        if second & 0x80 != 0 {
            return Err(Fault::Invalid);
        }
        Ok(())
    }

    /// An integer with a prefix of `bits` bits in `first`, and then its bytes of continuation (RFC 7541, section 5.1).
    fn integer(&mut self, first: u8, bits: u32) -> Result<u64, Fault> {
        let mask = u8::MAX >> (8 - bits);
        let mut value = u64::from(first & mask);
        if value < u64::from(mask) {
            return Ok(value);
        }
        for shift in (0..CONTINUATIONS).map(|n| n * 7) {
            let byte = self.byte()?;
            // At most 127 << 56 and the sum of what came before, which cannot reach 2^64.
            value += u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return if value <= INTEGER_MAX {
                    Ok(value)
                } else {
                    Err(Fault::Invalid)
                };
            }
        }
        Err(Fault::Invalid)
    }

    /// A string literal, with the length in `first` (a prefix of `bits` bits, and the flag of Huffman coding `flag`):
    /// the bytes of the section, or, for a coded one, `buf` with what it makes.
    fn string<'b>(
        &mut self,
        first: u8,
        flag: u8,
        bits: u32,
        buf: &'b mut Vec<u8>,
    ) -> Result<&'b [u8], Fault>
    where
        'a: 'b,
    {
        let length = usize::try_from(self.integer(first, bits)?).map_err(|_| Fault::TooLarge)?;
        let huffman = first & flag != 0;
        // The length of a string that is not coded is its size: it is taken from the budget before anything is made
        // of the string, and before the section is looked at for as many bytes. The length of a coded one is that of
        // its code, and its size is taken as the string is decoded.
        if !huffman {
            self.charge(length)?;
        }
        let rest: &'a [u8] = self.rest;
        let (bytes, rest) = rest.split_at_checked(length).ok_or(Fault::Invalid)?;
        self.rest = rest;
        if huffman {
            decode_into(bytes, self.left, buf)?;
            self.charge(buf.len())?;
            Ok(&buf[..])
        } else {
            Ok(bytes)
        }
    }

    /// The value of a line with a name: the string that follows, with a prefix of 7 bits.
    fn value<'b>(&mut self, buf: &'b mut Vec<u8>) -> Result<&'b [u8], Fault>
    where
        'a: 'b,
    {
        let first = self.byte()?;
        self.string(first, 0x80, 7, buf)
    }

    /// An indexed field line (section 4.5.2): `1T` and a number of 6 bits. The table is the static one when T is 1.
    fn indexed(&mut self, first: u8) -> Result<(&'static [u8], &'static [u8]), Fault> {
        if first & 0x40 == 0 {
            return Err(Fault::Invalid);
        }
        let (name, value) = entry(self.integer(first, 6)?)?;
        self.charge(name.len() + value.len())?;
        Ok((name, value))
    }

    /// The name of an entry, for a line with a value of its own (section 4.5.4): `01NT` and a number of 4 bits.
    fn name_reference(&mut self, first: u8) -> Result<&'static [u8], Fault> {
        if first & 0x10 == 0 {
            return Err(Fault::Invalid);
        }
        let (name, _) = entry(self.integer(first, 4)?)?;
        self.charge(name.len())?;
        Ok(name)
    }
}

/// What the decoder stream of a client may say (RFC 9204, section 4.4): the proxy has no dynamic table and sends no
/// section that refers to one, so a Section Acknowledgment or an Insert Count Increment has nothing to be about. A
/// Stream Cancellation is the only one: `01` and the number of a stream, an integer with a prefix of 6 bits.
pub struct Cancellations {
    /// The bytes of continuation of the integer that is being read; none if none is.
    continued: Option<u32>,
}

impl Cancellations {
    pub fn new() -> Cancellations {
        Cancellations { continued: None }
    }

    /// Whether `bytes`, the next ones of the stream, are Stream Cancellations.
    pub fn accepts(&mut self, bytes: &[u8]) -> bool {
        for &byte in bytes {
            match self.continued {
                None => {
                    if byte & 0xc0 != 0x40 {
                        return false;
                    }
                    if byte & 0x3f == 0x3f {
                        self.continued = Some(0);
                    }
                }
                Some(seen) => {
                    if seen >= CONTINUATIONS {
                        return false;
                    }
                    self.continued = (byte & 0x80 != 0).then_some(seen + 1);
                }
            }
        }
        true
    }
}

impl Default for Cancellations {
    fn default() -> Cancellations {
        Cancellations::new()
    }
}

/// Whether `bytes`, the next ones of the encoder stream of a client, are what it may say: that the dynamic table has
/// no size (RFC 9204, section 4.3.1: `001` and a capacity of 0 with a prefix of 5 bits, which is the one byte 0x20).
/// The proxy tells the client that the table has no size, and the client has no more to say to it.
pub fn is_empty_table(bytes: &[u8]) -> bool {
    bytes.iter().all(|&byte| byte == 0x20)
}

#[cfg(test)]
mod tests;
