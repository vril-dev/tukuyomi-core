//! The header of the PROXY protocol, versions 1 and 2, which a load balancer in front of the proxy writes first on each
//! connection it makes, to tell the address of the client that the connection is for.
//!
//! `read` takes the bytes of the header from a stream and not one byte after them: what follows is the HTTP or the TLS
//! of the client, which the stream goes on with. So it keeps no buffer, and asks for the bytes in the order that the
//! two forms need them. It reads 12 bytes first. A header of version 2 opens with a signature of 12 bytes, and the
//! shortest header of version 1 (`PROXY UNKNOWN` and its CRLF) has 15, so the 12 bytes are inside either header and
//! tell which of the two it is. Version 2 goes on with 4 bytes (the version and the command, the family and the
//! transport, the length of what follows). They are checked, and the length is compared with the limit of 4096 bytes
//! for the whole header, before the bytes that it counts are read, exactly as many as it says. Version 1 goes on one
//! byte at a time up to the LF, for the line has no length: it is 107 bytes at most, its CRLF included.
//!
//! A header of version 2 has the version 2 and the command LOCAL or PROXY. A header that names no source (LOCAL,
//! whatever its family says; PROXY with the family UNSPEC; `PROXY UNKNOWN` of version 1) leaves the peer of the
//! connection as the client. PROXY names a source with TCP over IPv4 or over IPv6, and any other family or
//! transport (UDP, a Unix socket) is refused, as is a length that leaves out a byte of the addresses and the ports
//! of the family. The bytes after the addresses (the TLV vectors) are read and not looked at, the checksum among
//! them (the type 0x03) not checked. A header of version 2 is 4096 bytes at most, the 16 that open it included. A
//! header of version 1 is `PROXY`, `TCP4` or `TCP6`, a source address, a destination address, a source port and a
//! destination port, with one blank between the words, no zone in an address, and no leading zero or sign in a
//! number. The destination of version 1 is checked as the source is, and is not used; that of version 2 is skipped.
//! An IPv4-mapped address is the IPv4 address it holds.
//!
//! One header is read. A second one behind it is the input of the HTTP or the TLS that follows. The source is not
//! judged: it may be an unspecified or a multicast address, for the load balancer that names it is trusted.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncRead, AsyncReadExt};

/// The signature that opens a header of version 2.
const SIGNATURE: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// The word and the blank that open a header of version 1.
const V1_OPEN: &[u8] = b"PROXY ";
/// The bytes that are read first: all of the signature of version 2, and fewer than the shortest header of version 1.
const FIRST: usize = 12;
/// The most bytes of a header of version 1, its CRLF included.
const V1_MAX: usize = 107;
/// The most bytes of a header of version 2, the 16 that open it included.
const V2_MAX: usize = 4096;
/// The bytes of a header of version 2 that are not its address block: the signature and the four after it.
const V2_OPEN: usize = 16;
/// The version 2 and the command LOCAL, and the version 2 and the command PROXY.
const V2_LOCAL: u8 = 0x20;
const V2_PROXY: u8 = 0x21;
/// The byte of the family and the transport: nothing is known, TCP over IPv4, TCP over IPv6.
const UNSPEC: u8 = 0x00;
const TCP4: u8 = 0x11;
const TCP6: u8 = 0x21;

/// Why a header was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    /// What came is not a header that is accepted.
    Invalid,
    /// The stream ended, or could not be read, before the header was whole.
    Closed,
}

/// Reads the header at the start of `stream`, and not a byte after it. The address that the header names as the
/// source is `Some`, with the IP address as `to_canonical` makes it and the port as the header gives it; `None` is a
/// header that names none, so the peer of the connection is the client. The time that the header has is the caller's:
/// a read that is cancelled leaves the stream unusable, and the caller ends the connection.
pub async fn read<R>(stream: &mut R) -> Result<Option<SocketAddr>, Failure>
where
    R: AsyncRead + Unpin,
{
    let mut first = [0u8; FIRST];
    fill(stream, &mut first).await?;
    if first == SIGNATURE {
        read_v2(stream).await
    } else if first.starts_with(V1_OPEN) {
        read_v1(stream, first).await
    } else {
        Err(Failure::Invalid)
    }
}

/// Fills `bytes`, whole.
async fn fill<R>(stream: &mut R, bytes: &mut [u8]) -> Result<(), Failure>
where
    R: AsyncRead + Unpin,
{
    stream
        .read_exact(bytes)
        .await
        .map(drop)
        .map_err(|_| Failure::Closed)
}

/// The rest of a header of version 2, after the 12 bytes of its signature.
async fn read_v2<R>(stream: &mut R) -> Result<Option<SocketAddr>, Failure>
where
    R: AsyncRead + Unpin,
{
    let mut fixed = [0u8; 4];
    fill(stream, &mut fixed).await?;
    let [version_command, family, high, low] = fixed;
    if version_command != V2_LOCAL && version_command != V2_PROXY {
        return Err(Failure::Invalid);
    }
    // The length is compared with the limit before the bytes it counts are read.
    let length = usize::from(u16::from_be_bytes([high, low]));
    if V2_OPEN + length > V2_MAX {
        return Err(Failure::Invalid);
    }
    let mut block = vec![0u8; length];
    fill(stream, &mut block).await?;
    if version_command == V2_LOCAL {
        return Ok(None);
    }
    source_v2(family, &block)
}

/// The source that the address block of a header of version 2 with this family and transport byte names.
fn source_v2(family: u8, block: &[u8]) -> Result<Option<SocketAddr>, Failure> {
    match family {
        UNSPEC => Ok(None),
        TCP4 => {
            let (source, rest) = take::<4>(block)?;
            let (_destination, rest) = take::<4>(rest)?;
            let (port, rest) = take::<2>(rest)?;
            let (_destination_port, _) = take::<2>(rest)?;
            Ok(Some(SocketAddr::new(
                IpAddr::V4(Ipv4Addr::from(source)),
                u16::from_be_bytes(port),
            )))
        }
        TCP6 => {
            let (source, rest) = take::<16>(block)?;
            let (_destination, rest) = take::<16>(rest)?;
            let (port, rest) = take::<2>(rest)?;
            let (_destination_port, _) = take::<2>(rest)?;
            Ok(Some(SocketAddr::new(
                IpAddr::V6(Ipv6Addr::from(source)).to_canonical(),
                u16::from_be_bytes(port),
            )))
        }
        _ => Err(Failure::Invalid),
    }
}

/// The first `N` bytes of `bytes`, and what is left; a block that is shorter is not a header.
fn take<const N: usize>(bytes: &[u8]) -> Result<([u8; N], &[u8]), Failure> {
    let (head, rest) = bytes.split_first_chunk::<N>().ok_or(Failure::Invalid)?;
    Ok((*head, rest))
}

/// The rest of a header of version 1, after its first 12 bytes, which begin with `PROXY `.
async fn read_v1<R>(stream: &mut R, first: [u8; FIRST]) -> Result<Option<SocketAddr>, Failure>
where
    R: AsyncRead + Unpin,
{
    // The shortest header has 15 bytes. A CR or a LF in the first 12 is a line that ends too soon, or a CR where only
    // the one before the LF may be.
    if first.iter().any(|&byte| byte == b'\r' || byte == b'\n') {
        return Err(Failure::Invalid);
    }
    let mut line = [0u8; V1_MAX];
    line[..FIRST].copy_from_slice(&first);
    let mut len = FIRST;
    while line[len - 1] != b'\n' {
        // The 108th byte is not read.
        if len == V1_MAX {
            return Err(Failure::Invalid);
        }
        line[len] = stream.read_u8().await.map_err(|_| Failure::Closed)?;
        len += 1;
    }
    source_v1(&line[..len])
}

/// The source that a header of version 1 names. `line` is all of it, from `PROXY ` to the LF.
fn source_v1(line: &[u8]) -> Result<Option<SocketAddr>, Failure> {
    // It ends with a CRLF, and no CR or LF is before that.
    let fields = line
        .strip_prefix(V1_OPEN)
        .and_then(|rest| rest.strip_suffix(b"\r\n"))
        .ok_or(Failure::Invalid)?;
    if fields.iter().any(|&byte| byte == b'\r' || byte == b'\n') {
        return Err(Failure::Invalid);
    }
    // `UNKNOWN` is a word of its own, and what follows it up to the CRLF is of no use.
    if let Some(after) = fields.strip_prefix(b"UNKNOWN") {
        return match after.first() {
            None | Some(b' ') => Ok(None),
            Some(_) => Err(Failure::Invalid),
        };
    }
    let text = std::str::from_utf8(fields).map_err(|_| Failure::Invalid)?;
    let mut words = text.split(' ');
    let (
        Some(family),
        Some(source),
        Some(destination),
        Some(source_port),
        Some(destination_port),
        None,
    ) = (
        words.next(),
        words.next(),
        words.next(),
        words.next(),
        words.next(),
        words.next(),
    )
    else {
        return Err(Failure::Invalid);
    };
    // The destination is not used, and is held to the same rules as the source.
    let ip = address(family, source).ok_or(Failure::Invalid)?;
    address(family, destination).ok_or(Failure::Invalid)?;
    let port = port_number(source_port).ok_or(Failure::Invalid)?;
    port_number(destination_port).ok_or(Failure::Invalid)?;
    Ok(Some(SocketAddr::new(ip.to_canonical(), port)))
}

/// The address `text` of the family `family` (`TCP4` or `TCP6`): the address of the family, as `FromStr` takes it.
fn address(family: &str, text: &str) -> Option<IpAddr> {
    match family {
        "TCP4" => text.parse::<Ipv4Addr>().ok().map(IpAddr::V4),
        "TCP6" => text.parse::<Ipv6Addr>().ok().map(IpAddr::V6),
        _ => None,
    }
}

/// A port: decimal digits only, 0 to 65535, and no leading zero unless the port is `0`.
fn port_number(text: &str) -> Option<u16> {
    let digits = text.as_bytes();
    if digits.is_empty()
        || digits.len() > 5
        || !digits.iter().all(u8::is_ascii_digit)
        || (digits.len() > 1 && digits[0] == b'0')
    {
        return None;
    }
    text.parse().ok()
}

#[cfg(test)]
mod tests;
