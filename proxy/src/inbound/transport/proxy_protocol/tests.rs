use std::future::Future;
use std::time::Duration;

use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Builder;
use tokio::time::timeout;

use super::*;

/// Runs a test body; a body that hangs fails the test instead of the run.
fn run<F: Future>(body: F) -> F::Output {
    Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            timeout(Duration::from_secs(60), body)
                .await
                .expect("the test hung")
        })
}

fn sock(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

/// What `read` makes of `bytes`, and the bytes that it leaves.
fn reads(bytes: &[u8]) -> (Result<Option<SocketAddr>, Failure>, Vec<u8>) {
    run(async {
        let mut input = bytes;
        let got = read(&mut input).await;
        (got, input.to_vec())
    })
}

/// The header of version 2 with this version and command, this family and transport, and this address block.
fn v2(command: u8, family: u8, block: &[u8]) -> Vec<u8> {
    let mut header = SIGNATURE.to_vec();
    header.push(command);
    header.push(family);
    header.extend(u16::try_from(block.len()).unwrap().to_be_bytes());
    header.extend(block);
    header
}

/// The address block of TCP over IPv4: the source and a destination, and their ports.
fn block4(source: [u8; 4], port: u16) -> Vec<u8> {
    [
        &source[..],
        &[198, 51, 100, 1][..],
        &port.to_be_bytes()[..],
        &[1, 187][..],
    ]
    .concat()
}

/// The same over IPv6.
fn block6(source: Ipv6Addr, port: u16) -> Vec<u8> {
    let destination = Ipv6Addr::LOCALHOST;
    [
        &source.octets()[..],
        &destination.octets()[..],
        &port.to_be_bytes()[..],
        &[1, 187][..],
    ]
    .concat()
}

const TAIL: &[u8] = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";

#[test]
fn a_header_of_version_2_names_the_source_and_the_bytes_after_it_are_left() {
    // TCP over IPv4 with a TLV vector after the addresses (a checksum that is wrong, which is not looked at), TCP over
    // IPv6, and an IPv4-mapped address, which is the IPv4 address it holds.
    let tlv = [0x03, 0x00, 0x04, 0, 0, 0, 0];
    let ipv6: Ipv6Addr = "2001:db8::7".parse().unwrap();
    for (header, source) in [
        (
            v2(
                V2_PROXY,
                TCP4,
                &[&block4([192, 0, 2, 7], 51000)[..], &tlv[..]].concat(),
            ),
            "192.0.2.7:51000",
        ),
        (
            v2(V2_PROXY, TCP6, &block6(ipv6, 4000)),
            "[2001:db8::7]:4000",
        ),
        (
            v2(
                V2_PROXY,
                TCP6,
                &block6("::ffff:192.0.2.7".parse().unwrap(), 4000),
            ),
            "192.0.2.7:4000",
        ),
    ] {
        let (got, left) = reads(&[&header[..], TAIL].concat());
        assert_eq!(got, Ok(Some(sock(source))), "{source}");
        assert_eq!(left, TAIL, "{source}");
    }
}

#[test]
fn a_header_that_names_no_source_leaves_the_peer_as_the_client_and_its_length_is_read_through() {
    let tlv = [0xea, 0x00, 0x05, b'v', b'p', b'c', b'e', b'-'];
    for header in [
        // LOCAL with a vector, PROXY with the family UNSPEC, and `UNKNOWN` of version 1, with what follows the word
        // that is of no use (a byte that is not text included).
        v2(V2_LOCAL, TCP4, &tlv),
        v2(V2_PROXY, UNSPEC, &tlv),
        b"PROXY UNKNOWN\r\n".to_vec(),
        b"PROXY UNKNOWN \xff\xfe 1.2.3.4\r\n".to_vec(),
    ] {
        let (got, left) = reads(&[&header[..], TAIL].concat());
        assert_eq!(got, Ok(None), "{header:?}");
        assert_eq!(left, TAIL, "{header:?}");
    }
}

#[test]
fn a_header_of_version_2_that_is_not_accepted_is_refused() {
    let block = block4([192, 0, 2, 7], 80);
    // A datagram, a version that is not 2, a command that is not LOCAL or PROXY.
    for header in [
        v2(V2_PROXY, 0x12, &block),
        v2(0x11, TCP4, &block),
        v2(0x22, TCP4, &block),
    ] {
        assert_eq!(reads(&header).0, Err(Failure::Invalid), "{header:?}");
    }
    // The block holds the addresses and the ports of its family: that length is accepted, and one byte less is not.
    let ipv6 = block6("2001:db8::7".parse().unwrap(), 80);
    for (family, block) in [(TCP4, block), (TCP6, ipv6)] {
        let short = block.len() - 1;
        assert!(matches!(
            reads(&v2(V2_PROXY, family, &block)).0,
            Ok(Some(_))
        ));
        let header = v2(V2_PROXY, family, &block[..short]);
        assert_eq!(reads(&header).0, Err(Failure::Invalid), "{family:#x}");
    }
}

#[test]
fn a_header_of_version_2_has_4096_bytes_at_most_and_its_length_is_compared_with_that_before_it_is_read()
 {
    // 16 and 4080: the whole header is 4096 bytes, the most.
    let mut block = block4([192, 0, 2, 7], 80);
    block.resize(4080, 0);
    let header = v2(V2_PROXY, TCP4, &block);
    assert_eq!(header.len(), 4096);
    let (got, left) = reads(&[&header[..], TAIL].concat());
    assert_eq!((got, left), (Ok(Some(sock("192.0.2.7:80"))), TAIL.to_vec()));
    // One byte more is refused with the 16 bytes that open it alone: it is Invalid, not Closed, so none of the bytes
    // that its length counts was waited for.
    let mut open = v2(V2_PROXY, TCP4, &[]);
    open.truncate(14);
    open.extend(4081u16.to_be_bytes());
    assert_eq!(reads(&open), (Err(Failure::Invalid), Vec::new()));
}

#[test]
fn a_header_of_version_1_names_the_source_and_the_bytes_after_it_are_left() {
    for (line, source) in [
        // The ports at their two ends.
        (
            "PROXY TCP4 192.0.2.7 198.51.100.1 0 65535\r\n",
            "192.0.2.7:0",
        ),
        (
            "PROXY TCP6 2001:db8::7 2001:db8::1 51000 443\r\n",
            "[2001:db8::7]:51000",
        ),
        (
            "PROXY TCP6 ::ffff:192.0.2.7 ::1 65535 0\r\n",
            "192.0.2.7:65535",
        ),
    ] {
        let (got, left) = reads(&[line.as_bytes(), TAIL].concat());
        assert_eq!(got, Ok(Some(sock(source))), "{line}");
        assert_eq!(left, TAIL, "{line}");
    }
}

#[test]
fn a_header_of_version_1_has_107_bytes_at_most_with_its_crlf_and_the_next_byte_is_not_read() {
    // `PROXY UNKNOWN ` has 14 bytes and the CRLF 2: 91 bytes between them make 107.
    let line = |between: usize| [&b"PROXY UNKNOWN "[..], &vec![b'x'; between], b"\r\n"].concat();
    assert_eq!(line(91).len(), 107);
    assert_eq!(
        reads(&[&line(91)[..], TAIL].concat()),
        (Ok(None), TAIL.to_vec())
    );
    // 108 bytes: the 107th is not the LF, and the reader stops there with the LF unread.
    assert_eq!(reads(&line(92)), (Err(Failure::Invalid), b"\n".to_vec()));
}

#[test]
fn a_header_of_version_1_with_a_fault_is_refused() {
    let refused = [
        // A LF without its CR, a CR that is not before the LF, and a CR or a LF in the first 12 bytes.
        "PROXY TCP4 192.0.2.7 198.51.100.1 51000 443\n",
        "PROXY TCP4 192.0.2.7\r198.51.100.1 51000 443\r\n",
        "PROXY \r\n0123456789\r\n",
        // A port with a leading zero, a sign, and past the range.
        "PROXY TCP4 192.0.2.7 198.51.100.1 080 443\r\n",
        "PROXY TCP4 192.0.2.7 198.51.100.1 +80 443\r\n",
        "PROXY TCP4 192.0.2.7 198.51.100.1 65536 443\r\n",
        // An IPv4 address with a leading zero, an address that is not of the family (both ways), and a zone.
        "PROXY TCP4 192.0.2.07 198.51.100.1 51000 443\r\n",
        "PROXY TCP4 2001:db8::7 198.51.100.1 51000 443\r\n",
        "PROXY TCP6 192.0.2.7 2001:db8::1 51000 443\r\n",
        "PROXY TCP6 fe80::1%eth0 fe80::2 51000 443\r\n",
        // The destination is held to the rules of the source.
        "PROXY TCP4 192.0.2.7 198.51.100.256 51000 443\r\n",
        // `UNKNOWN` is a word of its own, and the words are five with one blank between them.
        "PROXY UNKNOWNX\r\n",
        "PROXY TCP4  192.0.2.7 198.51.100.1 51000 443\r\n",
        "PROXY TCP4 192.0.2.7 198.51.100.1 51000 443 \r\n",
    ];
    for line in refused {
        assert_eq!(reads(line.as_bytes()).0, Err(Failure::Invalid), "{line:?}");
    }
}

#[test]
fn what_is_not_a_header_is_refused_and_a_header_that_stops_is_closed() {
    for input in [
        &b"GET / HTTP/1.1\r\nHost: h\r\n\r\n"[..],
        b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03\x5a",
    ] {
        assert_eq!(reads(input).0, Err(Failure::Invalid), "{input:?}");
    }
    // The end of the stream before the header is whole, in version 2 and in version 1.
    let v2_header = v2(V2_PROXY, TCP4, &block4([192, 0, 2, 7], 80));
    let v1_header = b"PROXY TCP4 192.0.2.7 198.51.100.1 51000 443\r\n";
    for input in [&v2_header[..v2_header.len() - 1], &v1_header[..40]] {
        assert_eq!(reads(input).0, Err(Failure::Closed), "{input:?}");
    }
}

#[test]
fn the_reader_takes_no_byte_after_the_header_from_a_socket() {
    run(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        for header in [
            v2(V2_PROXY, TCP4, &block4([192, 0, 2, 7], 80)),
            b"PROXY TCP4 192.0.2.7 198.51.100.1 51000 443\r\n".to_vec(),
        ] {
            let mut client = TcpStream::connect(address).await.unwrap();
            let (mut server, _) = listener.accept().await.unwrap();
            // The header and the request arrive together.
            client
                .write_all(&[&header[..], TAIL].concat())
                .await
                .unwrap();
            assert!(matches!(read(&mut server).await, Ok(Some(_))));
            let mut left = vec![0u8; TAIL.len()];
            server.read_exact(&mut left).await.unwrap();
            assert_eq!(left, TAIL);
        }
    });
}
