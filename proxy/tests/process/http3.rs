//! HTTP/3 on a listener that ends TLS and has `http3`, in a real process.
//!
//! The certificates and the listener are those of `quic`. The client is written here, on the client of quinn of `quic`,
//! and shares no code of the proxy with it but two tables of data that the RFCs give (the static table of QPACK and the
//! codes of Huffman, `#[path]` below): the frames are written and read here, a request is encoded here (with indexed
//! lines for what the static table has, and no Huffman code), and a response is decoded here.

use std::env;
use std::future::Future;
use std::io::{Read, Write};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use quinn::{Connection, ReadError, ReadToEndError, RecvStream, SendStream, VarInt};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::time::{sleep, timeout};

use crate::quic::{NAME, Quic, add_listener, http3_on, lasting, metric, start};
use crate::reload::rewrite;
use crate::support::*;
use crate::tls::{Pki, client_trusting, over_tls, request};
use crate::{http2, quic};

#[path = "../../src/inbound/http3/wire/qpack/huffman/codes.rs"]
mod codes;
#[path = "../../src/inbound/http3/wire/qpack/table.rs"]
mod table;

/// The error codes of HTTP/3 that the tests look for.
const H3_NO_ERROR: u64 = 0x0100;
const H3_REQUEST_REJECTED: u64 = 0x010b;
const H3_STREAM_CREATION_ERROR: u64 = 0x0103;
const H3_FRAME_ERROR: u64 = 0x0106;
const H3_EXCESSIVE_LOAD: u64 = 0x0107;
const H3_ID_ERROR: u64 = 0x0108;
const H3_REQUEST_INCOMPLETE: u64 = 0x010d;
const H3_MESSAGE_ERROR: u64 = 0x010e;
const QPACK_ENCODER_STREAM_ERROR: u64 = 0x0201;

/// A variable-length integer of QUIC.
fn varint(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    match value {
        0..=0x3f => bytes[7..].to_vec(),
        0x40..=0x3fff => vec![bytes[6] | 0x40, bytes[7]],
        0x4000..=0x3fff_ffff => [&[bytes[4] | 0x80][..], &bytes[5..]].concat(),
        _ => [&[bytes[0] | 0xc0][..], &bytes[1..]].concat(),
    }
}

/// A frame of HTTP/3.
fn frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    [
        varint(frame_type),
        varint(u64::try_from(payload.len()).unwrap()),
        payload.to_vec(),
    ]
    .concat()
}

/// An integer with a prefix of `bits` bits (RFC 7541, section 5.1), after the bits `first`.
fn integer(out: &mut Vec<u8>, first: u8, bits: u32, mut value: usize) {
    let max = (1usize << bits) - 1;
    if value < max {
        out.push(first | u8::try_from(value).unwrap());
        return;
    }
    out.push(first | u8::try_from(max).unwrap());
    value -= max;
    while value >= 128 {
        out.push(0x80 | u8::try_from(value % 128).unwrap());
        value /= 128;
    }
    out.push(u8::try_from(value).unwrap());
}

/// The field section of a request, from the lines (pseudo-header fields first, as the caller gives them): a line that
/// the static table has as it is is its number, any other is a name and a value of its own, as they are.
fn section(lines: &[(&str, &str)]) -> Vec<u8> {
    let mut out = vec![0, 0];
    for (name, value) in lines {
        if let Some(index) = table::ENTRIES
            .iter()
            .position(|(n, v)| *n == name.as_bytes() && *v == value.as_bytes())
        {
            integer(&mut out, 0xc0, 6, index);
            continue;
        }
        integer(&mut out, 0x20, 3, name.len());
        out.extend_from_slice(name.as_bytes());
        integer(&mut out, 0x00, 7, value.len());
        out.extend_from_slice(value.as_bytes());
    }
    out
}

/// The lines of a request, the pseudo-header fields and then `fields`.
fn lines<'a>(
    method: &'a str,
    authority: &'a str,
    path: &'a str,
    fields: &[(&'a str, &'a str)],
) -> Vec<(&'a str, &'a str)> {
    let mut lines = vec![
        (":method", method),
        (":scheme", "https"),
        (":authority", authority),
        (":path", path),
    ];
    lines.extend_from_slice(fields);
    lines
}

/// A reader of the bytes of a section.
struct Cursor<'a>(&'a [u8]);

impl Cursor<'_> {
    fn byte(&mut self) -> u8 {
        let (&first, rest) = self.0.split_first().expect("a section that goes on");
        self.0 = rest;
        first
    }

    fn integer(&mut self, first: u8, bits: u32) -> usize {
        let max = (1usize << bits) - 1;
        let mut value = usize::from(first) & max;
        if value < max {
            return value;
        }
        let mut shift = 0;
        loop {
            let byte = self.byte();
            value += usize::from(byte & 0x7f) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                return value;
            }
        }
    }

    /// A string with the flag of Huffman at the bit `flag` of its first byte and a prefix of `bits` bits.
    fn string(&mut self, first: u8, flag: u8, bits: u32) -> String {
        let len = self.integer(first, bits);
        let (bytes, rest) = self.0.split_at(len);
        self.0 = rest;
        let text = if first & flag != 0 {
            huffman(bytes)
        } else {
            bytes.to_vec()
        };
        String::from_utf8(text).expect("a string of text")
    }
}

/// The text that the Huffman code `bytes` stands for.
fn huffman(bytes: &[u8]) -> Vec<u8> {
    let (mut bits, mut len, mut out) = (0u32, 0u8, Vec::new());
    for &byte in bytes {
        for shift in (0..8).rev() {
            bits = (bits << 1) | u32::from((byte >> shift) & 1);
            len += 1;
            if let Some(symbol) = codes::CODES
                .iter()
                .position(|&(code, l)| l == len && code == bits)
            {
                out.push(u8::try_from(symbol).expect("a symbol that is not the end of the string"));
                (bits, len) = (0, 0);
            }
        }
    }
    // What is left is the padding: ones, fewer than 8.
    assert!(len < 8 && bits == (1 << len) - 1, "the padding of a string");
    out
}

/// The lines of a section of a response.
fn read_section(bytes: &[u8]) -> Vec<(String, String)> {
    let mut cursor = Cursor(bytes);
    // No dynamic table: a Required Insert Count of 0 and a Base of 0.
    assert_eq!((cursor.byte(), cursor.byte()), (0, 0));
    let mut lines = Vec::new();
    while !cursor.0.is_empty() {
        let first = cursor.byte();
        if first & 0x80 != 0 {
            assert!(first & 0x40 != 0, "an indexed line of the static table");
            let (name, value) = table::ENTRIES[cursor.integer(first, 6)];
            lines.push((
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            ));
        } else if first & 0x40 != 0 {
            assert!(first & 0x10 != 0, "a name of the static table");
            let name =
                String::from_utf8_lossy(table::ENTRIES[cursor.integer(first, 4)].0).into_owned();
            let next = cursor.byte();
            lines.push((name, cursor.string(next, 0x80, 7)));
        } else if first & 0x20 != 0 {
            let name = cursor.string(first, 0x08, 3);
            let next = cursor.byte();
            lines.push((name, cursor.string(next, 0x80, 7)));
        } else {
            panic!("a line that is not of the static table: {first:#x}");
        }
    }
    lines
}

/// A response: the status, the fields and the body.
#[derive(Debug)]
pub(crate) struct Reply {
    pub(crate) status: u16,
    pub(crate) fields: Vec<(String, String)>,
    pub(crate) body: Vec<u8>,
}

impl Reply {
    /// The values of the fields of the name `name`.
    pub(crate) fn values(&self, name: &str) -> Vec<&str> {
        self.fields
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// The frames of the bytes of a stream of a response.
    fn read(bytes: &[u8]) -> Reply {
        let (mut rest, mut status, mut fields, mut body) = (bytes, None, Vec::new(), Vec::new());
        while !rest.is_empty() {
            let (frame_type, after) = take(rest);
            let (length, after) = take(after);
            let (payload, after) = after.split_at(usize::try_from(length).unwrap());
            rest = after;
            match frame_type {
                0x00 => body.extend_from_slice(payload),
                0x01 if status.is_none() => {
                    let mut lines = read_section(payload).into_iter();
                    let (name, value) = lines.next().expect("a status");
                    assert_eq!(name, ":status");
                    status = Some(value.parse().expect("a number"));
                    fields.extend(lines);
                }
                0x01 => panic!("a trailer section"),
                _ => {}
            }
        }
        Reply {
            status: status.expect("a response with a status"),
            fields,
            body,
        }
    }
}

/// A variable-length integer, and what follows it.
fn take(bytes: &[u8]) -> (u64, &[u8]) {
    let len = 1usize << (bytes[0] >> 6);
    let value = bytes[..len]
        .iter()
        .enumerate()
        .fold(0u64, |value, (at, &byte)| {
            (value << 8) | u64::from(if at == 0 { byte & 0x3f } else { byte })
        });
    (value, &bytes[len..])
}

/// The payload of the first frame of the type `want` in what was read of the control stream of the proxy (its type, and
/// then the frames), if it came whole.
fn frame_in(bytes: &[u8], want: u64) -> Option<&[u8]> {
    let whole = |bytes: &[u8]| -> bool {
        bytes
            .first()
            .is_some_and(|&first| bytes.len() >= 1usize << (first >> 6))
    };
    let mut rest = bytes.get(1..)?;
    while whole(rest) {
        let (frame_type, after) = take(rest);
        if !whole(after) {
            return None;
        }
        let (length, after) = take(after);
        let length = usize::try_from(length).ok()?;
        let payload = after.get(..length)?;
        if frame_type == want {
            return Some(payload);
        }
        rest = &after[length..];
    }
    None
}

/// The id of the GOAWAY frame in what was read of the control stream of the proxy, if it came whole.
fn goaway_in(bytes: &[u8]) -> Option<u64> {
    let payload = frame_in(bytes, 0x07)?;
    payload
        .first()
        .is_some_and(|&first| payload.len() >= 1usize << (first >> 6))
        .then(|| take(payload).0)
}

/// A client of HTTP/3: a connection that the proxy took, and the control stream of the client, which is kept open.
pub(crate) struct Client {
    quic: Quic,
    connection: Connection,
    control: SendStream,
    /// What was read of the control stream of the proxy, which a task reads from the start of the connection to its end:
    /// the proxy opens that one only.
    heard: Arc<Mutex<Vec<u8>>>,
}

impl Client {
    pub(crate) fn connect(pki: &Pki, port: u16) -> Client {
        Client::attach(Quic::new(pki), port, NAME)
    }

    /// The client of `quic` to the server `name` at `port`.
    fn attach(quic: Quic, port: u16, name: &str) -> Client {
        let connection = quic
            .connect(port, name, 10 * SEC)
            .expect("the handshake ends");
        // The type of the control stream and an empty SETTINGS frame.
        let control = quic.runtime.block_on(async {
            let mut control = connection.open_uni().await.expect("a stream to open");
            control.write_all(&[0x00, 0x04, 0x00]).await.unwrap();
            control
        });
        // The control stream of the proxy is read from here on, to the end of the connection, so that a frame that comes
        // before the connection is closed is not lost to a test that looks afterwards. Its SETTINGS are waited for: a
        // client that has them has the stream.
        let heard: Arc<Mutex<Vec<u8>>> = Arc::default();
        quic.runtime.spawn({
            let (connection, heard) = (connection.clone(), heard.clone());
            async move {
                let Ok(mut recv) = connection.accept_uni().await else {
                    return;
                };
                let mut buf = [0u8; 256];
                while let Ok(Some(n)) = recv.read(&mut buf).await {
                    heard.lock().unwrap().extend_from_slice(&buf[..n]);
                }
            }
        });
        quic.runtime.block_on(async {
            timeout(20 * SEC, async {
                while frame_in(&heard.lock().unwrap(), 0x04).is_none() {
                    sleep(MS).await;
                }
            })
            .await
            .expect("the SETTINGS of the proxy");
        });
        Client {
            quic,
            connection,
            control,
            heard,
        }
    }

    /// A request on a stream of its own. `bytes` is what is written to the stream: the frames, as the test has them.
    /// The stream is ended after them if `end` is true. What comes back is the reply, or the code that the stream
    /// was reset with.
    pub(crate) fn exchange(&self, bytes: &[u8], end: bool) -> Result<Reply, u64> {
        let within = 20 * SEC;
        self.quic.runtime.block_on(async {
            let (mut send, mut recv) = self.connection.open_bi().await.expect("a stream to open");
            // The proxy may stop reading a request that it has answered: what it does not take is not an error.
            let _ = send.write_all(bytes).await;
            if end {
                let _ = send.finish();
            }
            match timeout(within, recv.read_to_end(1 << 24)).await {
                Ok(Ok(answer)) => Ok(Reply::read(&answer)),
                Ok(Err(ReadToEndError::Read(ReadError::Reset(code)))) => Err(code.into_inner()),
                other => panic!("no answer: {other:?}"),
            }
        })
    }

    /// A request with the lines `lines` and the body `body`.
    pub(crate) fn request(&self, lines: &[(&str, &str)], body: &[u8]) -> Reply {
        let mut bytes = frame(0x01, &section(lines));
        if !body.is_empty() {
            bytes.extend(frame(0x00, body));
        }
        self.exchange(&bytes, true).expect("an answer")
    }

    pub(crate) fn get(&self, path: &str) -> Reply {
        self.request(&lines("GET", NAME, path, &[]), b"")
    }

    /// A stream for a request, in the runtime of the client.
    fn open(&self) -> (SendStream, RecvStream) {
        self.run(self.connection.open_bi())
            .expect("a stream to open")
    }

    /// Runs `future` in the runtime of the client.
    fn run<T>(&self, future: impl Future<Output = T>) -> T {
        self.quic.runtime.block_on(future)
    }

    /// Runs the client until `done` holds, for 20 s at most: what the client has queued to send goes out while it runs
    /// (a wait of the test that does not run it would leave that unsent).
    fn until(&self, what: &str, done: impl Fn() -> bool) {
        self.run(async {
            timeout(20 * SEC, async {
                while !done() {
                    sleep(5 * MS).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
        });
    }

    /// Waits until the proxy has read what the client wrote to the streams that it opened before: a request that the
    /// proxy answers by itself (a head with a pseudo-header field twice) is sent on a stream of its own to the site
    /// `name`, and its answer comes after them.
    fn settle(&self, name: &str) {
        let mut twice = lines("GET", name, "/settle", &[]);
        twice.push((":path", "/again"));
        assert_eq!(self.request(&twice, b"").status, 400);
    }

    /// A request on a stream of its own, written whole and not ended: the reply, and the code that the proxy stopped
    /// the request side of the stream with.
    fn answered_and_stopped(&self, bytes: &[u8]) -> (Reply, Option<VarInt>) {
        let (mut send, mut recv) = self.open();
        self.run(async {
            // The proxy may stop reading before all of it is written: what it does not take is not an error.
            let _ = send.write_all(bytes).await;
            let answer = timeout(20 * SEC, recv.read_to_end(1 << 20))
                .await
                .expect("an answer in time")
                .expect("an answer");
            let stopped = timeout(10 * SEC, send.stopped())
                .await
                .expect("a stop in time")
                .expect("a stream that is there");
            (Reply::read(&answer), stopped)
        })
    }

    /// Writes `bytes` to the control stream of the client, after what it began with.
    fn write_control(&mut self, bytes: &[u8]) {
        let Client { quic, control, .. } = self;
        quic.runtime
            .block_on(async { control.write_all(bytes).await.unwrap() });
    }

    /// Writes `bytes` to a new unidirectional stream.
    fn uni(&self, bytes: &[u8]) {
        self.quic.runtime.block_on(async {
            let mut stream = self.connection.open_uni().await.expect("a stream to open");
            stream.write_all(bytes).await.unwrap();
            // A stream that is dropped is finished, and a client that does that is looked at too: this one is kept.
            std::mem::forget(stream);
        });
    }

    /// The id of the GOAWAY frame that the proxy writes to its control stream, if one comes within `within`.
    fn goaway(&self, within: Duration) -> Option<u64> {
        self.run(async {
            let _ = timeout(within, async {
                while goaway_in(&self.heard.lock().unwrap()).is_none() {
                    sleep(5 * MS).await;
                }
            })
            .await;
        });
        goaway_in(&self.heard.lock().unwrap())
    }

    /// The id of the GOAWAY frame that the proxy has written so far, with no wait but a turn of the runtime of the client
    /// for what has come to it. The SETTINGS of the proxy were read when the client was made, so an answer of none is
    /// not that the stream was not read.
    fn goaway_so_far(&self) -> Option<u64> {
        self.run(tokio::task::yield_now());
        let heard = self.heard.lock().unwrap();
        assert!(
            frame_in(&heard, 0x04).is_some(),
            "the control stream of the proxy was not read"
        );
        goaway_in(&heard)
    }

    /// The code that the proxy closed the connection with, if it does in time.
    fn closed_with(&self) -> Option<u64> {
        self.quic
            .runtime
            .block_on(async { timeout(10 * SEC, self.connection.closed()).await })
            .ok()
            .and_then(|error| match error {
                quinn::ConnectionError::ApplicationClosed(close) => {
                    Some(close.error_code.into_inner())
                }
                _ => None,
            })
    }

    pub(crate) fn close(self) {
        let Client {
            quic,
            connection,
            control,
            ..
        } = self;
        drop(control);
        quic.close(connection);
    }
}

#[test]
#[ignore = "needs a built inspector"]
fn a_get_and_a_post_over_h3_are_inspected_and_forwarded_and_answered_as_over_h2() {
    let mut pki = Pki::new("h3_forward");
    let (proxy, port, _) = start("h3_forward", Knobs::quick(), &mut pki, 8);
    let client = Client::connect(&pki, port);

    // A request that nothing blocks goes to the upstream as a request of HTTP/1.1 with its target alone.
    let reply = client.get("/ok?q=1");
    assert_eq!(
        (reply.status, reply.body.as_slice()),
        (200, UPSTREAM_BODY.as_bytes())
    );
    assert_eq!(
        reply.values("content-length"),
        [UPSTREAM_BODY.len().to_string()]
    );
    assert_eq!(reply.values("date").len(), 1);
    assert_eq!(reply.values("x-request-id").len(), 1);
    for name in ["connection", "transfer-encoding", "keep-alive", "upgrade"] {
        assert!(reply.values(name).is_empty(), "{name}");
    }
    let requests = proxy.upstream.requests();
    assert_eq!(requests.len(), 1);
    let seen = Message::parse(&requests[0]);
    assert_eq!(seen.start, "GET /ok?q=1 HTTP/1.1");
    assert_eq!(seen.values("host"), [NAME]);
    assert_eq!(seen.values("x-forwarded-proto"), ["https"]);

    // The rules see a request over h3 as any other: the one on the target, and the one on the body.
    assert_eq!(client.get("/block-probe").status, 403);
    let blocked = client.request(
        &lines("POST", NAME, "/p", &[("content-type", URLENCODED)]),
        b"probe=block",
    );
    assert_eq!(blocked.status, 403);
    assert_eq!(blocked.values("content-length"), ["0"]);

    // A body is read from the frames, and what the upstream has of it is what was sent.
    let form = padded_form("fine", 40_000);
    let reply = client.request(
        &lines("POST", NAME, "/ok", &[("content-type", URLENCODED)]),
        &form,
    );
    assert_eq!(reply.status, 200);
    let requests = proxy.upstream.requests();
    assert_eq!(requests.len(), 2);
    let seen = Message::parse(&requests[1]);
    assert_eq!(seen.values("content-length"), [form.len().to_string()]);
    assert!(seen.body == form);

    client.close();
    proxy.records.conns("the forwarded records", 2, |l| {
        is_answer(l, "forwarded", 200, "forwarded") && l["proto"] == "h3"
    });
    proxy
        .records
        .conn("the block by the target", |l| blocked_by(l, 9201));
    proxy
        .records
        .conn("the block by the body", |l| blocked_by(l, 9202));
    proxy.finish(2);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_name_that_the_certificate_does_not_cover_is_421_and_a_head_that_is_malformed_or_too_large_is_refused()
 {
    let mut pki = Pki::new("h3_refused");
    let (proxy, port, _) = start("h3_refused", Knobs::quick(), &mut pki, 8);
    let client = Client::connect(&pki, port);

    let reply = client.request(&lines("GET", "other.example", "/ok", &[]), b"");
    assert_eq!(reply.status, 421);

    // Malformed: a pseudo-header field twice, one that is not known, an extended CONNECT, a field of one connection of
    // HTTP/1.1, a name with an upper-case letter.
    let get = lines("GET", NAME, "/ok", &[]);
    for extra in [
        (":path", "/again"),
        (":foo", "x"),
        (":protocol", "websocket"),
        ("connection", "close"),
        ("User-Agent", "t"),
    ] {
        let mut bad = get.clone();
        bad.push(extra);
        assert_eq!(client.request(&bad, b"").status, 400, "{extra:?}");
    }
    // A CONNECT is refused by the head as it is for HTTP/2.
    let connect = [(":method", "CONNECT"), (":authority", NAME)];
    assert_eq!(client.request(&connect, b"").status, 400);

    // A header section that says it is longer than the limit (32 KiB) is refused before it is read.
    let mut long = varint(0x01);
    long.extend(varint(40_000));
    long.extend(vec![0u8; 40_000]);
    let reply = client.exchange(&long, false).expect("an answer");
    assert_eq!(reply.status, 431);

    // A stream that ends before its head gets a reset of the stream and no record, and so does one that the client
    // resets (an answer that is ended would show an empty response).
    assert_eq!(
        client.exchange(&[], true).unwrap_err(),
        H3_REQUEST_INCOMPLETE
    );
    let (mut send, mut recv) = client.open();
    let answer = client.run(async {
        send.reset(VarInt::from_u32(0x010c)).unwrap();
        timeout(20 * SEC, recv.read_to_end(1 << 20))
            .await
            .expect("an answer in time")
    });
    match answer {
        Err(ReadToEndError::Read(ReadError::Reset(code))) => {
            assert_eq!(code.into_inner(), H3_REQUEST_INCOMPLETE);
        }
        other => panic!("{other:?}"),
    }

    client.close();
    proxy.records.conn("the 421", |l| {
        is_answer(l, "rejected", 421, "host not covered by the certificate")
    });
    proxy.records.conns("the 400 records", 6, |l| {
        l["type"] == "request" && l["status"] == 400
    });
    proxy.records.conn("the 431", |l| l["status"] == 431);
    proxy.finish(0);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_head_that_does_not_come_in_time_is_408_and_the_connection_goes_on() {
    let mut pki = Pki::new("h3_slow");
    let knobs = Knobs {
        head_read_ms: 500,
        ..Knobs::quick()
    };
    let (proxy, port, _) = start("h3_slow", knobs, &mut pki, 8);
    let client = Client::connect(&pki, port);
    // The head of a frame that says 100 bytes, and 10 of them.
    let mut slow = varint(0x01);
    slow.extend(varint(100));
    slow.extend(vec![0u8; 10]);
    let reply = client.exchange(&slow, false).expect("an answer");
    assert_eq!(reply.status, 408);
    assert_eq!(client.get("/ok").status, 200);
    client.close();
    proxy.records.conn("the 408", |l| l["status"] == 408);
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn the_control_stream_of_the_client_is_held_to_its_credit_and_a_second_one_closes_the_connection() {
    let mut pki = Pki::new("h3_control");
    let (proxy, port, _) = start("h3_control", Knobs::quick(), &mut pki, 8);

    // A second control stream: the first is the one that `connect` opened.
    let client = Client::connect(&pki, port);
    client.uni(&[0x00, 0x04, 0x00]);
    assert_eq!(client.closed_with(), Some(H3_STREAM_CREATION_ERROR));

    // Frames of a type that is not known, more than the credit has: the connection is closed with `H3_EXCESSIVE_LOAD`.
    let mut control = vec![0x00, 0x04, 0x00];
    control.extend(frame(0x21, b"x").repeat(1000));
    let quic = Quic::new(&pki);
    let connection = quic
        .connect(port, NAME, 10 * SEC)
        .expect("the handshake ends");
    let closed = quic.runtime.block_on(async {
        let mut stream = connection.open_uni().await.unwrap();
        let _ = stream.write_all(&control).await;
        let error = timeout(10 * SEC, connection.closed())
            .await
            .expect("a close");
        std::mem::forget(stream);
        error
    });
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(
                close.error_code,
                VarInt::from_u64(H3_EXCESSIVE_LOAD).unwrap()
            );
        }
        other => panic!("{other:?}"),
    }
    proxy.finish(0);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_stream_of_the_client_that_breaks_its_rules_closes_the_connection_with_the_code_of_the_fault() {
    let mut pki = Pki::new("h3_faults");
    let (proxy, port, _) = start("h3_faults", Knobs::quick(), &mut pki, 8);

    // A GOAWAY on the control stream that names a larger stream than the one before it (RFC 9114, section 5.2).
    let mut client = Client::connect(&pki, port);
    client.write_control(&[frame(0x07, &varint(8)), frame(0x07, &varint(12))].concat());
    assert_eq!(client.closed_with(), Some(H3_ID_ERROR));

    // An instruction on the encoder stream of QPACK that is not the one that sets the table to no size (0x20): this one
    // sets a capacity of 1, which the proxy did not allow.
    let client = Client::connect(&pki, port);
    client.uni(&[0x02, 0x21]);
    assert_eq!(client.closed_with(), Some(QPACK_ENCODER_STREAM_ERROR));

    // A DATA frame that says 100 bytes, of which 10 come before the stream ends.
    let client = Client::connect(&pki, port);
    let head = frame(
        0x01,
        &section(&lines("POST", NAME, "/p", &[("content-type", URLENCODED)])),
    );
    let cut = [head, varint(0x00), varint(100), vec![b'a'; 10]].concat();
    let (mut send, _recv) = client.open();
    client.run(async {
        send.write_all(&cut).await.unwrap();
        send.finish().unwrap();
    });
    assert_eq!(client.closed_with(), Some(H3_FRAME_ERROR));
    proxy.finish(0);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_body_longer_than_its_content_length_is_400_with_its_stream_stopped_and_is_not_forwarded_whole()
{
    let mut pki = Pki::new("h3_over");
    let (proxy, port, _) = start("h3_over", Knobs::long_bodies(), &mut pki, 8);
    let client = Client::connect(&pki, port);
    let head = |length: &str| {
        frame(
            0x01,
            &section(&lines(
                "POST",
                NAME,
                "/p",
                &[("content-type", URLENCODED), ("content-length", length)],
            )),
        )
    };
    // The frame that takes the body over the length that the head gave is refused, with none of its bytes read: a frame
    // of 40 000 bytes against a length of 1 (more than the 16 KiB that are inspected, so it is refused before the
    // upstream is asked), a frame of 1 byte and one of 100 against the same (the sum is what counts), and 18 000 bytes
    // and 5 000 against 20 000 (the frame comes while the body is on its way to the upstream, which has the start of
    // the request by then). So is a frame that comes after the body has its whole length: 18 000 and 2 000 bytes, and a
    // frame of 1 byte, against 20 000. The last 2 000 bytes are not sent on, for the frame is found before they are.
    let long = frame(0x00, &padded_form("fine", 40_000));
    let sums = [frame(0x00, b"a"), frame(0x00, &[b'a'; 100])].concat();
    let late = [
        frame(0x00, &padded_form("fine", 18_000)),
        frame(0x00, &[b'a'; 5_000]),
    ]
    .concat();
    let exact = [
        frame(0x00, &padded_form("fine", 18_000)),
        frame(0x00, &[b'a'; 2_000]),
        frame(0x00, b"a"),
    ]
    .concat();
    for (length, body) in [("1", long), ("1", sums), ("20000", late), ("20000", exact)] {
        let (reply, stopped) = client.answered_and_stopped(&[head(length), body].concat());
        assert_eq!(reply.status, 400);
        assert_eq!(stopped, Some(VarInt::from_u64(H3_MESSAGE_ERROR).unwrap()));
    }
    client.close();
    proxy
        .records
        .conns("the records of the bodies that are too long", 4, |l| {
            is_answer(l, "rejected", 400, "malformed body")
        });
    // Only the last two reached the upstream.
    proxy.finish(2);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_body_that_its_head_declares_empty_is_waited_for_to_its_end_and_is_400_if_it_has_bytes() {
    let mut pki = Pki::new("h3_empty");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let (port, status) = (free_port(), free_port());
    let proxy = Proxy::start_with("h3_empty", lasting(Knobs::quick()), |root| {
        add_listener(root, port, &files, 8, status);
        rewrite(root, |config| config["proxy"]["body_read_ms"] = json!(1500));
    });
    let client = Client::connect(&pki, port);
    let head = frame(
        0x01,
        &section(&lines(
            "POST",
            NAME,
            "/p",
            &[("content-type", URLENCODED), ("content-length", "0")],
        )),
    );
    // A DATA frame with a byte, and the end of the stream not there: 400, the stream stopped, and nothing sent on.
    let (reply, stopped) = client.answered_and_stopped(&[head.clone(), frame(0x00, b"a")].concat());
    assert_eq!(reply.status, 400);
    assert_eq!(stopped, Some(VarInt::from_u64(H3_MESSAGE_ERROR).unwrap()));
    // A DATA frame with no byte, and the end of the stream a little later: the request has no body, and is sent on.
    let (mut send, mut recv) = client.open();
    let reply = client.run(async {
        send.write_all(&[head.clone(), frame(0x00, b"")].concat())
            .await
            .unwrap();
        sleep(200 * MS).await;
        send.finish().unwrap();
        let answer = timeout(20 * SEC, recv.read_to_end(1 << 20))
            .await
            .unwrap()
            .unwrap();
        Reply::read(&answer)
    });
    assert_eq!(reply.status, 200);
    // Nothing more: 408, with the stream stopped for what the client may still send.
    let (reply, stopped) = client.answered_and_stopped(&head);
    assert_eq!(reply.status, 408);
    assert_eq!(stopped, Some(VarInt::from_u64(H3_NO_ERROR).unwrap()));
    client.close();
    proxy.records.conn("the 400", |l| {
        is_answer(l, "rejected", 400, "malformed body")
    });
    proxy.records.conn("the 408", |l| {
        is_answer(l, "rejected", 408, "body not received in time")
    });
    // Only the request that ended reached the upstream.
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_large_upload_reaches_the_upstream_whole_and_a_large_answer_comes_whole_and_an_answer_with_no_body_has_none()
 {
    let mut pki = Pki::new("h3_large");
    let (proxy, port, _) = start("h3_large", Knobs::long_bodies(), &mut pki, 8);
    let client = Client::connect(&pki, port);

    // 3 MiB cross the windows of the stream and of the connection and reach the upstream with the length that was
    // given; the first 16 KiB are inspected and the rest is not held.
    let form = padded_form("fine", 3 << 20);
    let length = form.len().to_string();
    let reply = client.request(
        &lines(
            "POST",
            NAME,
            "/up",
            &[("content-type", URLENCODED), ("content-length", &length)],
        ),
        &form,
    );
    assert_eq!(reply.status, 200);
    let requests = proxy.upstream.requests();
    assert_eq!(requests.len(), 1);
    let seen = Message::parse(&requests[0]);
    assert_eq!(seen.values("content-length"), [length.as_str()]);
    assert!(seen.body == form);

    // An answer of 2 MiB: the proxy gives the length that the upstream gave, and the bytes.
    proxy.upstream.answer_big(2 << 20);
    let reply = client.get("/ok");
    assert_eq!(reply.status, 200);
    assert_eq!(reply.values("content-length"), [(2usize << 20).to_string()]);
    assert!(reply.body.len() == 2 << 20 && reply.body.iter().all(|&b| b == b'x'));

    // HEAD, 204 and 304 have no body. HEAD has the length of the body that a GET would have.
    proxy.upstream.answer_big(0);
    let reply = client.request(&lines("HEAD", NAME, "/ok", &[]), b"");
    assert_eq!(reply.status, 200);
    assert_eq!(
        reply.values("content-length"),
        [UPSTREAM_BODY.len().to_string()]
    );
    assert!(reply.body.is_empty());
    for status in [204, 304] {
        proxy.upstream.answer_with(status);
        let reply = client.get("/ok");
        assert_eq!((reply.status, reply.body.len()), (status, 0));
    }
    client.close();
    proxy.finish(5);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_connection_that_has_taken_keepalive_requests_streams_gets_one_goaway_and_turns_the_next_stream_away()
 {
    let mut pki = Pki::new("h3_goaway");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let (port, status) = (free_port(), free_port());
    let proxy = Proxy::start_with("h3_goaway", lasting(Knobs::quick()), |root| {
        add_listener(root, port, &files, 8, status);
        rewrite(root, |config| {
            config["proxy"]["keepalive_requests"] = json!(2)
        });
    });
    let client = Client::connect(&pki, port);
    // The first stream has a body that is not all there: it stays open. The second is answered.
    let form = padded_form("fine", 100_000);
    let length = form.len().to_string();
    let head = frame(
        0x01,
        &section(&lines(
            "POST",
            NAME,
            "/p",
            &[("content-type", URLENCODED), ("content-length", &length)],
        )),
    );
    let (mut first, mut answer) = client.open();
    client.run(async {
        first.write_all(&head).await.unwrap();
        first.write_all(&frame(0x00, &form[..1000])).await.unwrap();
    });
    assert_eq!(client.get("/ok").status, 200);
    // The third stream is turned away, unread: reset, and told to stop sending.
    let (mut third, mut rejected) = client.open();
    let (reset, stopped) = client.run(async {
        let _ = third
            .write_all(&frame(0x01, &section(&lines("GET", NAME, "/late", &[]))))
            .await;
        let reset = timeout(20 * SEC, rejected.read_to_end(1 << 16))
            .await
            .unwrap();
        let stopped = timeout(20 * SEC, third.stopped()).await.unwrap();
        (reset, stopped)
    });
    assert!(
        matches!(reset, Err(ReadToEndError::Read(ReadError::Reset(code))) if code.into_inner() == H3_REQUEST_REJECTED),
        "{reset:?}"
    );
    assert_eq!(
        stopped.unwrap(),
        Some(VarInt::from_u64(H3_REQUEST_REJECTED).unwrap())
    );
    // The client that sees the stream turned away has the GOAWAY already: it names the id of the next stream that the
    // proxy would take (the streams 0 and 1 were taken). A stream is not turned away before the GOAWAY is out.
    assert_eq!(client.goaway_so_far(), Some(8));
    assert_eq!(proxy.upstream.connections(), 1);
    // The first stream goes on to its end, and then the connection is closed with no error.
    let reply = client.run(async {
        first.write_all(&frame(0x00, &form[1000..])).await.unwrap();
        first.finish().unwrap();
        let bytes = timeout(20 * SEC, answer.read_to_end(1 << 20))
            .await
            .unwrap()
            .unwrap();
        Reply::read(&bytes)
    });
    assert_eq!(reply.status, 200);
    assert_eq!(client.closed_with(), Some(H3_NO_ERROR));
    let records = proxy.records.conns("the end of the connection", 1, |l| {
        l["type"] == "connection" && l["reason"] == "quic closed by the proxy"
    });
    assert_eq!(records[0]["streams"], 2);
    client.close();
    proxy.finish(2);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_connection_with_no_request_open_is_closed_with_no_goaway_when_its_time_for_a_request_is_over()
{
    let mut pki = Pki::new("h3_timers");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let (port, status) = (free_port(), free_port());
    let knobs = Knobs {
        head_read_ms: 500,
        ..lasting(Knobs::quick())
    };
    let proxy = Proxy::start_with("h3_timers", knobs, |root| {
        add_listener(root, port, &files, 8, status);
        rewrite(root, |config| {
            config["proxy"]["keepalive_timeout_ms"] = json!(700)
        });
    });
    // No request comes: the first head has `head_read_ms`.
    let silent = Client::connect(&pki, port);
    assert_eq!(silent.closed_with(), Some(H3_NO_ERROR));
    assert_eq!(silent.goaway_so_far(), None);
    // A request is answered, and the next does not come within `keepalive_timeout_ms`.
    let once = Client::connect(&pki, port);
    assert_eq!(once.get("/ok").status, 200);
    assert_eq!(once.closed_with(), Some(H3_NO_ERROR));
    assert_eq!(once.goaway_so_far(), None);
    silent.close();
    once.close();
    let records = proxy.records.conns("the two connections", 2, |l| {
        l["type"] == "connection" && l["reason"] == "quic closed by the proxy"
    });
    let mut streams: Vec<_> = records
        .iter()
        .map(|l| l["streams"].as_u64().unwrap_or(0))
        .collect();
    streams.sort_unstable();
    assert_eq!(streams, [0, 1]);
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn the_response_of_a_route_with_a_stream_is_the_last_of_its_connection() {
    let mut pki = Pki::new("h3_stream");
    let knobs = Knobs {
        forward: crate::websocket::open_route,
        ..Knobs::quick()
    };
    let (proxy, port, _) = start("h3_stream", knobs, &mut pki, 8);
    let client = Client::connect(&pki, port);
    assert_eq!(client.get("/ok").status, 200);
    // The response is the last that the connection serves: its end is waited for, and the connection is closed.
    assert_eq!(client.goaway(10 * SEC), Some(4));
    assert_eq!(client.closed_with(), Some(H3_NO_ERROR));
    let records = proxy.records.conns("the end of the connection", 1, |l| {
        l["type"] == "connection" && l["reason"] == "quic closed by the proxy"
    });
    assert_eq!(records[0]["streams"], 1);
    client.close();
    proxy.finish(1);
}

/// The response to a GET of `path` for the site `name`, which is a large one (`answer_big`, or the upstream of the
/// acceptance run): what is read of it before the proxy is told to leave, so that the response is on its way.
fn begin_big(client: &Client, name: &str, path: &str) -> (RecvStream, Vec<u8>) {
    let (mut send, mut recv) = client.open();
    let mut held = Vec::new();
    client.run(async {
        send.write_all(&frame(0x01, &section(&lines("GET", name, path, &[]))))
            .await
            .unwrap();
        send.finish().unwrap();
        let mut buf = vec![0u8; 16384];
        while held.len() < 65536 {
            let n = timeout(20 * SEC, recv.read(&mut buf))
                .await
                .expect("the response in time")
                .unwrap()
                .expect("the response");
            held.extend_from_slice(&buf[..n]);
        }
    });
    (recv, held)
}

/// The rest of the response that `begin_big` began, and the whole of it.
fn finish_big(client: &Client, mut recv: RecvStream, mut held: Vec<u8>) -> Reply {
    client.run(async {
        let rest = timeout(60 * SEC, recv.read_to_end(1 << 24))
            .await
            .unwrap()
            .unwrap();
        held.extend_from_slice(&rest);
    });
    Reply::read(&held)
}

/// The rest of the response that `begin_big` began, with the whole of it checked: its length and its bytes.
fn end_big(client: &Client, recv: RecvStream, held: Vec<u8>, size: usize) {
    let reply = finish_big(client, recv, held);
    assert_eq!(reply.status, 200);
    assert_eq!(reply.body.len(), size);
    assert_eq!(
        Sha256::digest(&reply.body),
        Sha256::digest(vec![b'x'; size])
    );
}

#[test]
#[ignore = "needs a built inspector"]
fn a_stop_gives_a_goaway_to_a_connection_with_a_request_open_and_waits_for_its_response() {
    let mut pki = Pki::new("h3_stop_goaway");
    let (proxy, port, _) = start("h3_stop_goaway", Knobs::quick(), &mut pki, 8);
    let size = 8 << 20;
    proxy.upstream.answer_big(size);
    let busy = Client::connect(&pki, port);
    let idle = Client::connect(&pki, port);
    let (recv, held) = begin_big(&busy, NAME, "/big");
    let since = proxy.term();
    // The connection with no request open is closed at once, with no GOAWAY.
    assert_eq!(idle.closed_with(), Some(H3_NO_ERROR));
    assert_eq!(idle.goaway_so_far(), None);
    // The other one is told, and gets the response whole before it is closed.
    assert_eq!(busy.goaway(10 * SEC), Some(4));
    end_big(&busy, recv, held, size);
    assert_eq!(busy.closed_with(), Some(H3_NO_ERROR));
    let records = proxy.records.conns("the closes by the proxy", 2, |l| {
        l["type"] == "connection" && l["reason"] == "quic closed by the proxy"
    });
    let mut streams: Vec<_> = records
        .iter()
        .map(|l| l["streams"].as_u64().unwrap_or(0))
        .collect();
    streams.sort_unstable();
    assert_eq!(streams, [0, 1]);
    // It did not wait for the end of `stop_wait`.
    assert!(
        !proxy
            .records
            .lines()
            .iter()
            .any(|l| l == "stop: the remaining connections are aborted")
    );
    assert_eq!(proxy.finish_after_term(since, 1), [0, 0, 0]);
}

#[test]
#[ignore = "needs a built inspector"]
fn an_endpoint_that_leaves_is_kept_for_the_request_that_is_open_and_comes_back_with_its_address() {
    let mut pki = Pki::new("h3_leave");
    let (proxy, port, status) = start("h3_leave", Knobs::quick(), &mut pki, 8);
    let size = 8 << 20;
    proxy.upstream.answer_big(size);
    let busy = Client::connect(&pki, port);
    let (recv, held) = begin_big(&busy, NAME, "/big");
    // Without `http3` the endpoint leaves: a new handshake is refused, and fast.
    http3_on(&proxy, port, false);
    proxy.records.wait_lines("the first reading", 1, |l| {
        l.starts_with("reload: configuration replaced")
    });
    let since = Instant::now();
    assert!(Quic::new(&pki).connect(port, NAME, 10 * SEC).is_err());
    assert!(since.elapsed() < 2 * SEC, "{:?}", since.elapsed());
    assert_eq!(metric(status, "tukuyomi_quic_refusals_total"), 0);
    // The connection that it had is told, and its request goes on.
    assert_eq!(busy.goaway(10 * SEC), Some(4));
    // The address comes back while that connection is open: the endpoint takes the new handshakes again.
    http3_on(&proxy, port, true);
    proxy.records.wait_lines("the second reading", 2, |l| {
        l.starts_with("reload: configuration replaced")
    });
    proxy.upstream.answer_big(0);
    let again = Client::connect(&pki, port);
    assert_eq!(again.get("/ok").status, 200);
    again.close();
    // The first request is answered whole, and then the connection ends with no error.
    end_big(&busy, recv, held, size);
    assert_eq!(busy.closed_with(), Some(H3_NO_ERROR));
    busy.close();
    proxy.finish(2);
}

/// The record of a request that the client gave up before it was answered (see `Unanswered`).
fn is_dropped(record: &Value) -> bool {
    record["type"] != "line" && record["method"] == "POST"
}

#[test]
#[ignore = "needs a built inspector"]
fn a_client_that_stops_the_answer_while_the_request_is_handled_leaves_the_record_of_a_request_dropped()
 {
    let mut pki = Pki::new("h3_stop");
    let (proxy, port, _) = start("h3_stop", Knobs::quick(), &mut pki, 8);
    let client = Client::connect(&pki, port);
    // A body that is not all there: the request is being handled, waiting for the rest of it, when the client gives it
    // up. The proxy sees the stop of the answer, whatever the request waits for.
    let head = frame(
        0x01,
        &section(&lines(
            "POST",
            NAME,
            "/p",
            &[("content-type", URLENCODED), ("content-length", "100000")],
        )),
    );
    let bytes = [head, frame(0x00, b"probe=ok")].concat();
    let (mut send, mut recv) = client.open();
    client.run(async { send.write_all(&bytes).await.unwrap() });
    client.settle(NAME);
    // `H3_REQUEST_CANCELLED`: the client wants no answer.
    client.run(async { recv.stop(VarInt::from_u32(0x010c)).unwrap() });
    client.until("the record of the request that was dropped", || {
        proxy.records.all().iter().any(is_dropped)
    });
    std::mem::forget((send, recv));
    let line = proxy
        .records
        .conn("the record of the request that was dropped", is_dropped);
    assert!(
        shows(&line, "closed", 0, "peer closed during the body"),
        "{line}"
    );
    assert_eq!(proxy.upstream.connections(), 0);
    // The connection goes on.
    assert_eq!(client.get("/ok").status, 200);
    client.close();
    proxy.finish(1);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_client_that_stops_the_answer_while_the_upstream_has_the_request_ends_the_request_and_leaves_its_record()
 {
    let mut pki = Pki::new("h3_stop_sent");
    let (proxy, port, status) = start("h3_stop_sent", Knobs::long_bodies(), &mut pki, 8);
    let client = Client::connect(&pki, port);
    // More than the 16 KiB that are inspected, of a body that is longer: the rest goes to the upstream while the client
    // sends it, and the upstream waits for the end of it, so that no answer comes while the request is forwarded.
    let in_progress = r#"tukuyomi_upstream_server_requests_in_progress{group="main",server="0"}"#;
    let head = frame(
        0x01,
        &section(&lines(
            "POST",
            NAME,
            "/p",
            &[("content-type", URLENCODED), ("content-length", "1000000")],
        )),
    );
    let bytes = [head, frame(0x00, &padded_form("fine", 20_000))].concat();
    let (mut send, mut recv) = client.open();
    client.run(async { send.write_all(&bytes).await.unwrap() });
    client.until("the upstream to have the request", || {
        metric(status, in_progress) == 1 && proxy.upstream.connections() == 1
    });
    // `H3_REQUEST_CANCELLED`: the client wants no answer. The request ends, and the upstream gets no whole request.
    client.run(async { recv.stop(VarInt::from_u32(0x010c)).unwrap() });
    client.until("the request to end", || {
        metric(status, in_progress) == 0 && proxy.records.all().iter().any(is_dropped)
    });
    std::mem::forget((send, recv));
    assert!(proxy.upstream.requests().is_empty());
    let line = proxy
        .records
        .conn("the record of the request that was dropped", is_dropped);
    assert!(
        shows(&line, "closed", 0, "peer closed during the body"),
        "{line}"
    );
    // The connection goes on.
    assert_eq!(client.get("/ok").status, 200);
    client.close();
    proxy.finish(2);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_client_that_does_not_read_the_answer_has_its_connection_closed_and_a_body_that_is_not_read_is_stopped()
 {
    let mut pki = Pki::new("h3_idle");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let (port, status) = (free_port(), free_port());
    let proxy = Proxy::start_with("h3_idle", lasting(Knobs::quick()), |root| {
        add_listener(root, port, &files, 8, status);
        rewrite(root, |config| {
            config["proxy"]["response_idle_ms"] = json!(500);
            config["proxy"]["upstream_keepalive_timeout_ms"] = json!(400);
        });
    });
    let client = Client::connect(&pki, port);

    // A request that is answered before its body is read (its length is over what a body may be): the rest of what the
    // client sends is stopped with `H3_NO_ERROR`.
    let (reply, stopped) = {
        let (mut send, mut recv) = client.open();
        let head = frame(
            0x01,
            &section(&lines(
                "POST",
                NAME,
                "/p",
                &[("content-type", URLENCODED), ("content-length", "2000000")],
            )),
        );
        let bytes = [head, frame(0x00, b"probe=ok")].concat();
        client.run(async {
            send.write_all(&bytes).await.unwrap();
            let answer = timeout(20 * SEC, recv.read_to_end(1 << 20))
                .await
                .unwrap()
                .unwrap();
            let stopped = timeout(10 * SEC, send.stopped()).await.unwrap();
            (Reply::read(&answer), stopped)
        })
    };
    assert_eq!(reply.status, 413);
    assert_eq!(stopped.unwrap(), Some(VarInt::from_u32(0x0100)));

    // An answer of 8 MiB that the client does not read: the stream fills, and the connection is closed.
    proxy.upstream.answer_big(8 << 20);
    let (mut send, _recv) = client.open();
    let closed = client.run(async {
        send.write_all(&frame(0x01, &section(&lines("GET", NAME, "/ok", &[]))))
            .await
            .unwrap();
        send.finish().unwrap();
        timeout(20 * SEC, client.connection.closed())
            .await
            .expect("a close")
    });
    match closed {
        quinn::ConnectionError::ApplicationClosed(close) => {
            assert_eq!(close.error_code, VarInt::from_u32(0x0100));
        }
        other => panic!("{other:?}"),
    }
    proxy.records.conn("the record of the connection", |l| {
        l["type"] == "connection" && l["reason"] == "closed while the response was sent"
    });
    proxy.records.conn("the record of the answer", |l| {
        l["type"] == "request" && l["reason"] == "closed while the response was sent"
    });
    proxy.finish(1);
}

/// The `Alt-Svc` field that a listener at `port` with the `http3` of `quic::http3` gives.
fn alt_svc(port: u16) -> String {
    format!("h3=\":{port}\"; ma=60")
}

#[test]
#[ignore = "needs a built inspector"]
fn a_listener_with_http3_gives_one_alt_svc_of_its_own_in_the_responses_of_h1_h2_and_h3_and_none_in_a_refused_head()
 {
    let mut pki = Pki::new("h3_alt_svc");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let port = free_port();
    let proxy = Proxy::start_with("h3_alt_svc", Knobs::quick(), |root| {
        // The listener speaks HTTP/2 as well as HTTP/3.
        http2::add_listener(root, port, &files);
        rewrite(root, |config| {
            let listeners = config["proxy"]["listeners"].as_array_mut().unwrap();
            listeners.last_mut().unwrap()["tls"]["http3"] = quic::http3(8);
        });
    });
    // The upstream offers something of its own, which the field of the proxy takes the place of.
    proxy.upstream.answer_with_alt_svc();
    let want = alt_svc(port);

    let (answer, _) = over_tls(&pki, port, NAME, &request("/ok", NAME));
    assert_eq!(answer.status(), 200, "{:?}", answer.start);
    assert_eq!(answer.values("alt-svc"), [want.as_str()]);
    let (answer, _) = over_tls(&pki, port, NAME, &request("/block-probe", NAME));
    assert_eq!(answer.status(), 403);
    assert_eq!(answer.values("alt-svc"), [want.as_str()]);

    let (status, fields) = http2::Client::connect(&pki, port).get_fields("/ok");
    assert_eq!(status, 200);
    let values: Vec<&str> = fields
        .get_all("alt-svc")
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect();
    assert_eq!(values, [want.as_str()]);

    let client = Client::connect(&pki, port);
    let reply = client.get("/ok");
    assert_eq!(reply.status, 200);
    assert_eq!(reply.values("alt-svc"), [want.as_str()]);
    client.close();

    // A head that is refused is answered with bytes of the proxy alone: it has no `Alt-Svc`.
    let head = "POST /x HTTP/1.1\r\nHost: www.a.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 11\r\n\r\n";
    let (answer, _) = over_tls(&pki, port, NAME, head);
    assert_eq!(answer.status(), 400);
    assert_eq!(answer.values("x-request-id").len(), 1);
    assert!(answer.values("alt-svc").is_empty());
    proxy.finish(3);
}

#[test]
#[ignore = "needs a built inspector"]
fn a_listener_without_http3_passes_the_alt_svc_of_the_upstream_as_it_is() {
    let mut pki = Pki::new("h3_alt_svc_off");
    let files = pki.issue("a", &["a.example", "*.a.example"]);
    let port = free_port();
    let proxy = Proxy::start_with("h3_alt_svc_off", Knobs::quick(), |root| {
        http2::add_listener(root, port, &files);
    });
    proxy.upstream.answer_with_alt_svc();

    // The plain listener, and the one that ends TLS and has no `http3`.
    let answer = exchange(proxy.port, &get("/ok")).message();
    assert_eq!(answer.status(), 200);
    assert_eq!(answer.values("alt-svc"), [UPSTREAM_ALT_SVC]);
    let (answer, _) = over_tls(&pki, port, NAME, &request("/ok", NAME));
    assert_eq!(answer.status(), 200, "{:?}", answer.start);
    assert_eq!(answer.values("alt-svc"), [UPSTREAM_ALT_SVC]);
    proxy.finish(2);
}

/// What the acceptance run says about a reply: its status, a length that was given, and what the body is.
fn show(step: &str, reply: &Reply, sent: Option<&[u8]>) {
    let sent = sent.map_or(String::new(), |bytes| {
        format!(
            " sent_len={} sent_sha256={}",
            bytes.len(),
            sha256_hex(bytes)
        )
    });
    println!(
        "ACCEPT {step} status={} content_length={} date={} request_id={} body_len={} body_sha256={}{sent}",
        reply.status,
        reply
            .values("content-length")
            .first()
            .copied()
            .unwrap_or("-"),
        reply.values("date").len(),
        reply.values("x-request-id").len(),
        reply.body.len(),
        sha256_hex(&reply.body),
    );
}

/// The SHA-256 of `bytes`, in hexadecimal.
fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// The acceptance run against a proxy that something else started (a build for release, with an upstream of its own),
/// with the client of these tests. The port of the UDP listener is in `TUKUYOMI_ACCEPT_H3_PORT`, a PEM file with the
/// authority that signed its certificate is in `TUKUYOMI_ACCEPT_H3_CA`, and the name of the site is in
/// `TUKUYOMI_ACCEPT_H3_NAME` (`www.a.example` if there is none). `TUKUYOMI_ACCEPT_H3_BLOCK_PATH` is a target that a rule
/// blocks (`/block-probe` if there is none). `TUKUYOMI_ACCEPT_H3_ALT_SVC_MA` is the `ma` that the `Alt-Svc` field of
/// the listener has, in seconds (the `alt_svc_max_age_ms` of its `http3` divided by 1000). Without the port and the
/// authority the test does nothing and looks at no other variable; with them it needs this one as well, and fails
/// without it. Each step writes a line,
/// `ACCEPT <step> status=.. content_length=.. date=.. request_id=.. body_len=.. body_sha256=..` and, for a request with
/// a body, `sent_len=.. sent_sha256=..`; the one who runs it compares them with what the upstream recorded. Before them
/// are two lines, `ACCEPT alt_svc_tcp` and `ACCEPT alt_svc_h3` with `status=.. alt_svc_count=.. port=.. ma=..`: the
/// response to a request over HTTP/1.1 and TLS to the same port (the path `/tcp/alt-svc`), and the response to the first
/// request of HTTP/3, have one `Alt-Svc` field, `h3=":<port>"; ma=<ma>`, and the run fails if they do not.
#[test]
#[ignore = "the acceptance run, with a proxy that is already running"]
fn acceptance_over_h3() {
    let (Ok(port), Ok(ca)) = (
        env::var("TUKUYOMI_ACCEPT_H3_PORT"),
        env::var("TUKUYOMI_ACCEPT_H3_CA"),
    ) else {
        return;
    };
    let name = env::var("TUKUYOMI_ACCEPT_H3_NAME").unwrap_or_else(|_| NAME.to_owned());
    let block =
        env::var("TUKUYOMI_ACCEPT_H3_BLOCK_PATH").unwrap_or_else(|_| "/block-probe".to_owned());
    let max_age = env::var("TUKUYOMI_ACCEPT_H3_ALT_SVC_MA").expect("the ma of Alt-Svc, in seconds");
    accept(
        port.parse().expect("a port"),
        &ca,
        &name,
        &block,
        max_age.parse().expect("a number of seconds"),
    );
}

/// The steps of the acceptance run, against the proxy at `port` whose certificate `ca` signed for `name`, and whose
/// `Alt-Svc` field has `ma` seconds.
fn accept(port: u16, ca: &str, name: &str, block: &str, ma: u64) {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca).expect("the authority") {
        roots.add(cert.expect("a certificate")).expect("a root");
    }
    let want = format!("h3=\":{port}\"; ma={ma}");

    // A request over TCP to the same port is told that HTTP/3 is there.
    let mut tcp = client_trusting(roots.clone(), name, port);
    tcp.write_all(
        format!("GET /tcp/alt-svc HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n")
            .as_bytes(),
    )
    .expect("send the request");
    let mut raw = Vec::new();
    tcp.read_to_end(&mut raw)
        .expect("the proxy ended the connection with the closing alert");
    let answer = Message::parse(&raw);
    assert_eq!(answer.status(), 200, "{:?}", answer.start);
    assert_eq!(answer.values("alt-svc"), [want.as_str()]);
    println!(
        "ACCEPT alt_svc_tcp status={} alt_svc_count={} port={port} ma={ma}",
        answer.status(),
        answer.values("alt-svc").len()
    );

    let client = Client::attach(Quic::trusting(roots), port, name);
    let reply = client.request(&lines("GET", name, "/accept/get?n=1", &[]), b"");
    assert_eq!(reply.values("alt-svc"), [want.as_str()]);
    println!(
        "ACCEPT alt_svc_h3 status={} alt_svc_count={} port={port} ma={ma}",
        reply.status,
        reply.values("alt-svc").len()
    );
    show("get", &reply, None);
    let form = padded_form("fine", 4096);
    let length = form.len().to_string();
    let post = |path: &str, body: &[u8], length: &str| {
        client.request(
            &lines(
                "POST",
                name,
                path,
                &[("content-type", URLENCODED), ("content-length", length)],
            ),
            body,
        )
    };
    show("post", &post("/accept/post", &form, &length), Some(&form));
    let get = |path: &str| client.request(&lines("GET", name, path, &[]), b"");
    let large = padded_form("fine", 3 << 20);
    show(
        "upload",
        &post("/accept/upload", &large, &large.len().to_string()),
        Some(&large),
    );
    show(
        "head",
        &client.request(&lines("HEAD", name, "/accept/head", &[]), b""),
        None,
    );
    show("block", &get(block), None);
    show(
        "other_host",
        &client.request(&lines("GET", "other.example", "/accept/other", &[]), b""),
        None,
    );
    let mut twice = lines("GET", name, "/accept/malformed", &[]);
    twice.push((":path", "/again"));
    show("malformed", &client.request(&twice, b""), None);
    show("big", &get("/accept/big"), None);

    // A request that the client gives up while its body is sent: the stream is reset, and the connection goes on.
    let (mut send, mut recv) = client.open();
    let head = frame(
        0x01,
        &section(&lines(
            "POST",
            name,
            "/accept/cancel",
            &[("content-type", URLENCODED), ("content-length", "1000000")],
        )),
    );
    client.run(async {
        send.write_all(&[head, frame(0x00, &form)].concat())
            .await
            .unwrap()
    });
    client.settle(name);
    client.run(async {
        send.reset(VarInt::from_u32(0x010c)).unwrap();
        recv.stop(VarInt::from_u32(0x010c)).unwrap();
    });
    show("after_cancel", &get("/accept/after-cancel"), None);
    println!("ACCEPT end");
    client.close();
}

/// The acceptance run of the stop, against a proxy that something else started, which the one who runs this test stops
/// with SIGTERM when the test says so. The variables are those of `acceptance_over_h3` (the port, the authority and the
/// name of the site) and `TUKUYOMI_ACCEPT_H3_STOP_PATH`, the path of a large response (some MiB, which a client that
/// reads slowly has not read to its end when the signal comes). Without the port, the authority and the path the test
/// does nothing. It opens two connections, A and B, and sends no request on B; asks for the path on A and reads the
/// first part of the response, and writes `ACCEPT stop_reading read=<bytes>`: that is the line to send the signal at.
/// It then waits for the close of B, which has no request open and is to be closed at once, with no GOAWAY, and writes
/// `ACCEPT stop_idle code=<code> goaway=<none or the id> within_ms=<milliseconds from the line above to the close>`
/// (B is looked at before A is read, or the time would be that of the reading of A). Then, for A: `ACCEPT stop_goaway
/// value=<the id of its GOAWAY>` (4 for the first request stream), the rest of the response, `ACCEPT stop_big
/// status=.. content_length=.. body_len=.. body_sha256=..`, the end of the connection, `ACCEPT stop_closed code=<the
/// code that the proxy closed it with, in decimal>` (256 is `H3_NO_ERROR`), and `ACCEPT stop_end`. A code or an id that
/// did not come is written as `none`. Every wait has a time.
#[test]
#[ignore = "the acceptance run of the stop, with a proxy that is already running"]
fn acceptance_stop_over_h3() {
    let (Ok(port), Ok(ca), Ok(path)) = (
        env::var("TUKUYOMI_ACCEPT_H3_PORT"),
        env::var("TUKUYOMI_ACCEPT_H3_CA"),
        env::var("TUKUYOMI_ACCEPT_H3_STOP_PATH"),
    ) else {
        return;
    };
    let name = env::var("TUKUYOMI_ACCEPT_H3_NAME").unwrap_or_else(|_| NAME.to_owned());
    accept_stop(port.parse().expect("a port"), &ca, &name, &path);
}

/// The steps of the acceptance run of the stop, against the proxy at `port` whose certificate `ca` signed for `name`,
/// with the large response at `path`.
fn accept_stop(port: u16, ca: &str, name: &str, path: &str) {
    let mut roots = RootCertStore::empty();
    for cert in CertificateDer::pem_file_iter(ca).expect("the authority") {
        roots.add(cert.expect("a certificate")).expect("a root");
    }
    let none = |value: Option<u64>| value.map_or("none".to_owned(), |value| value.to_string());
    // The test harness writes `test <name> ... ` before what the test writes: the lines below begin after this one.
    println!();
    let busy = Client::attach(Quic::trusting(roots.clone()), port, name);
    let idle = Client::attach(Quic::trusting(roots), port, name);
    let (recv, held) = begin_big(&busy, name, path);
    println!("ACCEPT stop_reading read={}", held.len());
    std::io::stdout().flush().expect("write the line");
    let began = Instant::now();
    let code = idle.closed_with();
    let within = began.elapsed();
    println!(
        "ACCEPT stop_idle code={} goaway={} within_ms={}",
        none(code),
        none(idle.goaway_so_far()),
        within.as_millis()
    );
    println!("ACCEPT stop_goaway value={}", none(busy.goaway(20 * SEC)));
    let reply = finish_big(&busy, recv, held);
    println!(
        "ACCEPT stop_big status={} content_length={} body_len={} body_sha256={}",
        reply.status,
        reply
            .values("content-length")
            .first()
            .copied()
            .unwrap_or("-"),
        reply.body.len(),
        sha256_hex(&reply.body),
    );
    println!("ACCEPT stop_closed code={}", none(busy.closed_with()));
    busy.close();
    idle.close();
    println!("ACCEPT stop_end");
}
