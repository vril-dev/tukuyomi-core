use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::ReadBuf;
use tokio::runtime::Builder;
use tokio::time::timeout;

use std::sync::Arc;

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

/// A stream that has the bytes it was made with and no more, and fails the test if it is read past them: the bytes are
/// the head of a frame, so that a payload that is read shows.
struct HeadOnly<'a>(&'a [u8]);

impl AsyncRead for HeadOnly<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        assert!(!self.0.is_empty(), "a byte past the head was read");
        let len = self.0.len().min(buf.remaining());
        buf.put_slice(&self.0[..len]);
        self.0 = &self.0[len..];
        Poll::Ready(Ok(()))
    }
}

/// The variable-length integer for `value`, in the shortest form.
fn varint(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    match value {
        0..=0x3f => bytes[7..].to_vec(),
        0x40..=0x3fff => [bytes[6] | 0x40, bytes[7]].to_vec(),
        0x4000..=0x3fff_ffff => [&[bytes[4] | 0x80][..], &bytes[5..]].concat(),
        _ => [&[bytes[0] | 0xc0][..], &bytes[1..]].concat(),
    }
}

/// The frame of type `frame_type` with `payload`.
fn frame(frame_type: u64, payload: &[u8]) -> Vec<u8> {
    [
        varint(frame_type),
        varint(u64::try_from(payload.len()).unwrap()),
        payload.to_vec(),
    ]
    .concat()
}

/// The head of a frame of type `frame_type` that says `length` bytes.
fn head(frame_type: u64, length: u64) -> Vec<u8> {
    [varint(frame_type), varint(length)].concat()
}

/// The payload of a SETTINGS frame with these pairs.
fn pairs(pairs: &[(u64, u64)]) -> Vec<u8> {
    pairs
        .iter()
        .flat_map(|&(id, value)| [varint(id), varint(value)].concat())
        .collect()
}

/// A frame of a type that is not known: the first of the types that are reserved to be ignored (0x1f * N + 0x21).
fn grease(payload: &[u8]) -> Vec<u8> {
    frame(0x21, payload)
}

/// All the frames of `bytes`, the payload of all the DATA frames in pieces of `piece` bytes, and how it ended.
fn read_all(
    kind: Stream,
    limit: usize,
    piece: usize,
    bytes: &[u8],
) -> (Vec<Frame>, Vec<u8>, Result<(), Failure>) {
    run(async {
        let mut frames = Frames::new(kind, limit);
        let mut input = bytes;
        let (mut got, mut data) = (Vec::new(), Vec::new());
        let mut buf = vec![0u8; piece];
        loop {
            match frames.next(&mut input).await {
                Ok(Some(frame)) => {
                    let is_data = matches!(frame, Frame::Data(_));
                    got.push(frame);
                    if is_data {
                        loop {
                            match frames.read_data(&mut input, &mut buf).await {
                                Ok(0) => break,
                                Ok(len) => data.extend(&buf[..len]),
                                Err(failure) => return (got, data, Err(failure)),
                            }
                        }
                    }
                }
                Ok(None) => return (got, data, Ok(())),
                Err(failure) => return (got, data, Err(failure)),
            }
        }
    })
}

/// How `read_all` ends for the request stream `bytes`.
fn request(bytes: &[u8]) -> Result<(), Failure> {
    read_all(Stream::Request, 1000, 16, bytes).2
}

/// How `read_all` ends for the control stream `bytes`.
fn control(bytes: &[u8]) -> Result<(), Failure> {
    read_all(Stream::Control, 1000, 16, bytes).2
}

#[test]
fn an_integer_has_1_2_4_or_8_bytes_and_the_bytes_after_it_are_left() {
    // The examples of RFC 9000, Appendix A.1.
    let samples: [(&[u8], u64); 6] = [
        (&[0x25], 37),
        (&[0x40, 0x25], 37),
        (&[0x7b, 0xbd], 15_293),
        (&[0x9d, 0x7f, 0x3e, 0x7d], 494_878_333),
        (
            &[0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c],
            151_288_809_941_952_652,
        ),
        (&[0xff; 8], (1 << 62) - 1),
    ];
    for (bytes, value) in samples {
        let mut input = [bytes, &[0xaa]].concat();
        let mut stream = &input[..];
        assert_eq!(
            run(read_varint(&mut stream)),
            Ok(Some((value, u64::try_from(bytes.len()).unwrap())))
        );
        assert_eq!(stream, &[0xaa]);
        assert_eq!(take_varint(&input), Some((value, &[0xaa][..])));
        // It ends before its last byte, or at its first byte.
        input.pop();
        for cut in 1..input.len() {
            let mut stream = &input[..cut];
            assert_eq!(run(read_varint(&mut stream)), Err(Failure::Layout));
            assert_eq!(take_varint(&input[..cut]), None);
        }
    }
    let mut stream: &[u8] = &[];
    assert_eq!(run(read_varint(&mut stream)), Ok(None));
}

#[test]
fn a_request_is_headers_data_and_a_trailer_section_and_frames_of_unknown_types_are_skipped() {
    let stream = [
        grease(b"before"),
        frame(HEADERS, b"hh"),
        frame(DATA, b"abcdefg"),
        grease(&[0; 600]),
        frame(DATA, b""),
        frame(0x1234, b"x"),
        frame(HEADERS, b"tt"),
        grease(b"after"),
    ]
    .concat();
    // The payload in pieces that are shorter than it, and longer.
    for piece in [3, 64] {
        let (frames, data, end) = read_all(Stream::Request, 1000, piece, &stream);
        assert_eq!(
            frames,
            [
                Frame::Headers(b"hh".to_vec()),
                Frame::Data(7),
                Frame::Data(0),
                Frame::Trailers(b"tt".to_vec())
            ]
        );
        assert_eq!(data, b"abcdefg");
        assert_eq!(end, Ok(()));
    }
    // A request that has no body or no trailer section ends at the end of its frames.
    assert_eq!(
        read_all(Stream::Request, 10, 16, &frame(HEADERS, b"hh")).0,
        [Frame::Headers(b"hh".to_vec())]
    );
}

#[test]
fn a_frame_is_read_and_not_a_byte_after_it_and_data_is_to_be_read_to_its_end_first() {
    let stream = [frame(HEADERS, b"hh"), frame(DATA, b"abcd"), vec![0x55]].concat();
    run(async {
        let mut frames = Frames::new(Stream::Request, 10);
        let mut input = &stream[..];
        assert_eq!(
            frames.next(&mut input).await,
            Ok(Some(Frame::Headers(b"hh".to_vec())))
        );
        assert_eq!(input.len(), stream.len() - 4);
        assert_eq!(frames.next(&mut input).await, Ok(Some(Frame::Data(4))));
        // Nothing of the payload is read until it is asked for.
        assert_eq!(input.len(), 5);
        assert_eq!(frames.next(&mut input).await, Err(Failure::Unexpected));
        let mut buf = [0u8; 3];
        assert_eq!(frames.read_data(&mut input, &mut buf).await, Ok(3));
        assert_eq!(frames.read_data(&mut input, &mut buf).await, Ok(1));
        assert_eq!(frames.read_data(&mut input, &mut buf).await, Ok(0));
        assert_eq!(input, [0x55]);
    });
}

#[test]
fn a_header_section_is_at_most_the_limit_and_above_it_no_byte_of_the_payload_is_read() {
    let ok = frame(HEADERS, &[7; 10]);
    assert_eq!(
        read_all(Stream::Request, 10, 16, &ok).0,
        [Frame::Headers(vec![7; 10])]
    );
    // One byte over, and a length that no memory could hold: the stream has only the head, and fails if it is read.
    for length in [11, (1 << 62) - 1] {
        let stream = head(HEADERS, length);
        run(async {
            let mut frames = Frames::new(Stream::Request, 10);
            assert_eq!(
                frames.next(&mut HeadOnly(&stream)).await,
                Err(Failure::TooLarge)
            );
        });
        // The same for the trailer section, after a header section and a body.
        let stream = [frame(HEADERS, b"h"), frame(DATA, b""), stream].concat();
        run(async {
            let mut frames = Frames::new(Stream::Request, 10);
            let mut head_only = HeadOnly(&stream);
            assert!(matches!(
                frames.next(&mut head_only).await,
                Ok(Some(Frame::Headers(_)))
            ));
            assert_eq!(frames.next(&mut head_only).await, Ok(Some(Frame::Data(0))));
            assert_eq!(frames.next(&mut head_only).await, Err(Failure::TooLarge));
        });
    }
}

#[test]
fn a_stream_that_ends_inside_a_frame_is_a_fault_and_one_that_ends_before_the_headers_is_incomplete()
{
    assert_eq!(request(&[]), Err(Failure::Incomplete));
    assert_eq!(request(&grease(b"only")), Err(Failure::Incomplete));
    // Every cut of three frames, a header section, a body and a frame of an unknown type.
    let whole = [
        frame(HEADERS, b"hh"),
        frame(DATA, b"abcd"),
        frame(0x1234, b"xyz"),
    ]
    .concat();
    for cut in 1..whole.len() {
        let (frames, data, end) = read_all(Stream::Request, 1000, 16, &whole[..cut]);
        // What came before the cut is what the whole stream has before it, and the end is a clean one only at the end
        // of a frame.
        let (all, all_data, _) = read_all(Stream::Request, 1000, 16, &whole);
        assert!(all.starts_with(&frames) && all_data.starts_with(&data));
        assert_eq!(end.is_ok(), [4, 10].contains(&cut), "cut at {cut}");
        assert!(end.is_ok() || end == Err(Failure::Layout));
    }
}

#[test]
fn frames_of_unknown_types_that_are_skipped_are_counted_with_their_heads_up_to_the_limit() {
    // Two frames of 42 bytes fit 100 and a third does not, and its payload is not read.
    let two = [grease(&[0; 40]), grease(&[0; 40])].concat();
    let third = [two.clone(), head(0x21, 40)].concat();
    run(async {
        let mut frames = Frames::new(Stream::Request, 100);
        let mut head_only = HeadOnly(&third);
        assert_eq!(frames.next(&mut head_only).await, Err(Failure::Excessive));
    });
    assert_eq!(
        read_all(
            Stream::Request,
            100,
            16,
            &[frame(HEADERS, b"h"), two].concat()
        )
        .2,
        Ok(())
    );
    // Frames with no payload cost their heads: 5 of 2 bytes fit 10, and the 6th does not.
    let empty = grease(b"");
    assert_eq!(
        request(&[frame(HEADERS, b"h"), empty.repeat(5)].concat()),
        Ok(())
    );
    let (_, _, end) = read_all(
        Stream::Request,
        10,
        16,
        &[frame(HEADERS, b"h"), empty.repeat(6)].concat(),
    );
    assert_eq!(end, Err(Failure::Excessive));
    // A length that no memory could hold is over the limit before a byte of it is read.
    run(async {
        let mut frames = Frames::new(Stream::Request, 100);
        let stream = head(0x21, (1 << 62) - 1);
        assert_eq!(
            frames.next(&mut HeadOnly(&stream)).await,
            Err(Failure::Excessive)
        );
    });
}

#[test]
fn data_frames_with_no_payload_are_counted_with_the_frames_of_unknown_types() {
    // Each costs its head, as a frame of an unknown type with no payload does: 5 of 2 bytes fit 10, and the 6th does
    // not. The ones that came before are of the total as well.
    let nothing = frame(DATA, b"");
    let at = |frames: &[u8], limit: usize| read_all(Stream::Request, limit, 16, frames).2;
    assert_eq!(
        at(&[frame(HEADERS, b"h"), nothing.repeat(5)].concat(), 10),
        Ok(())
    );
    assert_eq!(
        at(&[frame(HEADERS, b"h"), nothing.repeat(6)].concat(), 10),
        Err(Failure::Excessive)
    );
    assert_eq!(
        at(
            &[frame(HEADERS, b"h"), grease(b""), nothing.repeat(5)].concat(),
            10
        ),
        Err(Failure::Excessive)
    );
    // A DATA frame that has a payload costs nothing.
    let data = frame(DATA, b"x");
    assert_eq!(
        at(&[frame(HEADERS, b"h"), data.repeat(20)].concat(), 10),
        Ok(())
    );
}

#[test]
fn a_frame_of_a_known_type_that_does_not_belong_and_a_type_of_http2_are_invalid() {
    let headers = frame(HEADERS, b"h");
    let trailers = [headers.clone(), frame(HEADERS, b"t")].concat();
    for stream in [
        // A request: DATA first, a frame of the control stream, a header section after the trailer section, a body
        // after it.
        frame(DATA, b"d"),
        frame(SETTINGS, b""),
        frame(CANCEL_PUSH, &[0]),
        frame(PUSH_PROMISE, &[0]),
        frame(GOAWAY, &[0]),
        frame(MAX_PUSH_ID, &[0]),
        [headers.clone(), frame(SETTINGS, b"")].concat(),
        [headers.clone(), frame(PUSH_PROMISE, &[0])].concat(),
        [trailers.clone(), frame(HEADERS, b"t")].concat(),
        [trailers.clone(), frame(DATA, b"d")].concat(),
        // The types that HTTP/2 had: PRIORITY, PING, WINDOW_UPDATE, CONTINUATION.
        frame(0x02, b""),
        [headers.clone(), frame(0x06, b"")].concat(),
        [headers.clone(), frame(0x08, b"")].concat(),
        [trailers.clone(), frame(0x09, b"")].concat(),
    ] {
        assert_eq!(request(&stream), Err(Failure::Unexpected), "{stream:?}");
    }
    let settings = frame(SETTINGS, b"");
    // The control stream that does not begin with SETTINGS.
    for stream in [
        frame(HEADERS, b"h"),
        frame(DATA, b"d"),
        frame(GOAWAY, &[0]),
        grease(b""),
    ] {
        assert_eq!(
            control(&stream),
            Err(Failure::MissingSettings),
            "{stream:?}"
        );
    }
    // SETTINGS again, a frame of a request, a type of HTTP/2.
    for stream in [
        [settings.clone(), settings.clone()].concat(),
        [settings.clone(), frame(HEADERS, b"h")].concat(),
        [settings.clone(), frame(DATA, b"d")].concat(),
        [settings.clone(), frame(PUSH_PROMISE, &[0])].concat(),
        [settings.clone(), frame(0x09, b"")].concat(),
    ] {
        assert_eq!(control(&stream), Err(Failure::Unexpected), "{stream:?}");
    }
}

#[test]
fn settings_are_checked_and_the_ones_that_are_not_known_are_ignored() {
    let all = pairs(&[
        (0x01, 220),
        (0x06, 8192),
        (0x07, 100),
        (0x21, 5),
        (0x1f * 7 + 0x21, 1 << 40),
    ]);
    let stream = [
        frame(SETTINGS, &all),
        frame(GOAWAY, &varint(1000)),
        frame(MAX_PUSH_ID, &[8]),
        frame(CANCEL_PUSH, &[3]),
        grease(b"g"),
    ]
    .concat();
    let (frames, _, end) = read_all(Stream::Control, 1000, 16, &stream);
    assert_eq!(
        frames,
        [
            Frame::Settings,
            Frame::Goaway(1000),
            Frame::MaxPushId(8),
            Frame::CancelPush(3),
        ]
    );
    assert_eq!(end, Ok(()));
    // None sent is no fault.
    assert_eq!(
        read_all(Stream::Control, 10, 16, &frame(SETTINGS, b"")).0,
        [Frame::Settings]
    );
}

#[test]
fn a_setting_that_comes_twice_or_is_reserved_is_a_fault_and_so_is_one_that_is_cut_short() {
    for payload in [
        pairs(&[(0x06, 1), (0x06, 2)]),
        pairs(&[(0x21, 1), (0x21, 1)]),
        // The settings of HTTP/2 that HTTP/3 reserves.
        pairs(&[(0x00, 1)]),
        pairs(&[(0x02, 1)]),
        pairs(&[(0x03, 1)]),
        pairs(&[(0x04, 1)]),
        pairs(&[(0x05, 1)]),
    ] {
        let stream = frame(SETTINGS, &payload);
        assert_eq!(control(&stream), Err(Failure::Settings), "{payload:?}");
    }
    // An identifier with no value, and a value that stops inside.
    for payload in [varint(0x06), [varint(0x06), vec![0x40]].concat()] {
        let stream = frame(SETTINGS, &payload);
        assert_eq!(control(&stream), Err(Failure::Layout), "{payload:?}");
    }
    // 256 bytes are the most, and a byte more is refused before it is read.
    let most: Vec<(u64, u64)> = (0..64).map(|n| (0x40 + n, 0x40 + n)).collect();
    assert_eq!(pairs(&most).len(), 256);
    assert_eq!(control(&frame(SETTINGS, &pairs(&most))), Ok(()));
    run(async {
        let mut frames = Frames::new(Stream::Control, 1000);
        let stream = head(SETTINGS, 257);
        assert_eq!(
            frames.next(&mut HeadOnly(&stream)).await,
            Err(Failure::Excessive)
        );
    });
}

#[test]
fn a_goaway_has_one_integer_and_nothing_else() {
    let settings = frame(SETTINGS, b"");
    for payload in [
        vec![],
        vec![0, 0],
        vec![0x40],
        varint(1 << 40)[..5].to_vec(),
    ] {
        let stream = [settings.clone(), frame(GOAWAY, &payload)].concat();
        assert_eq!(control(&stream), Err(Failure::Layout), "{payload:?}");
    }
    // 8 bytes are the most, and a byte more is refused before it is read.
    let stream = [settings.clone(), frame(GOAWAY, &varint(1 << 40))].concat();
    assert_eq!(
        read_all(Stream::Control, 10, 16, &stream).0[1],
        Frame::Goaway(1 << 40)
    );
    run(async {
        let mut frames = Frames::new(Stream::Control, 1000);
        let mut head_only = HeadOnly(&[settings.clone(), head(GOAWAY, 9)].concat());
        assert!(matches!(frames.next(&mut head_only).await, Ok(Some(_))));
        assert_eq!(frames.next(&mut head_only).await, Err(Failure::Layout));
    });
}

#[test]
fn a_cut_stream_gives_what_came_before_the_cut_and_no_panic() {
    let streams = [
        (
            Stream::Request,
            [
                grease(b"g"),
                frame(HEADERS, &[7; 20]),
                frame(DATA, b"abcdef"),
                frame(0x1234, &[0; 30]),
                frame(HEADERS, b"tt"),
            ]
            .concat(),
        ),
        (
            Stream::Control,
            [
                frame(SETTINGS, &pairs(&[(0x01, 220), (0x21, 1), (0x06, 300)])),
                frame(GOAWAY, &varint(70_000)),
                grease(&[0; 9]),
            ]
            .concat(),
        ),
    ];
    for (kind, stream) in streams {
        let (all, all_data, end) = read_all(kind, 1000, 4, &stream);
        assert_eq!(end, Ok(()));
        for cut in 0..stream.len() {
            let (frames, data, end) = read_all(kind, 1000, 4, &stream[..cut]);
            assert!(
                all.starts_with(&frames) && all_data.starts_with(&data),
                "cut at {cut}"
            );
            assert!(
                matches!(end, Ok(()) | Err(Failure::Layout | Failure::Incomplete)),
                "cut at {cut}"
            );
        }
    }
}

#[test]
fn the_frames_of_unknown_types_of_the_control_stream_have_a_credit_that_the_requests_add_to() {
    let settings = frame(SETTINGS, b"");
    let one = grease(b"p");
    let credit = Arc::new(Credit::new());
    let count = usize::try_from(CREDIT_START).unwrap();
    // As many as the credit has at the start are thrown away, and the next one is the end of the stream.
    let stream = [settings.clone(), one.repeat(count)].concat();
    let read = |credit: &Arc<Credit>, bytes: &[u8]| {
        run(async {
            let mut frames = Frames::new(Stream::Control, 100).with_credit(credit.clone());
            let mut input = bytes;
            loop {
                match frames.next(&mut input).await {
                    Ok(Some(_)) => {}
                    Ok(None) => return Ok(()),
                    Err(failure) => return Err(failure),
                }
            }
        })
    };
    assert_eq!(read(&credit, &stream), Ok(()));
    assert_eq!(
        read(&credit, &[settings.clone(), one.clone()].concat()),
        Err(Failure::Excessive)
    );
    // A request adds some, and the credit is not more than a most however many requests there are.
    credit.give();
    let more = usize::try_from(CREDIT_PER_REQUEST).unwrap();
    assert_eq!(
        read(&credit, &[settings.clone(), one.repeat(more)].concat()),
        Ok(())
    );
    assert_eq!(
        read(&credit, &[settings.clone(), one.clone()].concat()),
        Err(Failure::Excessive)
    );
    for _ in 0..CREDIT_MAX {
        credit.give();
    }
    let most = usize::try_from(CREDIT_MAX).unwrap();
    assert_eq!(
        read(&credit, &[settings.clone(), one.repeat(most)].concat()),
        Ok(())
    );
    assert_eq!(
        read(&credit, &[settings.clone(), one.clone()].concat()),
        Err(Failure::Excessive)
    );
    // Each frame is no more than the limit of a frame, whatever the credit is.
    let credit = Arc::new(Credit::new());
    run(async {
        let mut frames = Frames::new(Stream::Control, 100).with_credit(credit);
        let stream = [settings, head(0x21, 99)].concat();
        let mut head_only = HeadOnly(&stream);
        assert!(matches!(
            frames.next(&mut head_only).await,
            Ok(Some(Frame::Settings))
        ));
        assert_eq!(frames.next(&mut head_only).await, Err(Failure::Excessive));
    });
}

/// A stream that fails with an error of the kind `kind` when it is read.
struct Broken(io::ErrorKind);

impl AsyncRead for Broken {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(io::Error::from(self.0)))
    }
}

#[test]
fn a_stream_that_the_client_reset_and_a_connection_that_is_lost_are_told_apart() {
    run(async {
        let mut frames = Frames::new(Stream::Request, 100);
        let mut reset = Broken(io::ErrorKind::ConnectionReset);
        assert_eq!(frames.next(&mut reset).await, Err(Failure::Reset));
        let mut frames = Frames::new(Stream::Request, 100);
        let mut lost = Broken(io::ErrorKind::NotConnected);
        assert_eq!(frames.next(&mut lost).await, Err(Failure::Lost));
    });
    // The faults of the connection have a code, and the others are the fault of a stream.
    assert_eq!(Failure::Unexpected.connection_code(), Some(0x0105));
    assert_eq!(Failure::Layout.connection_code(), Some(0x0106));
    assert_eq!(Failure::Excessive.connection_code(), Some(0x0107));
    assert_eq!(Failure::Settings.connection_code(), Some(0x0109));
    assert_eq!(Failure::MissingSettings.connection_code(), Some(0x010a));
    for failure in [
        Failure::TooLarge,
        Failure::Incomplete,
        Failure::Reset,
        Failure::Lost,
    ] {
        assert_eq!(failure.connection_code(), None);
    }
}

#[test]
fn the_start_of_the_control_stream_is_read_back_as_a_stream_that_has_no_fault() {
    let start = control_start(16384, 7);
    assert_eq!(start[0], 0x00);
    // The stream type is not a frame: what follows it is the SETTINGS frame, read by the reader of a client.
    let (frames, _, end) = read_all(Stream::Control, 1000, 16, &start[1..]);
    assert_eq!(frames, [Frame::Settings]);
    assert_eq!(end, Ok(()));
    // The settings: a table that has no size, no stream that waits for it, the size of a field section, the extended
    // CONNECT, and one that is reserved (0x1f * 7 + 0x21).
    let payload = pairs(&[
        (0x01, 0),
        (0x07, 0),
        (0x06, 16384),
        (0x08, 1),
        (0x1f * 7 + 0x21, 0),
    ]);
    assert_eq!(&start[1..], frame(SETTINGS, &payload));
}

#[test]
fn a_goaway_is_written_and_read_back_with_its_integer() {
    for id in [0, 4, (1 << 62) - 4] {
        assert_eq!(goaway(id), frame(GOAWAY, &varint(id)));
        let stream = [frame(SETTINGS, b""), goaway(id)].concat();
        let (frames, _, end) = read_all(Stream::Control, 1000, 16, &stream);
        assert_eq!(frames, [Frame::Settings, Frame::Goaway(id)]);
        assert_eq!(end, Ok(()));
    }
}

#[test]
fn an_integer_is_written_in_the_shortest_of_its_forms() {
    for value in [
        0,
        63,
        64,
        16383,
        16384,
        0x3fff_ffff,
        0x4000_0000,
        (1 << 62) - 1,
    ] {
        let mut out = Vec::new();
        write_varint(&mut out, value);
        assert_eq!(take_varint(&out), Some((value, &[][..])), "{value}");
        assert_eq!(out, varint(value));
    }
}
