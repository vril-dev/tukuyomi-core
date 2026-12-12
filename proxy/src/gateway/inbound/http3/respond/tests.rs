use http::Response;
use http::header::HeaderValue;

use super::*;
use crate::inbound::http3::wire::qpack::decode;

/// The lines of the HEADERS frame that `head_frame` makes of a response with `fields` and the length `length`.
fn lines(fields: &[(&str, &str)], length: Option<u64>) -> Vec<(String, String)> {
    let mut response = Response::new(());
    for (name, value) in fields {
        response.headers_mut().append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    let frame = head_frame(&response.into_parts().0, length);
    // The head of the frame: its type and its length, one byte each.
    assert_eq!(frame[0], 0x01);
    assert_eq!(usize::from(frame[1]), frame.len() - 2);
    let mut out = Vec::new();
    decode(&frame[2..], 1 << 20, |name, value| {
        out.push((
            String::from_utf8_lossy(name).into_owned(),
            String::from_utf8_lossy(value).into_owned(),
        ));
        Ok::<(), ()>(())
    })
    .unwrap();
    out
}

fn has(lines: &[(String, String)], name: &str) -> Vec<String> {
    lines
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.clone())
        .collect()
}

#[test]
fn the_fields_of_one_connection_of_http_1_1_are_left_out_and_a_date_is_added() {
    let out = lines(
        &[
            ("connection", "close, x-hop"),
            ("x-hop", "1"),
            ("keep-alive", "5"),
            ("proxy-connection", "k"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "h2c"),
            ("te", "trailers"),
            ("server", "core"),
            ("set-cookie", "a=b"),
            ("set-cookie", "c=d"),
        ],
        None,
    );
    assert_eq!(out[0], (":status".to_owned(), "200".to_owned()));
    for gone in [
        "connection",
        "x-hop",
        "keep-alive",
        "proxy-connection",
        "transfer-encoding",
        "upgrade",
        "te",
    ] {
        assert!(has(&out, gone).is_empty(), "{gone}");
    }
    assert_eq!(has(&out, "server"), ["core"]);
    assert_eq!(has(&out, "set-cookie"), ["a=b", "c=d"]);
    // The date is the one of now, in the form of RFC 9110.
    let date = &has(&out, "date")[0];
    assert!(date.ends_with(" GMT") && date.len() == 29, "{date}");
    // A date that the response has is kept, and is the only one.
    let out = lines(&[("date", "Sun, 06 Nov 1994 08:49:37 GMT")], None);
    assert_eq!(has(&out, "date"), ["Sun, 06 Nov 1994 08:49:37 GMT"]);
}

#[test]
fn a_length_that_is_known_is_added_when_the_response_has_none() {
    assert_eq!(has(&lines(&[], Some(1234)), "content-length"), ["1234"]);
    // The one that the response has is kept, and a response with no length that is known gets none.
    assert_eq!(
        has(
            &lines(&[("content-length", "7")], Some(7)),
            "content-length"
        ),
        ["7"]
    );
    assert!(has(&lines(&[], None), "content-length").is_empty());
}
