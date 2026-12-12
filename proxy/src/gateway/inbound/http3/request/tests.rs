use super::*;

/// The request that the lines make, or why it is malformed.
fn made(lines: &[(&str, &str)]) -> Result<Parts, Malformed> {
    let mut builder = Builder::new();
    for (name, value) in lines {
        builder.field(name.as_bytes(), value.as_bytes())?;
    }
    builder.finish()
}

/// The lines of a request that has what it needs.
const GET: [(&str, &str); 4] = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "a.example"),
    (":path", "/x?y=1"),
];

#[test]
fn a_request_has_its_pseudo_fields_and_its_fields_and_a_target_with_no_authority_is_in_origin_form()
{
    let parts = made(
        &[
            &GET[..],
            &[("user-agent", "t"), ("cookie", "a=b"), ("cookie", "c=d")],
        ]
        .concat(),
    )
    .unwrap();
    assert_eq!(parts.method, Method::GET);
    assert_eq!(parts.uri.to_string(), "https://a.example/x?y=1");
    assert_eq!(parts.headers.get_all("cookie").iter().count(), 2);
    assert_eq!(parts.headers["user-agent"], "t");
    // No `:authority`: the name is the one of the `host` field, and the target has no more than its path.
    let parts = made(&[
        (":method", "POST"),
        (":scheme", "https"),
        (":path", "/p"),
        ("host", "a.example"),
        ("te", "trailers"),
    ])
    .unwrap();
    assert_eq!(parts.uri.to_string(), "/p");
    assert_eq!(parts.headers["host"], "a.example");
}

#[test]
fn a_request_that_is_malformed_in_one_of_the_ways_of_the_rfc_is_refused() {
    let bad: Vec<Vec<(&str, &str)>> = vec![
        // A pseudo-header field twice, after a field, that is not known, of a response, or a protocol of a request that
        // is not a CONNECT.
        [&GET[..], &[(":path", "/y")]].concat(),
        [&GET[..3], &[("a", "b"), (":path", "/")]].concat(),
        [&GET[..], &[(":foo", "b")]].concat(),
        [&GET[..], &[(":status", "200")]].concat(),
        [&GET[..], &[(":protocol", "websocket")]].concat(),
        // What a request has to have: a method, a scheme, a path that is not empty.
        GET[1..].to_vec(),
        [&GET[..1], &GET[2..]].concat(),
        [&GET[..3], &[(":path", "")]].concat(),
        // A CONNECT that has no protocol has no scheme and no path.
        vec![
            (":method", "CONNECT"),
            (":authority", "a.example"),
            (":path", "/"),
        ],
        // A name with an upper-case letter or no letter, and a value with a byte that no value has.
        [&GET[..], &[("User-Agent", "t")]].concat(),
        [&GET[..], &[("a b", "t")]].concat(),
        [&GET[..], &[("a", "x\ny")]].concat(),
        [&GET[..], &[("a", "x\0y")]].concat(),
        // A field of one connection of HTTP/1.1, and a `te` that is not `trailers`.
        [&GET[..], &[("connection", "close")]].concat(),
        [&GET[..], &[("keep-alive", "5")]].concat(),
        [&GET[..], &[("proxy-connection", "x")]].concat(),
        [&GET[..], &[("transfer-encoding", "chunked")]].concat(),
        [&GET[..], &[("upgrade", "websocket")]].concat(),
        [&GET[..], &[("te", "gzip")]].concat(),
    ];
    for lines in bad {
        assert_eq!(made(&lines).err(), Some(Malformed), "{lines:?}");
    }
    // A `CONNECT` that has the authority only is a request that the head of the request refuses, not a malformed one.
    let connect = made(&[(":method", "CONNECT"), (":authority", "a.example")]).unwrap();
    assert_eq!(connect.method, Method::CONNECT);
    assert!(connect.uri.path_and_query().is_none());
}

/// The lines of an extended CONNECT.
const EXTENDED: [(&str, &str); 5] = [
    (":method", "CONNECT"),
    (":scheme", "https"),
    (":authority", "a.example"),
    (":path", "/chat"),
    (":protocol", "websocket"),
];

#[test]
fn an_extended_connect_has_its_protocol_in_its_extensions_and_needs_its_scheme_and_its_path() {
    let parts = made(&EXTENDED).unwrap();
    assert_eq!(parts.method, Method::CONNECT);
    assert_eq!(parts.uri.to_string(), "https://a.example/chat");
    assert_eq!(
        parts.extensions.get::<Protocol>().map(Protocol::as_str),
        Some("websocket")
    );
    // The scheme and the path are what a request has to have, and the protocol is one.
    for lines in [
        [&EXTENDED[..1], &EXTENDED[2..]].concat(),
        [&EXTENDED[..3], &EXTENDED[4..]].concat(),
        [&EXTENDED[..], &[(":protocol", "chat")]].concat(),
    ] {
        assert_eq!(made(&lines).err(), Some(Malformed), "{lines:?}");
    }
}
