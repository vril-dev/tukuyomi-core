use http::Request;
use http::header::TRANSFER_ENCODING;
use hyper::ext::Protocol;

use super::*;
use crate::inbound::conn::represent::represent;

const LIM: Limits = Limits {
    max_head_bytes: 8192,
    max_body: 1 << 20,
};

/// The parts of a request as h2 makes them: `uri` has the scheme and the name in front of the path when the stream
/// has an `:authority`.
fn parts(method: &str, uri: &str, fields: &[(&str, &str)]) -> Parts {
    let mut request = Request::builder().method(method).uri(uri);
    for (name, value) in fields {
        request = request.header(*name, *value);
    }
    request.body(()).unwrap().into_parts().0
}

fn get(uri: &str, fields: &[(&str, &str)]) -> Result<Head, Reject> {
    build(&parts("GET", uri, fields), true, &LIM, Source::Http2)
}

fn host_of(head: &Head) -> String {
    String::from_utf8(head.host().unwrap().to_vec()).unwrap()
}

#[test]
fn the_name_of_the_request_is_the_authority_and_a_host_field_may_only_say_the_same() {
    // The authority alone, the same name in a host field (the case of the letters does not matter), a host field
    // alone.
    for (uri, fields, want) in [
        ("https://a.example/x", &[][..], "a.example"),
        ("https://a.example:8443/x", &[][..], "a.example:8443"),
        (
            "https://A.example/x",
            &[("host", "a.EXAMPLE")][..],
            "A.example",
        ),
        ("/x", &[("host", "b.example")][..], "b.example"),
    ] {
        let head = get(uri, fields).unwrap_or_else(|e| panic!("{uri} {fields:?}: {e:?}"));
        assert_eq!(host_of(&head), want, "{uri} {fields:?}");
        assert_eq!(head.proto(), b"HTTP/2.0");
        assert_eq!(head.target(), b"/x");
    }
    // A host field that is not the authority, no name at all, two host fields, and a user information are 400.
    for (uri, fields) in [
        ("https://a.example/x", &[("host", "b.example")][..]),
        ("https://a.example/x", &[("host", "a.example:80")][..]),
        ("/x", &[][..]),
        ("/x", &[("host", "a.example"), ("host", "a.example")][..]),
        (
            "https://a.example/x",
            &[("host", "a.example"), ("host", "a.example")][..],
        ),
        ("https://user@a.example/x", &[][..]),
        ("https://user:pw@a.example/x", &[("host", "a.example")][..]),
    ] {
        assert_eq!(
            get(uri, fields).unwrap_err(),
            Reject::BadRequest,
            "{uri} {fields:?}"
        );
    }
}

#[test]
fn cookie_fields_are_one_line_and_the_other_fields_are_copied() {
    let head = get(
        "https://a.example/x",
        &[
            ("cookie", "a=1"),
            ("x-one", "1"),
            ("cookie", "b=2"),
            ("cookie", "c=3"),
            ("x-one", "2"),
        ],
    )
    .unwrap();
    let fields: Vec<(&[u8], &[u8])> = head.fields().collect();
    let cookies: Vec<&[u8]> = fields
        .iter()
        .filter(|(name, _)| *name == b"cookie")
        .map(|(_, value)| *value)
        .collect();
    assert_eq!(cookies, [&b"a=1; b=2; c=3"[..]]);
    let ones: Vec<&[u8]> = fields
        .iter()
        .filter(|(name, _)| *name == b"x-one")
        .map(|(_, value)| *value)
        .collect();
    assert_eq!(ones, [&b"1"[..], &b"2"[..]]);
    // The limit on the cookies is that of the one line.
    let many = |count| get("https://a.example/x", &vec![("cookie", "a"); count]);
    assert!(many(200).is_ok());
    assert_eq!(many(201).unwrap_err(), Reject::FieldsTooLarge);
}

#[test]
fn the_length_of_the_body_is_kept_and_a_body_of_unknown_length_is_chunked() {
    let json = [("content-type", "application/json")];
    let with_length = [json[0], ("content-length", "5")];
    let head = build(
        &parts("POST", "https://a.example/x", &with_length),
        false,
        &LIM,
        Source::Http2,
    )
    .unwrap();
    assert_eq!((head.content_length(), head.chunked()), (Some(5), false));
    // The stream is not ended by its head and says no length: the body is read until its end.
    let head = build(
        &parts("POST", "https://a.example/x", &json),
        false,
        &LIM,
        Source::Http2,
    )
    .unwrap();
    assert_eq!((head.content_length(), head.chunked()), (None, true));
    // The stream is ended by its head: there is no body.
    let head = build(
        &parts("POST", "https://a.example/x", &json),
        true,
        &LIM,
        Source::Http2,
    )
    .unwrap();
    assert_eq!((head.content_length(), head.chunked()), (None, false));
    // The rules of every head hold: a body that is too long is refused before it is read. The type of the body is
    // not a rule of the head, which only says whether the inspection reads it.
    let long = [json[0], ("content-length", "1048577")];
    assert_eq!(
        build(
            &parts("POST", "https://a.example/x", &long),
            false,
            &LIM,
            Source::Http2
        )
        .unwrap_err(),
        Reject::ContentTooLarge
    );
    let text = [("content-type", "text/plain"), ("content-length", "5")];
    let head = build(
        &parts("POST", "https://a.example/x", &text),
        false,
        &LIM,
        Source::Http2,
    )
    .unwrap();
    assert!(!head.inspectable_type());
    // More than one `content-type` is refused with a length, as on every head; a body whose end is not known gets
    // its head, and the caller judges it once the body has been read.
    let lines = [
        ("content-type", "application/json"),
        ("content-type", "text/plain"),
        ("content-length", "5"),
    ];
    assert_eq!(
        build(
            &parts("POST", "https://a.example/x", &lines),
            false,
            &LIM,
            Source::Http2
        )
        .unwrap_err(),
        Reject::UnsupportedMedia
    );
    let head = build(
        &parts("POST", "https://a.example/x", &lines[..2]),
        false,
        &LIM,
        Source::Http2,
    )
    .unwrap();
    assert!(head.chunked() && head.repeated_type());
    let twice = [json[0], ("content-length", "5"), ("content-length", "5")];
    assert_eq!(
        build(
            &parts("POST", "https://a.example/x", &twice),
            false,
            &LIM,
            Source::Http2
        )
        .unwrap_err(),
        Reject::BadRequest
    );
}

#[test]
fn the_chunked_field_made_for_a_body_without_a_length_is_not_shown_to_the_inspection() {
    let json = [("content-type", "application/json")];
    let head = build(
        &parts("POST", "https://a.example/x", &json),
        false,
        &LIM,
        Source::Http2,
    )
    .unwrap();
    assert!(head.chunked() && head.from_stream());
    let names = |rep: &crate::inbound::conn::represent::Represented| -> Vec<String> {
        rep.headers
            .iter()
            .map(|(name, _)| String::from_utf8_lossy(name).into_owned())
            .collect()
    };
    // A body that goes on: neither the inspection nor the upstream gets a framing field, as the client sent none.
    let rep = represent(&head, None, false).unwrap();
    assert_eq!(names(&rep), ["Host", "Content-Type"]);
    assert!(rep.fields.get(TRANSFER_ENCODING).is_none());
    assert!(rep.fields.get(CONTENT_LENGTH).is_none());
    // A body that is held gets the length it is held at, as a chunked body of HTTP/1.1 does.
    let rep = represent(&head, Some(3), false).unwrap();
    assert_eq!(names(&rep), ["Host", "Content-Type", "Content-Length"]);
    assert!(rep.fields.get(TRANSFER_ENCODING).is_none());
}

/// The head of an extended CONNECT of the protocol `source`, as h2 and hyper (or the proxy, for HTTP/3) give it: the
/// method and the `:protocol`.
fn connect_of(source: Source, protocol: &str, fields: &[(&str, &str)]) -> Result<Head, Reject> {
    let mut parts = parts("CONNECT", "https://a.example/chat?room=1", fields);
    parts.extensions.insert(Protocol::from(protocol));
    build(&parts, true, &LIM, source)
}

fn connect(protocol: &str, fields: &[(&str, &str)]) -> Result<Head, Reject> {
    connect_of(Source::Http2, protocol, fields)
}

#[test]
fn an_extended_connect_for_a_websocket_is_the_handshake_of_http_1_1_and_any_other_protocol_is_refused()
 {
    // The case of `websocket` does not matter. The key and the accept of the client are left out, the cookies are one
    // line, and the other fields are copied.
    for protocol in ["websocket", "WebSocket"] {
        let head = connect(
            protocol,
            &[
                ("origin", "https://a.example"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-protocol", "chat"),
                ("sec-websocket-key", "from-the-client"),
                ("sec-websocket-accept", "from-the-client"),
                ("cookie", "a=1"),
                ("cookie", "b=2"),
            ],
        )
        .unwrap_or_else(|e| panic!("{protocol}: {e:?}"));
        assert_eq!(
            (head.method(), head.target()),
            (&b"GET"[..], &b"/chat?room=1"[..])
        );
        assert_eq!(
            (head.proto(), host_of(&head).as_str()),
            (&b"HTTP/2.0"[..], "a.example")
        );
        assert!(head.websocket() && head.upgrade());
        let lines: Vec<(String, String)> = head
            .fields()
            .map(|(name, value)| {
                (
                    String::from_utf8_lossy(name).to_ascii_lowercase(),
                    String::from_utf8_lossy(value).into_owned(),
                )
            })
            .collect();
        let names: Vec<&str> = lines.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "host",
                "upgrade",
                "connection",
                "origin",
                "sec-websocket-version",
                "sec-websocket-protocol",
                "cookie"
            ]
        );
        assert_eq!(lines[1].1, "websocket");
        assert_eq!(lines[2].1, "Upgrade");
        assert_eq!(lines[6].1, "a=1; b=2");
    }
    // Any other `:protocol` is 501, but an empty one and one that is not a token, which are 400.
    for protocol in ["websocket2", "web", "h2c"] {
        assert_eq!(
            connect(protocol, &[]).unwrap_err(),
            Reject::NotImplemented,
            "{protocol:?}"
        );
    }
    for protocol in ["", "web socket"] {
        assert_eq!(
            connect(protocol, &[]).unwrap_err(),
            Reject::BadRequest,
            "{protocol:?}"
        );
    }
}

#[test]
fn an_extended_connect_of_http_3_is_the_same_handshake_and_has_no_length_but_none() {
    let head = connect_of(Source::Http3, "websocket", &[("cookie", "a=1")]).unwrap();
    assert_eq!(
        (head.method(), head.target(), head.proto()),
        (&b"GET"[..], &b"/chat?room=1"[..], &b"HTTP/3.0"[..])
    );
    assert!(head.websocket() && head.upgrade() && head.from_stream());
    // A length of 0 is a tunnel and a length of 1 is not: the tunnel is the body.
    let head = connect_of(Source::Http3, "websocket", &[("content-length", "0")]).unwrap();
    assert!(head.websocket());
    assert_eq!(
        connect_of(Source::Http3, "websocket", &[("content-length", "1")]).unwrap_err(),
        Reject::BadRequest
    );
}

#[test]
fn a_connect_and_an_asterisk_are_refused_like_on_every_connection() {
    let connect = parts("CONNECT", "a.example:443", &[]);
    assert_eq!(
        build(&connect, true, &LIM, Source::Http2).unwrap_err(),
        Reject::BadRequest
    );
    // The method is refused also when a path is there.
    let connect = parts("CONNECT", "https://a.example/x", &[]);
    assert_eq!(
        build(&connect, true, &LIM, Source::Http2).unwrap_err(),
        Reject::BadRequest
    );
    // h2 gives `OPTIONS *` a `uri` with the asterisk as its path.
    let asterisk = Uri::builder()
        .scheme("https")
        .authority("a.example")
        .path_and_query("*")
        .build()
        .unwrap();
    let mut options = parts("OPTIONS", "/x", &[]);
    options.uri = asterisk;
    assert_eq!(
        build(&options, true, &LIM, Source::Http2).unwrap_err(),
        Reject::BadRequest
    );
}

#[test]
fn a_head_is_refused_with_431_one_byte_over_the_size_and_passes_at_the_size() {
    let fields = [("x-a", "1234567890"), ("x-b", "abc")];
    let head = get("https://a.example/x", &fields).unwrap();
    let size = head.len;
    let at = Limits {
        max_head_bytes: size,
        ..LIM
    };
    assert!(
        build(
            &parts("GET", "https://a.example/x", &fields),
            true,
            &at,
            Source::Http2
        )
        .is_ok()
    );
    let under = Limits {
        max_head_bytes: size - 1,
        ..LIM
    };
    assert_eq!(
        build(
            &parts("GET", "https://a.example/x", &fields),
            true,
            &under,
            Source::Http2
        )
        .unwrap_err(),
        Reject::FieldsTooLarge
    );
}

#[test]
fn the_upstream_is_sent_the_target_alone_without_the_scheme_and_the_name() {
    let head = get("https://a.example/p/q?x=1&y=%41", &[]).unwrap();
    let uri = upstream_uri(&head).unwrap();
    assert_eq!((uri.scheme(), uri.authority()), (None, None));
    assert_eq!(uri.to_string(), "/p/q?x=1&y=%41");
    // Two slashes are a path, not the start of a name.
    let head = get("https://a.example//evil.example/x", &[]).unwrap();
    let uri = upstream_uri(&head).unwrap();
    assert_eq!((uri.authority(), uri.path()), (None, "//evil.example/x"));
}

#[test]
fn a_head_of_a_stream_of_http_3_is_told_to_the_inspection_as_http_3() {
    let head = build(
        &parts("GET", "https://a.example/x", &[]),
        true,
        &LIM,
        Source::Http3,
    )
    .unwrap();
    assert!(head.from_stream());
    assert_eq!(head.proto(), b"HTTP/3.0");
}
