use super::*;
use crate::inbound::conn::represent::tests::head_of;

const FORM: &str = "application/x-www-form-urlencoded";
const TERMS: Terms = Terms {
    max_head_bytes: 8192,
    max_body: 1 << 20,
    inspect_body: 1024,
};

fn written<'a>(fields: &'a [(&'a str, &'a str)], body: &'a [u8]) -> Written<'a> {
    Written {
        wire: Wire::H1,
        method: "POST",
        host: "shop.example",
        target: "/cart?x=1",
        fields,
        body_type: (!body.is_empty()).then_some(FORM),
        body,
        engine: Engine::Coraza,
    }
}

fn pairs(probed: &Probed) -> Vec<(String, String)> {
    probed
        .headers
        .iter()
        .map(|(name, value)| {
            (
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            )
        })
        .collect()
}

#[test]
fn the_request_is_the_one_that_the_proxy_makes_of_the_same_bytes() {
    let fields = [("User-Agent", "t/1"), ("Accept", "*/*"), ("X_Hidden", "a")];
    let got = probed(&written(&fields, b"a=b"), &TERMS).expect("made");
    // The bytes that a client sends for it, read by the head check and `represent`, as `Conn::exchange` does.
    let raw = format!(
        "POST /cart?x=1 HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: t/1\r\nAccept: */*\r\nX_Hidden: a\r\nContent-Type: {FORM}\r\nContent-Length: 3\r\n\r\n"
    );
    let head = head_of(&raw);
    let rep = represent(&head, Some(3), false).expect("represented");
    let expected: Vec<(String, String)> = rep
        .headers
        .iter()
        .map(|(n, v)| {
            (
                String::from_utf8_lossy(n).into_owned(),
                String::from_utf8_lossy(v).into_owned(),
            )
        })
        .collect();
    assert_eq!(pairs(&got), expected);
    assert_eq!(
        (
            &got.method[..],
            &got.target[..],
            got.proto,
            got.cut,
            &got.body[..]
        ),
        (
            &b"POST"[..],
            &b"/cart?x=1"[..],
            &b"HTTP/1.1"[..],
            false,
            &b"a=b"[..]
        )
    );
    // A field with an underscore is neither inspected nor forwarded, and `Host` comes first.
    assert_eq!(
        pairs(&got)[0],
        ("Host".to_owned(), "shop.example".to_owned())
    );
    assert!(!pairs(&got).iter().any(|(name, _)| name.contains('_')));
    // A POST with no body gets `Content-Length: 0`, as the proxy makes it.
    let empty = probed(&written(&[], b""), &TERMS).expect("made");
    assert_eq!(
        pairs(&empty).last().unwrap(),
        &("Content-Length".to_owned(), "0".to_owned())
    );
}

#[test]
fn a_body_is_inspected_up_to_inspect_body_and_a_longer_one_is_cut_with_its_whole_length_in_the_field()
 {
    let exact = vec![b'a'; TERMS.inspect_body];
    let got = probed(&written(&[], &exact), &TERMS).expect("made");
    assert_eq!((got.cut, got.body.len()), (false, 1024));
    let longer = vec![b'a'; TERMS.inspect_body + 1];
    let got = probed(&written(&[], &longer), &TERMS).expect("made");
    assert_eq!((got.cut, got.body.len()), (true, 1024));
    assert_eq!(
        pairs(&got).last().unwrap(),
        &("Content-Length".to_owned(), "1025".to_owned())
    );
    // The head check refuses a length over `max_body`, as it does for a request that came in.
    let terms = Terms {
        max_body: 1024,
        ..TERMS
    };
    assert_eq!(
        probed(&written(&[], &longer), &terms).unwrap_err(),
        Reject::ContentTooLarge
    );
}

#[test]
fn what_would_start_another_field_or_is_not_a_token_is_refused_before_the_head_is_written() {
    for value in ["a\r\nHost: evil", "a\nb", "a\rb", "a\0b", "a\x7fb"] {
        let fields = [("X-A", value)];
        assert_eq!(
            probed(&written(&fields, b""), &TERMS).unwrap_err(),
            Reject::BadRequest,
            "{value:?}"
        );
    }
    for name in ["", "X A", "X:A", "X-A\r\nX-B", "é"] {
        let fields = [(name, "v")];
        assert_eq!(
            probed(&written(&fields, b""), &TERMS).unwrap_err(),
            Reject::BadRequest,
            "{name:?}"
        );
    }
    // A tab is a character of a value.
    assert!(probed(&written(&[("X-A", "a\tb")], b""), &TERMS).is_ok());
    for target in ["/a b", "/a\r\nb", "/é", "/a\0"] {
        let mut request = written(&[], b"");
        request.target = target;
        assert_eq!(
            probed(&request, &TERMS).unwrap_err(),
            Reject::BadRequest,
            "{target:?}"
        );
    }
    let mut request = written(&[], b"");
    request.method = "PO ST";
    assert_eq!(probed(&request, &TERMS).unwrap_err(), Reject::BadRequest);
    request.method = "POST";
    request.host = "a\r\nb";
    assert_eq!(probed(&request, &TERMS).unwrap_err(), Reject::BadRequest);
}

#[test]
fn the_limits_of_the_head_are_those_of_the_proxy_at_the_limit_and_one_past_it() {
    // A value of 4096 bytes passes and 4097 is too large.
    let big = "a".repeat(4096);
    assert!(probed(&written(&[("X-A", &big)], b""), &TERMS).is_ok());
    let bigger = "a".repeat(4097);
    assert_eq!(
        probed(&written(&[("X-A", &bigger)], b""), &TERMS).unwrap_err(),
        Reject::FieldsTooLarge
    );
    let names: Vec<String> = (0..64).map(|n| format!("X-{n}")).collect();
    let many: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), "v")).collect();
    // The most that `fields_most` gives passes and one more does not, on each wire, with and without a body, for a method that
    // gets a `Content-Length: 0` and for one that does not.
    for wire in [Wire::H1, Wire::H2, Wire::H3] {
        for (method, body) in [
            ("GET", &b""[..]),
            ("POST", b""),
            ("PATCH", b""),
            ("GET", b"a=b"),
            ("POST", b"a=b"),
        ] {
            let most = fields_most(method, !body.is_empty());
            let mut at_most = written(&many[..most], body);
            at_most.wire = wire;
            at_most.method = method;
            probed(&at_most, &TERMS)
                .unwrap_or_else(|e| panic!("{method} {wire:?} {} with {most}: {e:?}", body.len()));
            let mut over = written(&many[..most + 1], body);
            over.wire = wire;
            over.method = method;
            assert_eq!(
                probed(&over, &TERMS).unwrap_err(),
                Reject::FieldsTooLarge,
                "{method} {wire:?} {}",
                body.len()
            );
        }
    }
    assert_eq!(
        [
            fields_most("GET", false),
            fields_most("POST", false),
            fields_most("GET", true),
            fields_most("POST", true)
        ],
        [63, 62, 61, 61]
    );
    // The target: 4096 bytes pass, 4097 is too long.
    let path = format!("/{}", "a".repeat(4095));
    let mut request = written(&[], b"");
    request.target = &path;
    assert!(probed(&request, &TERMS).is_ok());
    let long = format!("/{}", "a".repeat(4096));
    request.target = &long;
    assert_eq!(probed(&request, &TERMS).unwrap_err(), Reject::UriTooLong);
    // The head as a whole is held to `max_head_bytes`.
    let five = "a".repeat(2000);
    let fields = [
        ("X-A", five.as_str()),
        ("X-B", five.as_str()),
        ("X-C", five.as_str()),
        ("X-D", five.as_str()),
        ("X-E", five.as_str()),
    ];
    assert_eq!(
        probed(&written(&fields, b""), &TERMS).unwrap_err(),
        Reject::FieldsTooLarge
    );
    // 200 cookies are the most; 201 are too many.
    let cookies: String = (0..200)
        .map(|n| format!("c{n}=1"))
        .collect::<Vec<_>>()
        .join("; ");
    assert!(
        probed(
            &written(&[("Cookie", &cookies)], b""),
            &Terms {
                max_head_bytes: 32768,
                ..TERMS
            }
        )
        .is_ok()
    );
    let more = format!("{cookies}; c200=1");
    assert_eq!(
        probed(
            &written(&[("Cookie", &more)], b""),
            &Terms {
                max_head_bytes: 32768,
                ..TERMS
            }
        )
        .unwrap_err(),
        Reject::FieldsTooLarge
    );
}

#[test]
fn a_body_of_a_type_that_the_inspection_does_not_read_is_415_and_an_xml_body_is_read_by_coraza_only()
 {
    let mut request = written(&[], b"hello");
    request.body_type = Some("text/plain");
    assert_eq!(
        probed(&request, &TERMS).unwrap_err(),
        Reject::UnsupportedMedia
    );
    // No body, no type to check.
    request.body = b"";
    assert!(probed(&request, &TERMS).is_ok());
    let mut xml = written(&[], b"<a>b</a>");
    xml.body_type = Some("application/xml");
    assert!(probed(&xml, &TERMS).is_ok());
    xml.engine = Engine::ModSecurity;
    assert_eq!(probed(&xml, &TERMS).unwrap_err(), Reject::UnsupportedMedia);
    let mut json = written(&[], b"{}");
    json.body_type = Some("application/vnd.api+json");
    json.engine = Engine::ModSecurity;
    assert!(probed(&json, &TERMS).is_ok());
}

#[test]
fn a_stream_of_http2_or_http3_is_told_so_and_its_cookie_fields_are_one_line() {
    let fields = [("Cookie", "a=1"), ("Cookie", "b=2"), ("Accept", "*/*")];
    for (wire, proto) in [
        (Wire::H1, &b"HTTP/1.1"[..]),
        (Wire::H2, &b"HTTP/2.0"[..]),
        (Wire::H3, &b"HTTP/3.0"[..]),
    ] {
        let mut request = written(&fields, b"a=b");
        request.wire = wire;
        let got = probed(&request, &TERMS).expect("made");
        assert_eq!(got.proto, proto);
        let cookies: Vec<_> = pairs(&got)
            .into_iter()
            .filter(|(name, _)| name == "Cookie")
            .collect();
        if wire == Wire::H1 {
            assert_eq!(cookies.len(), 2);
        } else {
            assert_eq!(cookies, [("Cookie".to_owned(), "a=1; b=2".to_owned())]);
        }
        assert_eq!(pairs(&got)[0].0, "Host");
    }
}

#[test]
fn the_fields_that_the_body_makes_are_not_taken_from_the_writer() {
    for name in [
        "Content-Length",
        "content-length",
        "Transfer-Encoding",
        "Content-Encoding",
        "Host",
    ] {
        assert!(refused_field(name, false), "{name}");
    }
    assert!(refused_field("Content-Type", true));
    assert!(!refused_field("Content-Type", false));
    assert!(!refused_field("Cookie", true));
}
