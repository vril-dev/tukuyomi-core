use serde_json::{Value, json};

use super::*;
use crate::acme::base64;

const BASE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn b64(data: &[u8]) -> String {
    let text = base64::url(data).replace('-', "+").replace('_', "/");
    format!("{text}{}", "=".repeat((4 - text.len() % 4) % 4))
}

fn body(probe: Value) -> Value {
    json!({"base": BASE, "probe": probe})
}

fn probe(request: Value) -> Value {
    json!({"host": "shop.example", "method": "POST", "path": "/cart", "request": request})
}

/// What the body comes to: the checked request, or the sentence that refuses it (and the name that it is about).
fn read(value: Value) -> Result<Tryout, (&'static str, Option<String>)> {
    let body: Body = serde_json::from_value(value).map_err(|_| ("bad request", None))?;
    body.request().map_err(|e| {
        (
            e.reason,
            e.subject.map(|name| name.to_string_lossy().into_owned()),
        )
    })
}

fn refused(value: Value) -> &'static str {
    match read(value) {
        Err((reason, _)) => reason,
        Ok(_) => "accepted",
    }
}

fn headers(list: &[(&str, &str)]) -> Value {
    json!({"headers": list.iter().map(|(name, value)| json!({"name": name, "value": value})).collect::<Vec<_>>()})
}

#[test]
fn a_body_with_no_request_is_the_edit_and_where_it_is_for() {
    let got = read(body(
        json!({"host": "shop.example:8443", "method": "GET", "path": "/"}),
    ))
    .unwrap();
    assert_eq!(
        (
            got.asked.host.as_str(),
            got.asked.method.as_str(),
            got.asked.path.as_str(),
            got.asked.arg.as_str(),
            got.asked.wire
        ),
        ("shop.example:8443", "GET", "/", "q", Wire::H1)
    );
    assert!(got.asked.request.is_none());
    // Every key is checked, and a key that is not known, or is `null`, is refused as the keys of an import are.
    for (value, why) in [
        (json!({"base": BASE}), "bad request"),
        (
            json!({"base": BASE, "probe": {"host": "a", "method": "GET", "path": "/"}, "crs": true}),
            "bad request",
        ),
        (
            json!({"base": BASE, "probe": {"host": "a", "method": "GET", "path": "/"}, "accept_block": true}),
            "bad request",
        ),
        (
            json!({"base": BASE, "probe": {"host": "a", "method": "GET", "path": "/"}, "detect_only": null}),
            "bad request",
        ),
        (
            body(json!({"host": "a", "method": "GET", "path": "/", "request": null})),
            "bad request",
        ),
        (
            body(json!({"host": "a", "method": "GET", "path": "/", "extra": 1})),
            "bad request",
        ),
        (
            json!({"base": "abc", "probe": {"host": "a", "method": "GET", "path": "/"}}),
            "base is not 64 lowercase hexadecimal digits",
        ),
        (
            json!({"base": BASE.to_uppercase(), "probe": {"host": "a", "method": "GET", "path": "/"}}),
            "base is not 64 lowercase hexadecimal digits",
        ),
    ] {
        assert_eq!(refused(value.clone()), why, "{value}");
    }
}

#[test]
fn the_names_of_the_request_are_those_of_an_exclusion_and_are_refused_one_past_their_limits() {
    let with = |patch: Value| {
        let mut one = json!({"host": "shop.example", "method": "GET", "path": "/"});
        for (key, value) in patch.as_object().unwrap() {
            one[key] = value.clone();
        }
        body(one)
    };
    let host = |len: usize| format!("{}.example", "a".repeat(len - 8));
    assert_eq!(refused(with(json!({"host": host(253)}))), "accepted");
    assert_eq!(
        refused(with(json!({"host": host(254)}))),
        "probe.host is not a host name"
    );
    for bad in [
        "", "a b", "a_b", "a..b", ".a", "a.", "a:0", "a:65536", "a:08", "[::1]", "a\r\nb",
    ] {
        assert_eq!(
            refused(with(json!({"host": bad}))),
            "probe.host is not a host name",
            "{bad:?}"
        );
    }
    for ok in ["a", "Shop.Example:8443", "xn--e1afmkfd.example"] {
        assert_eq!(refused(with(json!({"host": ok}))), "accepted", "{ok}");
    }
    let method = "probe.method is not a method (1 to 32 capital letters, not CONNECT)";
    for bad in ["", "get", "CONNECT", "PO ST", &"A".repeat(33)] {
        assert_eq!(refused(with(json!({"method": bad}))), method, "{bad:?}");
    }
    assert_eq!(refused(with(json!({"method": "A".repeat(32)}))), "accepted");
    let path = "probe.path is not a path (it starts with / and has no ? or #)";
    // The path leaves room for the longest sample in its query (see `samples::PATH_MOST`).
    let longest = "a".repeat(samples::PATH_MOST - 1);
    assert_eq!(
        refused(with(json!({"path": format!("/{longest}")}))),
        "accepted"
    );
    assert_eq!(
        refused(with(json!({"path": format!("/{longest}a")}))),
        "probe.path is over 3908 bytes (the sample attacks are added to it)"
    );
    for bad in [
        "".to_owned(),
        "a".to_owned(),
        "/a?b".to_owned(),
        "/a#b".to_owned(),
        "/a b".to_owned(),
        "/é".to_owned(),
        "/a\n".to_owned(),
    ] {
        assert_eq!(refused(with(json!({"path": bad.clone()}))), path, "{bad:?}");
    }
    let arg = "probe.arg is not the name of an argument";
    assert_eq!(refused(with(json!({"arg": "a".repeat(128)}))), "accepted");
    for bad in [
        "a".repeat(129),
        "9a".to_owned(),
        "a b".to_owned(),
        "a..b".to_owned(),
        "".to_owned(),
        "ARGS:a".to_owned(),
    ] {
        assert_eq!(refused(with(json!({"arg": bad.clone()}))), arg, "{bad:?}");
    }
    for ok in ["h1", "h2", "h3"] {
        assert_eq!(refused(with(json!({"protocol": ok}))), "accepted");
    }
    assert_eq!(
        refused(with(json!({"protocol": "h4"}))),
        "probe.protocol is not h1, h2 or h3"
    );
}

#[test]
fn the_fields_of_the_request_are_held_to_the_limits_of_the_kernel_and_what_would_start_another_field_is_refused()
 {
    let name = "a header name is not a token of at most 256 bytes";
    let value = "a header value has a control byte or is over 4096 bytes";
    assert_eq!(
        refused(body(probe(headers(&[(&"a".repeat(256), "v")])))),
        "accepted"
    );
    assert_eq!(
        read(body(probe(headers(&[(&"a".repeat(257), "v")]))))
            .err()
            .unwrap()
            .0,
        name
    );
    for bad in ["", "X A", "X:A", "X-A\r\nX-B", "é"] {
        assert_eq!(
            read(body(probe(headers(&[(bad, "v")])))).err().unwrap(),
            (name, Some(bad.to_owned())),
            "{bad:?}"
        );
    }
    assert_eq!(
        refused(body(probe(headers(&[("X-A", &"a".repeat(4096))])))),
        "accepted"
    );
    assert_eq!(
        refused(body(probe(headers(&[("X-A", &"a".repeat(4097))])))),
        value
    );
    for bad in [
        "a\r\nHost: evil",
        "a\nb",
        "a\rb",
        "a\0b",
        "a\u{7f}b",
        "a\u{1}b",
    ] {
        let got = read(body(probe(headers(&[("X-A", bad)])))).err().unwrap();
        assert_eq!(got, (value, Some("X-A".to_owned())), "{bad:?}");
    }
    assert_eq!(
        refused(body(probe(headers(&[("X-A", "a\tb")])))),
        "accepted"
    );
    let many = |count: usize| {
        let list: Vec<(String, &str)> = (0..count).map(|n| (format!("X-{n}"), "v")).collect();
        let list: Vec<(&str, &str)> = list.iter().map(|(n, v)| (n.as_str(), *v)).collect();
        body(probe(headers(&list)))
    };
    // The head holds 64 fields in all and the `Host` is one of them. A `POST` with no body is shown a `Content-Length: 0` too,
    // so 62 are the most that are pasted for it (the probe is a `POST`).
    let too_many = "request.headers has more fields than the head holds (at most 63, 62 for POST, PUT and PATCH, and 61 with a body)";
    assert_eq!(refused(many(62)), "accepted");
    assert_eq!(refused(many(63)), too_many);
    assert_eq!(refused(many(65)), too_many);
    // With a body the `Content-Type` and the `Content-Length` are two more.
    let many_with_body = |count: usize| {
        let mut one = many(count);
        one["probe"]["request"]["body"] = json!({"type": "text/plain", "data": b64(b"a")});
        one
    };
    assert_eq!(refused(many_with_body(61)), "accepted");
    assert_eq!(refused(many_with_body(62)), too_many);
    // A method that gets no `Content-Length: 0` has one field more.
    let get = |count: usize| {
        let mut one = many(count);
        one["probe"]["method"] = json!("GET");
        one
    };
    assert_eq!(refused(get(63)), "accepted");
    assert_eq!(refused(get(64)), too_many);
    // A `Host` of the same value is not a field of the head that the writer made.
    let mut with_host = many(62);
    with_host["probe"]["request"]["headers"]
        .as_array_mut()
        .unwrap()
        .push(json!({"name": "Host", "value": "shop.example"}));
    assert_eq!(refused(with_host), "accepted");
}

#[test]
fn the_host_is_given_on_its_own_and_the_fields_that_the_body_makes_are_not_taken() {
    // A `Host` that is the host of the probe is left out; another one is refused.
    let got = read(body(probe(headers(&[
        ("host", "shop.example"),
        ("X-A", "1"),
    ]))))
    .unwrap();
    assert_eq!(
        got.asked.request.unwrap().fields,
        [("X-A".to_owned(), "1".to_owned())]
    );
    assert_eq!(
        refused(body(probe(headers(&[("Host", "other.example")])))),
        "a Host header is not the host of the probe"
    );
    let framing = "the framing of the body is made from the body: the header is not accepted";
    for name in [
        "Content-Length",
        "content-length",
        "Transfer-Encoding",
        "Content-Encoding",
    ] {
        assert_eq!(
            read(body(probe(headers(&[(name, "1")])))).err().unwrap(),
            (framing, Some(name.to_owned())),
            "{name}"
        );
    }
    // A `Content-Type` is the type of the body: with a body it is refused as a field, and without one it is a field.
    let typed = json!({"headers": [{"name": "Content-Type", "value": "application/json"}], "body": {"type": "application/json", "data": b64(b"{}")}});
    assert_eq!(refused(body(probe(typed))), framing);
    assert_eq!(
        refused(body(probe(headers(&[("Content-Type", "text/plain")])))),
        "accepted"
    );
}

#[test]
fn the_query_and_the_path_make_a_target_of_at_most_4096_bytes() {
    let query = "request.query is not a query (visible ASCII, no #)";
    let long = |len: usize| json!({"host": "a", "method": "GET", "path": "/a", "request": {"query": "b".repeat(len)}});
    assert_eq!(refused(body(long(4093))), "accepted");
    assert_eq!(
        refused(body(long(4094))),
        "the path and the query are over 4096 bytes"
    );
    for bad in ["a b", "a#b", "a\nb", "é", "a\tb"] {
        assert_eq!(
            refused(body(probe(json!({"query": bad})))),
            query,
            "{bad:?}"
        );
    }
    assert_eq!(
        refused(body(probe(json!({"query": "a=%zz&b=%3Cx%3E"})))),
        "accepted"
    );
}

#[test]
fn the_body_is_base64_of_at_most_1_mib_and_the_client_is_an_address() {
    let one_mib = vec![b'a'; 1 << 20];
    let typed = |data: Vec<u8>| probe(json!({"body": {"type": "text/plain", "data": b64(&data)}}));
    assert_eq!(
        read(body(typed(one_mib.clone())))
            .unwrap()
            .asked
            .request
            .unwrap()
            .body
            .unwrap()
            .1
            .len(),
        1 << 20
    );
    let mut over = one_mib;
    over.push(b'a');
    assert_eq!(
        refused(body(typed(over))),
        "request.body.data is over 1 MiB"
    );
    // A text that is longer than the base64 of the most is refused before it is decoded.
    let huge = "A".repeat(((1usize << 20).div_ceil(3) * 4) + 4);
    assert_eq!(
        refused(body(probe(
            json!({"body": {"type": "text/plain", "data": huge}})
        ))),
        "request.body.data is over 1 MiB"
    );
    for bad in ["@@@", "YQ", "Y Q=="] {
        assert_eq!(
            refused(body(probe(
                json!({"body": {"type": "text/plain", "data": bad}})
            ))),
            "request.body.data is not base64 (the standard alphabet, with padding)",
            "{bad}"
        );
    }
    assert_eq!(
        refused(body(probe(
            json!({"body": {"type": "a\nb", "data": "YQ=="}})
        ))),
        "request.body.type is not a media type"
    );
    assert_eq!(
        refused(body(probe(json!({"body": {"type": "", "data": "YQ=="}})))),
        "request.body.type is not a media type"
    );
    // The address is kept in its form of one text.
    for (given, kept) in [
        ("203.0.113.5", "203.0.113.5"),
        ("2001:db8::1", "2001:db8::1"),
        ("::ffff:192.0.2.1", "192.0.2.1"),
    ] {
        assert_eq!(
            read(body(probe(json!({"client": given}))))
                .unwrap()
                .asked
                .request
                .unwrap()
                .client
                .as_deref(),
            Some(kept),
            "{given}"
        );
    }
    for bad in ["", "999.1.1.1", "192.0.2.1:80", "a", "1.2.3.4\n"] {
        assert_eq!(
            refused(body(probe(json!({"client": bad})))),
            "request.client is not an IP address",
            "{bad:?}"
        );
    }
}

#[test]
fn the_edit_is_held_to_the_limits_of_an_import() {
    let many = |count: usize| json!({"base": BASE, "remove": (0..count).map(|n| format!("rules/{n}.conf")).collect::<Vec<_>>(), "probe": {"host": "a", "method": "GET", "path": "/"}});
    assert_eq!(refused(many(128)), "accepted");
    assert_eq!(refused(many(129)), derive::TOO_MANY_CHANGES);
    let put = |path: &str| json!({"base": BASE, "put": [{"path": path, "data": b64(b"x")}], "probe": {"host": "a", "method": "GET", "path": "/"}});
    assert_eq!(refused(put("rules/a.conf")), "accepted");
    assert_eq!(
        refused(put("crs/rules/a.conf")),
        "a put names a path that may not be changed"
    );
    assert_eq!(
        refused(
            json!({"base": BASE, "engine": "nginx", "probe": {"host": "a", "method": "GET", "path": "/"}})
        ),
        "engine is not the name of an engine (coraza or modsecurity)"
    );
}
