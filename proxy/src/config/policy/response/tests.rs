use serde_json::json;

use super::*;

fn raw(content_type: &str, body: &str) -> RawResponse {
    serde_json::from_value(json!({"content_type": content_type, "body": body})).unwrap()
}

/// The refusal of the object as its sentence and its key, or the object.
fn made(content_type: &str, body: &str) -> Result<ResponseConfig, (&'static str, &'static str)> {
    whole(raw(content_type, body), &BLOCK).map_err(|(e, key)| (e.0, key))
}

fn refused(content_type: &str, body: &str) -> (&'static str, &'static str) {
    made(content_type, body).expect_err("a refusal")
}

#[test]
fn the_type_is_one_of_three_and_the_body_is_one_to_4096_bytes_not_characters() {
    for (name, field) in [
        ("text/html", "text/html; charset=utf-8"),
        ("text/plain", "text/plain; charset=utf-8"),
        ("application/json", "application/json"),
    ] {
        let body = if name == "application/json" {
            "{}"
        } else {
            "x"
        };
        assert_eq!(made(name, body).unwrap().content_type.field(), field);
    }
    // Nothing is trimmed, folded or accepted besides the three.
    let type_ = |name: &str| (BLOCK.content_type, "content_type", name.to_owned());
    for name in [
        "",
        "TEXT/HTML",
        " text/html",
        "text/html;charset=utf-8",
        "text/html; charset=utf-8",
        "text/css",
    ] {
        let (why, key) = refused(name, "x");
        assert_eq!((why, key, name.to_owned()), type_(name));
    }
    // The limit is in bytes: 1365 characters of 3 bytes are 4095 bytes, 1366 of them 4098.
    let size = (BLOCK.size, "body");
    assert_eq!(refused("text/plain", ""), size);
    assert!(made("text/plain", &"x".repeat(4096)).is_ok());
    assert_eq!(refused("text/plain", &"x".repeat(4097)), size);
    assert!(made("text/plain", &"あ".repeat(1365)).is_ok());
    assert_eq!(refused("text/plain", &"あ".repeat(1366)), size);
    // The text is kept as it is, spaces and line ends included.
    let body = " <p>a\n</p> \r\n";
    assert_eq!(made("text/html", body).unwrap().body, body.as_bytes());
}

#[test]
fn the_request_id_is_in_a_body_at_most_once_and_with_the_longest_id_the_body_has_4096_bytes_at_most()
 {
    let at = |text: &str| made("text/plain", text).unwrap().id_at;
    assert_eq!(at("a ::REQUEST_ID:: b"), Some(2));
    assert_eq!(at("::REQUEST_ID"), None);
    assert_eq!(at("::request_id::"), None);
    assert_eq!(at("::OTHER::"), None);
    // Twice is refused, also where the two share their colons.
    let twice = (BLOCK.twice, "body");
    assert_eq!(refused("text/plain", "::REQUEST_ID::::REQUEST_ID::"), twice);
    assert_eq!(refused("text/plain", "::REQUEST_ID::REQUEST_ID::"), twice);
    assert_eq!(
        refused("text/plain", "::REQUEST_ID:: ::REQUEST_ID::"),
        twice
    );
    // 4077 bytes and 33 for the id are 4096; one more is not.
    let fits = format!("::REQUEST_ID::{}", "x".repeat(4077 - 14));
    let over = format!("::REQUEST_ID::{}", "x".repeat(4078 - 14));
    assert_eq!(fits.len(), 4077);
    assert!(made("text/plain", &fits).is_ok());
    assert_eq!(refused("text/plain", &over), (BLOCK.longest, "body"));
    // A body without the sequence has all of 4096.
    assert!(made("text/plain", &"x".repeat(4096)).is_ok());
}

#[test]
fn a_json_body_is_one_value_without_a_repeated_key_and_the_id_is_in_a_string_that_is_a_value() {
    let json = |text: &str| made("application/json", text);
    let mistaken = (BLOCK.json, "body");
    for text in [
        r#"{"request_id":"::REQUEST_ID::"}"#,
        r#"{"message":"No. ::REQUEST_ID:: here"}"#,
        r#"["a", "::REQUEST_ID::"]"#,
        r#""::REQUEST_ID::""#,
        r#"{"a":{"b":[1,2.5,true,null]},"c":"x"}"#,
        " {} ",
        "null",
        "12",
        // The same text in two values is not a repeated key.
        r#"{"a":"::REQUEST_ID::","b":"a"}"#,
        r#"{"a":{"x":1},"b":{"x":2}}"#,
        // An escape that reads as the sequence in a value is not one: the body has no place for the id.
        r#"{"id":"\u003a:REQUEST_ID::"}"#,
    ] {
        assert!(json(text).is_ok(), "{text}");
    }
    assert_eq!(json(r#"{"id":"\u003a:REQUEST_ID::"}"#).unwrap().id_at, None);
    for text in [
        r#"{"request_id":::REQUEST_ID::}"#,
        r#"{"::REQUEST_ID::":"x"}"#,
        // A key that holds the sequence only once its escapes are read, and a key that is another key once they are.
        r#"{"\u003a:REQUEST_ID::":"x"}"#,
        r#"{"a":1,"a":2}"#,
        r#"{"a":{"b":1,"b":1}}"#,
        r#"{"a":1,"\u0061":2}"#,
        r#"{"a":1}{"b":2}"#,
        r#"{"a":1} x"#,
        r#"{"a":"#,
        " ",
        // The sequence outside a string.
        "[::REQUEST_ID::]",
        "::REQUEST_ID::",
        r#"{"a":1} ::REQUEST_ID::"#,
    ] {
        assert_eq!(json(text), Err(mistaken), "{text}");
    }
    // Other types are not read as JSON.
    assert!(made("text/plain", r#"{"a":1,"a":2}"#).is_ok());
    assert!(made("text/html", "::REQUEST_ID::").is_ok());
    // A body that is too deep for the reader is refused, not read to its end.
    let deep = format!("{}1{}", "[".repeat(200), "]".repeat(200));
    assert_eq!(json(&deep), Err(mistaken));
}

#[test]
fn a_host_policy_has_none_of_it_both_keys_or_neither() {
    let read = |value: serde_json::Value| -> Option<Object<RawHostResponse>> {
        Some(serde_json::from_value(value).unwrap())
    };
    let host = |value| host(read(value), &UPSTREAM).map_err(|(e, key)| (e.0, key));
    assert_eq!(super::host(None, &UPSTREAM), Ok(HostResponse::Inherited));
    assert_eq!(host(json!({})), Ok(HostResponse::Off));
    let own = host(json!({"content_type": "text/plain", "body": "x"}));
    assert!(matches!(own, Ok(HostResponse::Own(_))));
    // One key alone is neither of the two forms.
    for value in [json!({"content_type": "text/plain"}), json!({"body": "x"})] {
        assert_eq!(host(value), Err((UPSTREAM.neither, None)));
    }
    // The key of a refusal in the body is the key of the object that is in the policy.
    assert_eq!(
        host(json!({"content_type": "text/css", "body": "x"})),
        Err((UPSTREAM.content_type, Some("content_type")))
    );
    assert_eq!(
        host(json!({"content_type": "text/plain", "body": ""})),
        Err((UPSTREAM.size, Some("body")))
    );
}
