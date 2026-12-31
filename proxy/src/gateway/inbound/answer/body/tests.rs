use super::*;

const ID: &str = "9f3a51c0e2b47d18-2a";

fn config(content_type: ContentType, text: &'static str) -> ResponseConfig {
    ResponseConfig {
        content_type,
        body: Bytes::from_static(text.as_bytes()),
        id_at: text.find("::REQUEST_ID::"),
    }
}

fn body_of(response: Response<Out>) -> Option<Bytes> {
    match response.into_body() {
        Out::Bytes(body) => body,
        Out::Empty => None,
        Out::Origin(_) | Out::Held(_) => panic!("the body of an upstream"),
    }
}

fn field<'a>(response: &'a Response<Out>, name: &str) -> Vec<&'a str> {
    response
        .headers()
        .get_all(name)
        .iter()
        .map(|value| value.to_str().unwrap())
        .collect()
}

#[test]
fn the_body_has_the_id_of_the_request_in_its_place_and_the_fields_that_keep_it_what_it_is() {
    let html = config(ContentType::Html, "<p>No. ::REQUEST_ID::</p>");
    let response = with_body(&html, 403, ID, false).unwrap();
    assert_eq!(response.status(), 403);
    assert_eq!(
        field(&response, "content-type"),
        ["text/html; charset=utf-8"]
    );
    assert_eq!(field(&response, "x-content-type-options"), ["nosniff"]);
    assert_eq!(field(&response, "cache-control"), ["no-store"]);
    assert_eq!(field(&response, "pragma"), ["no-cache"]);
    assert_eq!(
        field(&response, "content-security-policy"),
        [
            "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        ]
    );
    let text = format!("<p>No. {ID}</p>");
    assert_eq!(field(&response, "content-length"), [text.len().to_string()]);
    assert_eq!(body_of(response).unwrap(), text.as_bytes());
    // Only HTML has the policy; JSON has its own type with no charset.
    let json = config(ContentType::Json, r#"{"id":"::REQUEST_ID::"}"#);
    let response = with_body(&json, 502, ID, false).unwrap();
    assert_eq!(response.status(), 502);
    assert_eq!(field(&response, "content-type"), ["application/json"]);
    assert!(field(&response, "content-security-policy").is_empty());
    assert_eq!(
        body_of(response).unwrap(),
        format!(r#"{{"id":"{ID}"}}"#).as_bytes()
    );
}

#[test]
fn a_head_has_the_fields_and_the_length_of_the_body_and_no_body() {
    let plain = config(ContentType::Plain, "No. ::REQUEST_ID::");
    let response = with_body(&plain, 403, ID, true).unwrap();
    assert_eq!(
        field(&response, "content-length"),
        [format!("No. {ID}").len().to_string()]
    );
    assert_eq!(
        field(&response, "content-type"),
        ["text/plain; charset=utf-8"]
    );
    assert_eq!(field(&response, "cache-control"), ["no-store"]);
    assert_eq!(body_of(response), None);
}

#[test]
fn a_body_without_a_place_for_the_id_is_the_bytes_of_the_configuration_and_a_body_that_would_be_too_long_is_none()
 {
    let plain = config(ContentType::Plain, "Not allowed.");
    let body = body_of(with_body(&plain, 403, ID, false).unwrap()).unwrap();
    assert_eq!(body.as_ptr(), plain.body.as_ptr());
    // The configuration holds the body to 4096 bytes with the longest id; an id that is longer is not put in.
    let text: &'static str =
        Box::leak(format!("{}::REQUEST_ID::", "x".repeat(4063)).into_boxed_str());
    let near = config(ContentType::Plain, text);
    assert_eq!(near.body.len(), 4077);
    let longest = "0123456789abcdef-0123456789abcdef";
    assert_eq!(longest.len(), 33);
    assert_eq!(
        body_of(with_body(&near, 403, longest, false).unwrap())
            .unwrap()
            .len(),
        4096
    );
    assert!(with_body(&near, 403, &format!("{longest}0"), false).is_none());
    // The number is held to 33 bytes whatever the body is: a short body has room for a longer one, and gets none.
    let short = config(ContentType::Plain, "::REQUEST_ID::");
    assert!(with_body(&short, 403, longest, false).is_some());
    assert!(with_body(&short, 403, &format!("{longest}0"), false).is_none());
    assert!(with_body(&short, 403, &format!("{longest}0"), true).is_none());
    // A status that is no status has no response.
    assert!(with_body(&plain, 1000, ID, false).is_none());
}
