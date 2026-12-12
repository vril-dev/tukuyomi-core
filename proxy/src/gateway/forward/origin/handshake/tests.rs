use super::*;

#[test]
fn a_key_is_16_random_bytes_in_base64_and_a_new_key_is_another() {
    let (first, second) = (Key::new().unwrap(), Key::new().unwrap());
    for key in [&first, &second] {
        let text = key.value().to_str().unwrap().to_owned();
        assert_eq!(text.len(), 24);
        assert_eq!(base64::decode(&text).map(|bytes| bytes.len()), Some(16));
    }
    assert_ne!(first.value(), second.value());
}

#[test]
fn the_accept_of_a_key_is_the_one_of_rfc_6455_and_an_answer_with_no_other_is_not_one() {
    // The example of RFC 6455, 1.3.
    let key = Key::of("dGhlIHNhbXBsZSBub25jZQ==");
    assert!(key.accepts(Some(&HeaderValue::from_static(
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    ))));
    assert!(!key.accepts(None));
    for wrong in [
        "S3pPLMBiTxaQ9kYGzzhZRbK+xOo=",
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo",
        "dGhlIHNhbXBsZSBub25jZQ==",
        "",
    ] {
        assert!(
            !key.accepts(Some(&HeaderValue::from_static(wrong))),
            "{wrong}"
        );
    }
}
