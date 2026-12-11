use super::*;

/// The `listeners` array with one TLS listener, with `http2` as its `http2` key if that is given.
fn json(http2: Option<&str>) -> String {
    let http2 = http2.map_or_else(String::new, |value| format!(r#","http2":{value}"#));
    format!(
        r#"[{{"address":"127.0.0.1:443","tls":{{"min_version":"1.2","certificates":[{{"cert_file":"/c.pem","key_file":"/k.pem","hosts":["a.example"]}}]{http2}}}}}]"#
    )
}

fn checked(text: &str) -> Result<Vec<ListenerConfig>, ConfigError> {
    check(serde_json::from_str(text).map_err(|_| ConfigError("not accepted by serde"))?)
}

/// The `http2` object with these values.
fn object(streams: u64, stream: u64, connection: u64, list: u64, buffer: u64) -> String {
    format!(
        r#"{{"max_streams":{streams},"stream_window":{stream},"connection_window":{connection},"max_header_list":{list},"send_buffer":{buffer}}}"#
    )
}

fn http2_of(listeners: &[ListenerConfig]) -> Option<Http2Config> {
    match &listeners[0].kind {
        ListenerKind::Tls(tls) => tls.http2,
        _ => panic!("not a TLS listener"),
    }
}

#[test]
fn http2_is_off_without_the_key_and_its_values_are_taken_as_they_are() {
    assert_eq!(http2_of(&checked(&json(None)).unwrap()), None);
    let on = checked(&json(Some(&object(128, 65535, 262_144, 32768, 16384)))).unwrap();
    assert_eq!(
        http2_of(&on),
        Some(Http2Config {
            max_streams: 128,
            stream_window: 65535,
            connection_window: 262_144,
            max_header_list: 32768,
            send_buffer: 16384,
        })
    );
}

#[test]
fn every_value_of_http2_has_its_bounds_and_the_first_value_past_each_is_refused() {
    // The values of a good object, with one changed to the value under test; (index of the value, value, accepted).
    let good = [128, 65535, 262_144, 32768, 16384];
    let cases = [
        (0, 1, true),
        (0, 0, false),
        (0, 256, true),
        (0, 257, false),
        (1, 65535, true),
        (1, 65534, false),
        (1, 1 << 20, true),
        (1, (1 << 20) + 1, false),
        (2, 65535, true),
        (2, 65534, false),
        (2, 4 << 20, true),
        (2, (4 << 20) + 1, false),
        (3, 1024, true),
        (3, 1023, false),
        (4, 1024, true),
        (4, 1023, false),
    ];
    for (at, value, accepted) in cases {
        let mut values = good;
        values[at] = value;
        let text = json(Some(&object(
            values[0], values[1], values[2], values[3], values[4],
        )));
        assert_eq!(checked(&text).is_ok(), accepted, "value {at} = {value}");
    }
    // The send buffer has 1 MiB for itself, which a single stream can hold; one byte more is past it.
    for (buffer, accepted) in [(1 << 20, true), ((1 << 20) + 1, false)] {
        let text = json(Some(&object(1, 65535, 65535, 32768, buffer)));
        assert_eq!(checked(&text).is_ok(), accepted, "send_buffer {buffer}");
    }
}

#[test]
fn what_a_connection_can_hold_is_at_most_16_mib() {
    // `connection_window + max_streams * (send_buffer + 32 KiB)`: 256 streams, the least window, and the buffer
    // that comes to the limit, and the first buffer past it.
    for (buffer, accepted) in [(32512, true), (32513, false)] {
        let text = json(Some(&object(256, 65535, 65535, 32768, buffer)));
        assert_eq!(checked(&text).is_ok(), accepted, "send_buffer {buffer}");
    }
    // The recommended values come to about 6 MiB, and a window of 4 MiB with them is still under the limit.
    assert!(checked(&json(Some(&object(128, 65535, 4 << 20, 32768, 16384)))).is_ok());
}

#[test]
fn what_a_connection_can_hold_with_the_fields_and_a_chunk_of_each_stream_is_at_most_16_mib() {
    // `connection_window + max_streams * (send_buffer + 32 KiB + max_header_list + chunk)`: the recommended values with
    // a 16 KiB chunk come to about 12 MiB; 256 small streams with the chunk that comes to the limit, and one byte more.
    let recommended = checked(&json(Some(&object(128, 65535, 262_144, 32768, 16384)))).unwrap();
    assert!(holds_fit(&recommended, 16384).is_ok());
    let small = checked(&json(Some(&object(256, 65535, 65535, 1024, 1024)))).unwrap();
    assert!(holds_fit(&small, 30464).is_ok());
    assert!(holds_fit(&small, 30465).is_err());
    // A listener without http2 holds none of it.
    assert!(holds_fit(&checked(&json(None)).unwrap(), 1 << 20).is_ok());
}

#[test]
fn a_header_list_is_at_most_four_times_the_head_size_of_the_proxy() {
    let at = checked(&json(Some(&object(128, 65535, 262_144, 32768, 16384)))).unwrap();
    assert!(header_lists_fit(&at, 8192).is_ok());
    assert!(header_lists_fit(&at, 8191).is_err());
    // A listener without http2, and one that is not TLS, have none.
    assert!(header_lists_fit(&checked(&json(None)).unwrap(), 1024).is_ok());
    assert!(header_lists_fit(&[], 1024).is_ok());
}

#[test]
fn http2_is_an_object_with_all_its_keys_and_nothing_else() {
    for text in [
        // null is not "left out".
        json(Some("null")),
        // A key is missing, one is not known, the value is not an object, or a number is not whole.
        json(Some(
            r#"{"max_streams":128,"stream_window":65535,"connection_window":262144,"max_header_list":32768}"#,
        )),
        json(Some(
            r#"{"max_streams":128,"stream_window":65535,"connection_window":262144,"max_header_list":32768,"send_buffer":16384,"adaptive":true}"#,
        )),
        json(Some("[128,65535,262144,32768,16384]")),
        json(Some(
            r#"{"max_streams":128.5,"stream_window":65535,"connection_window":262144,"max_header_list":32768,"send_buffer":16384}"#,
        )),
    ] {
        assert!(checked(&text).is_err(), "{text}");
    }
}

/// The `listeners` array with one plain listener whose `proxy_protocol` is `object`.
fn proxied(object: &str) -> String {
    format!(r#"[{{"address":"127.0.0.1:443","proxy_protocol":{object}}}]"#)
}

/// The `proxy_protocol` object that trusts these entries, which are written as they are in the array.
fn trusting(entries: &str) -> String {
    format!(r#"{{"trusted_cidrs":[{entries}]}}"#)
}

/// `count` networks, each of one address.
fn hosts(count: usize) -> String {
    (0..count)
        .map(|at| format!(r#""10.0.{}.{}/32""#, at / 256, at % 256))
        .collect::<Vec<_>>()
        .join(",")
}

#[test]
fn proxy_protocol_trusts_one_to_256_networks_and_none_of_them_is_every_address() {
    let trusted = |listeners: Vec<ListenerConfig>| listeners[0].proxy_protocol.clone().unwrap();
    assert_eq!(
        trusted(checked(&proxied(&trusting(r#""10.0.0.0/8","2001:db8::/32""#))).unwrap())
            .trusted_cidrs,
        [
            Cidr::parse("10.0.0.0/8").unwrap(),
            Cidr::parse("2001:db8::/32").unwrap()
        ]
    );
    for count in [1, 256] {
        let listeners = checked(&proxied(&trusting(&hosts(count)))).unwrap();
        assert_eq!(trusted(listeners).trusted_cidrs.len(), count);
    }
    let refused = [
        (
            trusting(""),
            "a listener proxy_protocol trusted_cidrs is empty",
        ),
        (
            trusting(&hosts(257)),
            "a listener proxy_protocol trusted_cidrs has more than 256 entries",
        ),
        // Not an address and a prefix, a bit below the prefix, an IPv4-mapped network.
        (
            trusting(r#""nonsense""#),
            "a listener proxy_protocol trusted_cidrs has an entry that is not a network",
        ),
        (
            trusting(r#""10.0.0.1/8""#),
            "a listener proxy_protocol trusted_cidrs has an entry that is not a network",
        ),
        (
            trusting(r#""::ffff:10.0.0.0/104""#),
            "a listener proxy_protocol trusted_cidrs has an entry that is not a network",
        ),
        // Every address of a family, wherever it is in the list.
        (
            trusting(r#""0.0.0.0/0""#),
            "a listener proxy_protocol trusted_cidrs has a /0 network",
        ),
        (
            trusting(r#""10.0.0.0/8","::/0""#),
            "a listener proxy_protocol trusted_cidrs has a /0 network",
        ),
    ];
    for (object, sentence) in refused {
        assert_eq!(
            checked(&proxied(&object)).unwrap_err().0,
            sentence,
            "{object}"
        );
    }
    // The refusal guards against a typing mistake: two networks that make up every address are not refused.
    assert!(checked(&proxied(&trusting(r#""0.0.0.0/1","128.0.0.0/1""#))).is_ok());
}

#[test]
fn proxy_protocol_goes_with_every_kind_of_listener_and_is_an_object_with_its_one_key() {
    let tls = r#""tls":{"min_version":"1.2","certificates":[{"cert_file":"/c.pem","key_file":"/k.pem","hosts":["a.example"]}]}"#;
    let object = trusting(r#""10.0.0.0/8""#);
    let listeners = checked(&format!(
        r#"[{{"address":"127.0.0.1:443",{tls},"proxy_protocol":{object}}},{{"address":"127.0.0.1:80","redirect":{{"https_port":443}},"proxy_protocol":{object}}},{{"address":"127.0.0.1:8080"}}]"#
    ))
    .unwrap();
    // Each of the two kinds that have it keeps its kind, and a listener that leaves it out has none.
    assert!(
        matches!(listeners[0].kind, ListenerKind::Tls(_)) && listeners[0].proxy_protocol.is_some()
    );
    assert!(
        matches!(
            listeners[1].kind,
            ListenerKind::Redirect { https_port: 443 }
        ) && listeners[1].proxy_protocol.is_some()
    );
    assert_eq!(listeners[2].proxy_protocol, None);
    assert!(
        checked(&proxied(&object)).unwrap()[0]
            .proxy_protocol
            .is_some()
    );
    for object in [
        // null is not "left out".
        "null".to_string(),
        "{}".to_string(),
        r#"{"trusted_cidrs":null}"#.to_string(),
        r#"{"trusted_cidrs":"10.0.0.0/8"}"#.to_string(),
        r#"["10.0.0.0/8"]"#.to_string(),
        r#"{"trusted_cidrs":["10.0.0.0/8"],"enabled":true}"#.to_string(),
    ] {
        assert!(checked(&proxied(&object)).is_err(), "{object}");
    }
}

/// The `listeners` array with one TLS listener that has this `http3` object (and, if `proxy_protocol` is given, that
/// key as well).
fn json3(http3: &str, proxy_protocol: Option<&str>) -> String {
    let proxy_protocol =
        proxy_protocol.map_or_else(String::new, |value| format!(r#","proxy_protocol":{value}"#));
    format!(
        r#"[{{"address":"127.0.0.1:443","tls":{{"min_version":"1.3","certificates":[{{"cert_file":"/c.pem","key_file":"/k.pem","hosts":["a.example"]}}],"http3":{http3}}}{proxy_protocol}}}]"#
    )
}

/// The `http3` object with these values: the five of `http2`, the idle time in milliseconds, the handshakes that
/// senders that are not verified may have, and the age of the `Alt-Svc` field in milliseconds.
fn object3(values: [u64; 5], idle_ms: u64, unvalidated: u64, alt_svc_ms: u64) -> String {
    let [streams, stream, connection, list, buffer] = values;
    format!(
        r#"{{"max_streams":{streams},"stream_window":{stream},"connection_window":{connection},"max_header_list":{list},"send_buffer":{buffer},"idle_timeout_ms":{idle_ms},"max_unvalidated_handshakes":{unvalidated},"alt_svc_max_age_ms":{alt_svc_ms}}}"#
    )
}

const GOOD3: [u64; 5] = [128, 65535, 262_144, 32768, 16384];
/// One day.
const ALT_SVC_MS: u64 = 86_400_000;

fn http3_of(listeners: &[ListenerConfig]) -> Option<Http3Config> {
    match &listeners[0].kind {
        ListenerKind::Tls(tls) => tls.http3,
        _ => panic!("not a TLS listener"),
    }
}

#[test]
fn http3_takes_its_values_as_they_are_and_the_first_value_past_a_bound_is_refused() {
    let on = checked(&json3(&object3(GOOD3, 30_000, 100, ALT_SVC_MS), None)).unwrap();
    assert_eq!(
        http3_of(&on),
        Some(Http3Config {
            max_streams: 128,
            stream_window: 65535,
            connection_window: 262_144,
            max_header_list: 32768,
            send_buffer: 16384,
            idle_timeout_ms: 30_000,
            max_unvalidated_handshakes: 100,
            alt_svc_max_age_ms: 86_400_000,
        })
    );
    // The idle time is 1 ms to 3600 s, and the handshakes of senders that are not verified are 0 to 65535 (0 sends
    // every new client a Retry).
    for (idle_ms, unvalidated, accepted) in [
        (1, 0, true),
        (3_600_000, 65535, true),
        (0, 0, false),
        (3_600_001, 0, false),
        (1, 65536, false),
    ] {
        let text = json3(&object3(GOOD3, idle_ms, unvalidated, ALT_SVC_MS), None);
        assert_eq!(
            checked(&text).is_ok(),
            accepted,
            "idle {idle_ms}, unvalidated {unvalidated}"
        );
    }
    // The age of `Alt-Svc` is whole seconds from 1 s to 30 days: 0, less than a second and a part of a second are
    // refused, and so is the first second past 30 days.
    for (alt_svc_ms, accepted) in [
        (1000, true),
        (2_592_000_000, true),
        (0, false),
        (999, false),
        (1500, false),
        (2_592_001_000, false),
    ] {
        let text = json3(&object3(GOOD3, 1000, 0, alt_svc_ms), None);
        let config = checked(&text);
        assert_eq!(config.is_ok(), accepted, "alt_svc_max_age_ms {alt_svc_ms}");
        if let Ok(config) = config {
            assert_eq!(
                http3_of(&config).map(|http3| u64::from(http3.alt_svc_max_age_ms)),
                Some(alt_svc_ms)
            );
        }
    }
    // A key is missing: the keys are all required. The first lacks only `max_unvalidated_handshakes`, the second only
    // `alt_svc_max_age_ms`.
    let missing = r#"{"max_streams":128,"stream_window":65535,"connection_window":262144,"max_header_list":32768,"send_buffer":16384,"idle_timeout_ms":1000,"alt_svc_max_age_ms":60000}"#;
    assert!(checked(&json3(missing, None)).is_err());
    let no_age = r#"{"max_streams":128,"stream_window":65535,"connection_window":262144,"max_header_list":32768,"send_buffer":16384,"idle_timeout_ms":1000,"max_unvalidated_handshakes":0}"#;
    assert!(checked(&json3(no_age, None)).is_err());
}

#[test]
fn what_a_connection_of_http3_can_hold_is_at_most_16_mib_as_for_http2() {
    // 256 streams, the least window, and the send buffer that comes to the limit, and the first one past it.
    for (buffer, accepted) in [(32512, true), (32513, false)] {
        let values = [256, 65535, 65535, 32768, buffer];
        let text = json3(&object3(values, 1000, 0, ALT_SVC_MS), None);
        assert_eq!(checked(&text).is_ok(), accepted, "send_buffer {buffer}");
    }
    // The fields and a chunk of each stream count as well, and so does the size of the head of the proxy.
    let small = checked(&json3(
        &object3([256, 65535, 65535, 1024, 1024], 1000, 0, ALT_SVC_MS),
        None,
    ))
    .unwrap();
    assert!(holds_fit(&small, 30464).is_ok());
    assert_eq!(
        holds_fit(&small, 30465),
        Err(ConfigError(
            "http3 streams with their fields and a response chunk can hold more than 16 MiB"
        ))
    );
    let at = checked(&json3(&object3(GOOD3, 1000, 0, ALT_SVC_MS), None)).unwrap();
    assert!(header_lists_fit(&at, 8192).is_ok());
    assert_eq!(
        header_lists_fit(&at, 8191),
        Err(ConfigError(
            "http3 max_header_list is above four times max_head_bytes"
        ))
    );
}

#[test]
fn the_handshakes_that_senders_not_verified_may_have_add_up_to_less_than_max_conns() {
    let one = checked(&json3(&object3(GOOD3, 1000, 99, ALT_SVC_MS), None)).unwrap();
    assert!(unvalidated_fit(&one, 100).is_ok());
    assert_eq!(
        unvalidated_fit(&one, 99),
        Err(ConfigError(
            "http3 max_unvalidated_handshakes of the listeners add up to max_conns or more"
        ))
    );
    // The listeners are added up, and a listener without http3 adds nothing.
    let two: Vec<ListenerConfig> = one
        .iter()
        .cloned()
        .chain(one.iter().cloned().map(|mut other| {
            other.address = "127.0.0.1:8443".parse().unwrap();
            other
        }))
        .collect();
    assert!(unvalidated_fit(&two, 198).is_err());
    assert!(unvalidated_fit(&two, 199).is_ok());
    assert!(unvalidated_fit(&checked(&json(None)).unwrap(), 1).is_ok());
}

#[test]
fn a_listener_with_proxy_protocol_has_no_http3() {
    let proxy = Some(r#"{"trusted_cidrs":["10.0.0.0/8"]}"#);
    assert_eq!(
        checked(&json3(&object3(GOOD3, 1000, 0, ALT_SVC_MS), proxy)),
        Err(ConfigError("a listener with proxy_protocol has tls http3"))
    );
}
