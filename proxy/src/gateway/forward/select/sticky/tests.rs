use std::time::Duration;

use http::HeaderName;

use super::*;

const NOW: u64 = 1_000_000;
const NAME: &str = "tky_lb_app";

fn config() -> Config {
    Config {
        cookie: NAME.to_owned(),
        ttl: Duration::from_secs(3600),
        path: "/".to_owned(),
        domain: None,
        same_site: SameSite::Lax,
        http_only: true,
    }
}

fn servers(addresses: &[&str]) -> Vec<ServerConfig> {
    addresses
        .iter()
        .map(|address| ServerConfig {
            address: address.parse().unwrap(),
            weight: 1,
            max_fails: 1,
            fail_timeout: Duration::from_secs(10),
            backup: false,
        })
        .collect()
}

fn made(group: &str, config: &Config, secret: &Secret) -> Sticky {
    let servers = servers(&["127.0.0.1:9000", "127.0.0.1:9001", "127.0.0.1:9002"]);
    Sticky::new(config, group, &servers, secret)
}

fn sticky() -> Sticky {
    made("app", &config(), &Secret::fixed())
}

/// The fields of a request that has this `Cookie` line.
fn asking(line: &str) -> HeaderMap {
    let mut fields = HeaderMap::new();
    fields.append(
        HeaderName::from_static("cookie"),
        HeaderValue::from_str(line).unwrap(),
    );
    fields
}

/// What `read` makes of the cookie `value`.
fn read(sticky: &Sticky, value: &str) -> Option<Pinned> {
    sticky.read(&asking(&format!("{NAME}={value}")), NOW)
}

fn lines(fields: &HeaderMap) -> Vec<&str> {
    fields
        .get_all(SET_COOKIE)
        .iter()
        .map(|line| line.to_str().unwrap())
        .collect()
}

/// The `Cookie` line that answers `Set-Cookie` of `fields`.
fn back(fields: &HeaderMap) -> String {
    let all = lines(fields);
    assert_eq!(all.len(), 1, "{all:?}");
    all[0].split(';').next().unwrap().to_owned()
}

/// The `Set-Cookie` fields that `stick` leaves on the answer of the server at `index`, which has `upstream`.
fn stuck(
    sticky: &Sticky,
    upstream: &[&str],
    index: usize,
    pinned: Option<&Pinned>,
    https: bool,
) -> HeaderMap {
    let mut fields = HeaderMap::new();
    for line in upstream {
        fields.append(SET_COOKIE, HeaderValue::from_str(line).unwrap());
    }
    sticky.stick(&mut fields, index, pinned, https, NOW);
    fields
}

#[test]
fn a_cookie_names_a_server_by_an_identity_that_tells_nothing_of_where_it_is() {
    let sticky = sticky();
    let value = sticky.value(1, NOW + 60).unwrap();
    let parts: Vec<&str> = value.split('.').collect();
    // 16 bytes and 32 bytes in base64url without padding.
    assert_eq!(
        (parts[0], parts[1].len(), parts[2], parts[3].len()),
        ("v1", 22, "1000060", 43)
    );
    assert_eq!(parts.len(), 4);
    assert!(!value.contains("127") && !value.contains("9001"), "{value}");
    assert_eq!(
        read(&sticky, &value),
        Some(Pinned {
            index: 1,
            expires: NOW + 60
        })
    );
    // The servers are told apart, a server of another group has another identity, and so has another key.
    let others = [
        sticky.value(0, NOW + 60).unwrap(),
        made("other", &config(), &Secret::fixed())
            .value(1, NOW + 60)
            .unwrap(),
        made("app", &config(), &Secret::other())
            .value(1, NOW + 60)
            .unwrap(),
    ];
    for other in &others {
        assert_ne!(other.split('.').nth(1), parts.get(1).copied(), "{other}");
    }
    // The identity is the same when the servers come in another order, or an address is written as IPv6.
    let mut reordered = servers(&[
        "[::ffff:127.0.0.1]:9001",
        "127.0.0.1:9002",
        "127.0.0.1:9000",
    ]);
    let again = Sticky::new(&config(), "app", &reordered, &Secret::fixed());
    assert_eq!(again.identities[0], sticky.identities[1]);
    assert_eq!(again.identities[2], sticky.identities[0]);
    reordered.reverse();
    let reversed = Sticky::new(&config(), "app", &reordered, &Secret::fixed());
    assert_eq!(reversed.identities[0], sticky.identities[0]);
    // The same address twice is told from itself.
    let twice = servers(&["127.0.0.1:9000", "127.0.0.1:9000"]);
    let twice = Sticky::new(&config(), "app", &twice, &Secret::fixed());
    assert_ne!(twice.identities[0], twice.identities[1]);
}

#[test]
fn a_cookie_that_was_changed_is_no_cookie_and_neither_is_one_of_another_group_name_key_or_version()
{
    let sticky = sticky();
    let value = sticky.value(2, NOW + 60).unwrap();
    assert!(read(&sticky, &value).is_some());
    let (head, signature) = value.rsplit_once('.').unwrap();
    let flipped = |text: &str, at: usize| {
        let mut bytes = text.as_bytes().to_vec();
        bytes[at] = if bytes[at] == b'A' { b'B' } else { b'A' };
        String::from_utf8(bytes).unwrap()
    };
    let parts: Vec<&str> = value.split('.').collect();
    let changed = [
        // The signature, the identity (of another server, signed or not) and the expiry.
        format!("{head}.{}", flipped(signature, 0)),
        format!("{head}.{}", flipped(signature, 42)),
        value.replace(parts[1], &sticky.identities[0]),
        format!("{}.{}.{}.{}", parts[0], parts[1], NOW + 3600, parts[3]),
        // Another version, a part more or less, an empty part.
        value.replacen("v1", "v2", 1),
        format!("{value}.x"),
        format!("{}.{}.{}", parts[0], parts[1], parts[2]),
        format!("{}..{}.{}", parts[0], parts[2], parts[3]),
        String::new(),
    ];
    for cookie in &changed {
        assert_eq!(read(&sticky, cookie), None, "{cookie}");
    }
    // A cookie that another group, another cookie name or another start of the proxy made is not read.
    let other_group = made("other", &config(), &Secret::fixed());
    let other_name = made(
        "app",
        &Config {
            cookie: "sid".to_owned(),
            ..config()
        },
        &Secret::fixed(),
    );
    let other_key = made("app", &config(), &Secret::other());
    assert_eq!(
        read(&sticky, &other_group.value(2, NOW + 60).unwrap()),
        None
    );
    assert_eq!(read(&sticky, &other_name.value(2, NOW + 60).unwrap()), None);
    assert_eq!(read(&sticky, &other_key.value(2, NOW + 60).unwrap()), None);
    // A cookie of this group that names a server the group does not have (it has fewer servers now).
    let fewer = Sticky::new(
        &config(),
        "app",
        &servers(&["127.0.0.1:9000"]),
        &Secret::fixed(),
    );
    assert_eq!(read(&fewer, &value), None);
}

#[test]
fn a_cookie_is_good_until_its_expiry_and_not_at_it_and_the_first_cookie_of_the_name_counts() {
    let sticky = sticky();
    let at = |expires: u64, now: u64| {
        let value = sticky.value(0, expires).unwrap();
        sticky.read(&asking(&format!("{NAME}={value}")), now)
    };
    assert!(at(NOW + 1, NOW).is_some());
    assert_eq!(at(NOW, NOW), None);
    assert_eq!(at(NOW - 1, NOW), None);
    // The cookie of the request is found among the others, with the blanks around it; the first one of the name is
    // the one that counts, even when a later one would fit.
    let good = sticky.value(1, NOW + 60).unwrap();
    let line = format!("a=1; {NAME}={good} ; b=2");
    assert_eq!(sticky.read(&asking(&line), NOW).map(|p| p.index), Some(1));
    let line = format!("{NAME}=junk; {NAME}={good}");
    assert_eq!(sticky.read(&asking(&line), NOW), None);
    // A cookie of another name, and no cookie at all.
    assert_eq!(sticky.read(&asking(&format!("x{NAME}={good}")), NOW), None);
    assert_eq!(sticky.read(&HeaderMap::new(), NOW), None);
}

#[test]
fn the_server_a_cookie_names_is_chosen_only_if_it_may_be_and_is_in_the_tier_that_is_chosen_among() {
    let mut config = servers(&["127.0.0.1:9000", "127.0.0.1:9001", "127.0.0.1:9002"]);
    config[2].backup = true;
    let turn = Turn::new(&config);
    let pinned = |index| Pinned {
        index,
        expires: NOW,
    };
    assert_eq!(pinned(1).pick(&turn, |_| true), Some(1));
    assert_eq!(pinned(1).pick(&turn, |index| index != 1), None);
    // A `backup` server that the cookie names is not used while a server that is not `backup` may be; it is when none
    // is, and then no other server is in the tier.
    assert_eq!(pinned(2).pick(&turn, |_| true), None);
    assert_eq!(pinned(2).pick(&turn, |index| index == 2), Some(2));
    assert_eq!(pinned(0).pick(&turn, |index| index == 2), None);
    // A server that is not in the group.
    assert_eq!(pinned(3).pick(&turn, |_| true), None);
}

#[test]
fn an_answer_gets_a_cookie_only_when_the_cookie_of_the_request_is_no_use_as_it_is() {
    let sticky = sticky();
    let ttl = 3600;
    let pinned = |index: usize, expires: u64| Pinned { index, expires };
    let sets = |index: usize, pinned: Option<Pinned>| {
        !lines(&stuck(&sticky, &[], index, pinned.as_ref(), false)).is_empty()
    };
    // No cookie that fits, or one that names another server.
    assert!(sets(0, None));
    assert!(sets(1, Some(pinned(0, NOW + ttl))));
    // The same server: set again once less than half of the time is left, and not before.
    assert!(!sets(0, Some(pinned(0, NOW + ttl))));
    assert!(!sets(0, Some(pinned(0, NOW + ttl / 2))));
    assert!(sets(0, Some(pinned(0, NOW + ttl / 2 - 1))));
    assert!(sets(0, Some(pinned(0, NOW))));
    // A cookie that ends later than one made now would (the time was made shorter) is set again, one that ends then
    // is not.
    assert!(sets(0, Some(pinned(0, NOW + ttl + 1))));
    // What is set names the server that answered, and fits for the time that is left.
    let fields = stuck(&sticky, &[], 2, None, false);
    let got = sticky
        .read(&asking(&back(&fields)), NOW)
        .expect("the cookie that was set is one that fits");
    assert_eq!((got.index, got.expires), (2, NOW + ttl));
}

#[test]
fn the_cookie_has_the_attributes_of_the_group_and_secure_only_when_the_listener_ended_tls() {
    let sticky = sticky();
    let plain = stuck(&sticky, &[], 0, None, false);
    let value = sticky.value(0, NOW + 3600).unwrap();
    assert_eq!(
        lines(&plain),
        [format!(
            "{NAME}={value}; Path=/; Max-Age=3600; HttpOnly; SameSite=Lax"
        )]
    );
    let all = Config {
        path: "/shop".to_owned(),
        domain: Some("app.test".to_owned()),
        same_site: SameSite::Strict,
        http_only: false,
        ttl: Duration::from_secs(60),
        ..config()
    };
    let all = made("app", &all, &Secret::fixed());
    let value = all.value(0, NOW + 60).unwrap();
    assert_eq!(
        lines(&stuck(&all, &[], 0, None, true)),
        [format!(
            "{NAME}={value}; Path=/shop; Max-Age=60; SameSite=Strict; Domain=app.test; Secure"
        )]
    );
    // `SameSite=None` is kept by a browser only with `Secure`, so a plain listener has none set; TLS does.
    let none = made(
        "app",
        &Config {
            same_site: SameSite::None,
            ..config()
        },
        &Secret::fixed(),
    );
    assert!(lines(&stuck(&none, &[], 0, None, false)).is_empty());
    let secure = stuck(&none, &[], 0, None, true);
    assert!(
        lines(&secure)[0].ends_with("SameSite=None; Secure"),
        "{:?}",
        lines(&secure)
    );
}

#[test]
fn every_set_cookie_of_the_upstream_with_the_name_of_the_cookie_is_taken_out_and_the_others_stay_in_order()
 {
    let sticky = sticky();
    let upstream = [
        "a=1; Path=/",
        "tky_lb_app=evil; Path=/",
        " tky_lb_app =evil2",
        "tky_lb_app=",
        "b=2",
        // Another name: the case counts, a longer name is another cookie, and a name in a value is no name.
        "TKY_LB_APP=kept",
        "tky_lb_app_x=kept",
        "c=tky_lb_app=1",
        "tky_lb_app",
        "d=4; tky_lb_app=5",
    ];
    let kept = [
        "a=1; Path=/",
        "b=2",
        "TKY_LB_APP=kept",
        "tky_lb_app_x=kept",
        "c=tky_lb_app=1",
        "tky_lb_app",
        "d=4; tky_lb_app=5",
    ];
    // The cookie that came with the request is good, so none is set, and still the upstream's are gone.
    let good = Pinned {
        index: 0,
        expires: NOW + 3600,
    };
    let fields = stuck(&sticky, &upstream, 0, Some(&good), false);
    assert_eq!(lines(&fields), kept);
    // One is set after them, and the group has exactly one of its cookie.
    let fields = stuck(&sticky, &upstream, 1, Some(&good), false);
    let all = lines(&fields);
    assert_eq!(all[..kept.len()], kept);
    assert_eq!(all.len(), kept.len() + 1);
    assert!(all[kept.len()].starts_with("tky_lb_app=v1."), "{all:?}");
    // Nothing is set on a plain listener with `SameSite=None`, and the upstream's are gone all the same.
    let none = made(
        "app",
        &Config {
            same_site: SameSite::None,
            ..config()
        },
        &Secret::fixed(),
    );
    assert_eq!(lines(&stuck(&none, &upstream, 0, None, false)), kept);
    // An answer with no `Set-Cookie` of the name is left as it is.
    assert_eq!(
        lines(&stuck(&sticky, &["a=1"], 0, Some(&good), false)),
        ["a=1"]
    );
}

#[test]
fn the_key_does_not_show_in_debug() {
    assert_eq!(format!("{:?}", Secret::fixed()), "Secret(..)");
    assert_eq!(format!("{:?}", Secret::random().unwrap()), "Secret(..)");
}
