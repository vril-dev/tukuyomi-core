use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::*;
use crate::config;
use crate::log::counters::Counters;
use crate::policy::reputation::Reputation;
use crate::policy::reputation::tests::reputation_of;
use crate::policy::{Refusal, check};

const NONE: Country = Country::Unknown;

/// `value` read in the form of `T`; none for `null`, a key that is left out.
fn read<T: DeserializeOwned>(value: &Value) -> Option<T> {
    (!value.is_null())
        .then(|| serde_json::from_value(value.clone()).expect("the form of the object"))
}

/// The policy of a configuration with the `access`, the `rate_limit`, the `host_policies`, the
/// `expose_waf_debug_headers`, the `block_response` and the `upstream_error_response` of `policy`, checked as those of
/// a version are, whose tables follow those of `earlier`.
fn scopes(policy: Value, earlier: Option<&Scopes>) -> Scopes {
    let config = config::routed(
        read(&policy["access"]),
        read(&policy["rate_limit"]),
        read(&policy["host_policies"]),
        read(&policy["expose_waf_debug_headers"]),
        read(&policy["block_response"]),
        read(&policy["upstream_error_response"]),
        read(&policy["reputation"]),
        None,
        None,
    )
    .expect("a policy that passes the check");
    Scopes::new(config, earlier)
}

/// What the policy says of a request with the `Host` `host` from `client`, which is in `country`.
fn ask(scopes: &Scopes, host: &str, client: &str, country: Country) -> Result<(), Refusal> {
    let client = client.parse().unwrap();
    check(
        scopes.scope(Some(host.as_bytes())),
        &Counters::start(),
        client,
        country,
        None,
    )
}

#[test]
fn a_host_policy_is_found_by_the_host_as_a_route_is_and_holds_in_the_place_of_the_configuration() {
    let scopes = scopes(
        json!({
            "access": {"deny_cidrs": ["10.0.0.0/8"]},
            "host_policies": [
                {"name": "wild", "hosts": ["*.example.test"], "access": {"deny_cidrs": ["192.0.2.0/24"]}},
                {"name": "app", "hosts": ["app.example.test"], "access": {}},
            ],
        }),
        None,
    );
    // Each of the three turns away a client that the other two let through.
    let (denied_here, denied_there) = ("10.0.0.1", "192.0.2.1");
    // The name comes before the `*.` host, and the case of the `Host`, one `.` at its end and its port do not count.
    for host in [
        "app.example.test",
        "App.Example.Test.",
        "app.example.test:8443",
    ] {
        assert_eq!(ask(&scopes, host, denied_there, NONE), Ok(()), "{host}");
        assert_eq!(ask(&scopes, host, denied_here, NONE), Ok(()), "{host}");
    }
    // The `*.` host holds for a name of one label or more in front of it, in the place of the configuration.
    for host in ["www.example.test", "a.b.example.test"] {
        assert_eq!(ask(&scopes, host, denied_there, NONE), Err(Refusal::Access));
        assert_eq!(ask(&scopes, host, denied_here, NONE), Ok(()));
    }
    // A host that no policy names, the rest of a `*.` host alone among them, is asked by the configuration.
    for host in ["other.test", "example.test"] {
        assert_eq!(ask(&scopes, host, denied_here, NONE), Err(Refusal::Access));
        assert_eq!(ask(&scopes, host, denied_there, NONE), Ok(()));
    }
}

#[test]
fn a_request_whose_host_cannot_be_read_has_to_pass_every_access_and_is_counted_in_every_table() {
    let limit = json!({"rate": 1, "burst": 0, "keys": 1024});
    let scopes = scopes(
        json!({
            "access": {"deny_cidrs": ["10.0.0.0/8"]},
            "rate_limit": limit,
            "host_policies": [
                {"name": "a", "hosts": ["a.test"], "access": {"deny_cidrs": ["192.0.2.0/24"]}, "rate_limit": limit},
                {"name": "off", "hosts": ["off.test"], "access": {}, "rate_limit": {}},
            ],
        }),
        None,
    );
    let (denied_here, denied_there) = ("10.0.0.1", "192.0.2.1");
    assert_eq!(ask(&scopes, "a.test", denied_here, NONE), Ok(()));
    // Unread, the same host is turned away by the access of the policy and by that of the configuration.
    for host in ["a.test:", "a.test:0443", "a_test", "a.test.."] {
        assert_eq!(
            ask(&scopes, host, denied_there, NONE),
            Err(Refusal::Access),
            "{host}"
        );
        assert_eq!(
            ask(&scopes, host, denied_here, NONE),
            Err(Refusal::Access),
            "{host}"
        );
    }
    let counters = Counters::start();
    let none = check(
        scopes.scope(None),
        &counters,
        denied_there.parse().unwrap(),
        NONE,
        None,
    );
    assert_eq!(none, Err(Refusal::Access));

    // A client that every access lets is counted in the table of the configuration and in that of the policy.
    let client = "203.0.113.1";
    assert_eq!(ask(&scopes, "a.test:0443", client, NONE), Ok(()));
    assert_eq!(
        ask(&scopes, "a.test", client, NONE),
        Err(Refusal::RateLimit(1))
    );
    assert_eq!(
        ask(&scopes, "other.test", client, NONE),
        Err(Refusal::RateLimit(1))
    );
    // The table of the configuration counts that client, and the one of the policy that client and the first one;
    // the policy that is off has none.
    assert_eq!(scopes.keys(), 3);
}

#[test]
fn a_policy_that_is_off_neither_turns_away_nor_counts_and_one_that_inherits_shares_the_table() {
    let scopes = scopes(
        json!({
            "access": {"deny_cidrs": ["10.0.0.0/8"]},
            "rate_limit": {"rate": 1, "burst": 1, "keys": 1024},
            "host_policies": [
                {"name": "off", "hosts": ["off.test"], "access": {}, "rate_limit": {}},
                {"name": "b", "hosts": ["b.test"], "access": {"allow_cidrs": ["192.0.2.0/24"]}},
                {"name": "c", "hosts": ["c.test"], "access": {"allow_cidrs": ["192.0.2.0/24"]}},
                {"name": "own", "hosts": ["own.test"], "rate_limit": {"rate": 1, "burst": 0, "keys": 1024}},
            ],
        }),
        None,
    );
    // A client that the configuration turns away is let through, as often as it comes, and counted nowhere.
    for _ in 0..3 {
        assert_eq!(ask(&scopes, "off.test", "10.0.0.1", NONE), Ok(()));
    }
    assert_eq!(scopes.keys(), 0);
    // Two policies that leave the rate limit out share the table of the configuration: two pass at once, and then
    // the next of either is refused.
    let client = "192.0.2.1";
    assert_eq!(ask(&scopes, "b.test", client, NONE), Ok(()));
    assert_eq!(ask(&scopes, "c.test", client, NONE), Ok(()));
    assert_eq!(
        ask(&scopes, "b.test", client, NONE),
        Err(Refusal::RateLimit(1))
    );
    assert_eq!(
        ask(&scopes, "other.test", client, NONE),
        Err(Refusal::RateLimit(1))
    );
    // A policy with a table of its own, or with none, does not meet the refusal of the full table.
    assert_eq!(ask(&scopes, "own.test", client, NONE), Ok(()));
    assert_eq!(ask(&scopes, "off.test", client, NONE), Ok(()));
    assert_eq!(scopes.keys(), 2);
}

#[test]
fn a_host_policy_turns_a_client_away_by_its_country() {
    let scopes = scopes(
        json!({"host_policies": [{"name": "a", "hosts": ["a.test"], "access": {"deny_countries": ["JP"]}}]}),
        None,
    );
    let (jp, us) = (Country::Known(*b"JP"), Country::Known(*b"US"));
    let client = "203.0.113.1";
    assert_eq!(ask(&scopes, "a.test", client, jp), Err(Refusal::Access));
    assert_eq!(ask(&scopes, "a.test", client, us), Ok(()));
    assert_eq!(ask(&scopes, "b.test", client, jp), Ok(()));
}

#[test]
fn the_table_of_a_host_policy_goes_on_by_its_name_and_its_numbers_when_the_configuration_is_read_again()
 {
    let policy = |name: &str, hosts: Value, rate: u32| {
        let limit = json!({"rate": rate, "burst": 0, "keys": 1024});
        json!({"host_policies": [{"name": name, "hosts": hosts, "rate_limit": limit}]})
    };
    let client = "192.0.2.1";
    let first = scopes(policy("a", json!(["a.test"]), 1), None);
    assert_eq!(ask(&first, "a.test", client, NONE), Ok(()));
    assert_eq!(
        ask(&first, "a.test", client, NONE),
        Err(Refusal::RateLimit(1))
    );
    // The same name and the same numbers: the client is still over the limit, and no table starts anew.
    let same = scopes(policy("a", json!(["a.test"]), 1), Some(&first));
    assert_eq!(
        ask(&same, "a.test", client, NONE),
        Err(Refusal::RateLimit(1))
    );
    assert_eq!(same.anew(&first).count(), 0);
    // Other hosts only: the same.
    let moved = scopes(policy("a", json!(["b.test", "c.test"]), 1), Some(&same));
    assert_eq!(
        ask(&moved, "b.test", client, NONE),
        Err(Refusal::RateLimit(1))
    );
    assert_eq!(moved.anew(&same).count(), 0);
    // More clients than the table holds, so that some are dropped while their number is still in force.
    for at in 0..1025u16 {
        let [high, low] = at.to_be_bytes();
        let _ = moved
            .scope(Some(b"b.test"))
            .admit(IpAddr::from([10, 0, high, low]));
    }
    let evicted = moved.evicted();
    // Another rate, or another name: the table counts from nothing, and it is told by the name of its policy. The
    // clients that the old table dropped stay in the sum.
    let faster = scopes(policy("a", json!(["b.test"]), 2), Some(&moved));
    assert_eq!(ask(&faster, "b.test", client, NONE), Ok(()));
    assert_eq!(faster.anew(&moved).collect::<Vec<_>>(), [Some("a")]);
    assert_eq!((evicted > 0, faster.evicted()), (true, evicted));
    let renamed = scopes(policy("b", json!(["b.test"]), 2), Some(&faster));
    assert_eq!(ask(&renamed, "b.test", client, NONE), Ok(()));
    assert_eq!(renamed.anew(&faster).collect::<Vec<_>>(), [Some("b")]);
    // The table of the configuration is told apart from those of the policies.
    let global = json!({"rate_limit": {"rate": 1, "burst": 0, "keys": 1024}});
    assert_eq!(
        scopes(global, Some(&renamed))
            .anew(&renamed)
            .collect::<Vec<_>>(),
        [None]
    );
}

/// Whether the response to a request with the `Host` `host` (none: it has no `Host`) may carry the two fields.
fn exposes(scopes: &Scopes, host: Option<&str>) -> bool {
    scopes
        .scope(host.map(str::as_bytes))
        .responses()
        .expose_waf_debug_headers
}

#[test]
fn the_waf_headers_are_the_key_of_the_policy_of_the_host_or_else_that_of_the_configuration() {
    let policies = json!([
        {"name": "on", "hosts": ["on.test"], "expose_waf_debug_headers": true},
        {"name": "off", "hosts": ["off.test"], "expose_waf_debug_headers": false},
        {"name": "silent", "hosts": ["silent.test"], "access": {}},
    ]);
    // The key of the configuration may be left out (off), `false` or `true`; a policy that has it replaces it, and a
    // policy that leaves it out goes on with it.
    for (top, on, off, silent, other) in [
        (json!(null), true, false, false, false),
        (json!(false), true, false, false, false),
        (json!(true), true, false, true, true),
    ] {
        let scopes = scopes(
            json!({"expose_waf_debug_headers": top, "host_policies": policies}),
            None,
        );
        let said = |host| exposes(&scopes, Some(host));
        assert_eq!(said("on.test"), on, "{top}");
        assert_eq!(said("off.test"), off, "{top}");
        assert_eq!(said("silent.test"), silent, "{top}");
        // A `Host` that no policy names, the literal of an IPv6 address among them, is the configuration's.
        assert_eq!(said("other.test"), other, "{top}");
        assert_eq!(said("[::1]:8443"), other, "{top}");
    }
}

#[test]
fn only_one_policy_is_chosen_so_the_waf_headers_of_a_wider_policy_are_not_inherited() {
    let scopes = scopes(
        json!({
            "expose_waf_debug_headers": true,
            "host_policies": [
                {"name": "wild", "hosts": ["*.example.test"], "expose_waf_debug_headers": false},
                {"name": "app", "hosts": ["app.example.test"], "access": {}},
            ],
        }),
        None,
    );
    // `app` leaves the key out and takes the configuration's, not the `false` of the `*.` host that also matches.
    assert!(exposes(&scopes, Some("app.example.test")));
    assert!(!exposes(&scopes, Some("www.example.test")));
}

#[test]
fn a_request_whose_host_cannot_be_read_never_gets_the_waf_headers() {
    let scopes = scopes(
        json!({
            "expose_waf_debug_headers": true,
            "host_policies": [{"name": "a", "hosts": ["a.test"], "expose_waf_debug_headers": true}],
        }),
        None,
    );
    assert!(exposes(&scopes, Some("a.test")));
    for host in [None, Some("a.test:0443"), Some("a_test"), Some("a.test..")] {
        assert!(!exposes(&scopes, host), "{host:?}");
    }
}

/// The bodies that hold for a request with the `Host` `host` (none: it has no `Host`): the text of the `block_response`
/// and of the `upstream_error_response`, if there is one.
fn bodies(scopes: &Scopes, host: Option<&str>) -> (Option<String>, Option<String>) {
    let responses = scopes.scope(host.map(str::as_bytes)).responses();
    let text = |response: Option<&ResponseConfig>| {
        response.map(|response| String::from_utf8(response.body.to_vec()).unwrap())
    };
    (
        text(responses.block_response),
        text(responses.upstream_error_response),
    )
}

#[test]
fn the_bodies_are_those_of_the_policy_of_the_host_or_else_those_of_the_configuration_and_a_policy_may_turn_one_off()
 {
    let scopes = scopes(
        json!({
            "block_response": {"content_type": "text/plain", "body": "top block"},
            "upstream_error_response": {"content_type": "text/plain", "body": "top upstream"},
            "host_policies": [
                {"name": "own", "hosts": ["own.test"],
                 "block_response": {"content_type": "text/html", "body": "<p>own</p>"}},
                {"name": "off", "hosts": ["off.test"], "block_response": {}, "upstream_error_response": {}},
                {"name": "silent", "hosts": ["silent.test"], "access": {}},
            ],
        }),
        None,
    );
    let said = |host| bodies(&scopes, host);
    let top = (
        Some("top block".to_owned()),
        Some("top upstream".to_owned()),
    );
    // The policy that has one key replaces that body and leaves the other to the configuration; `{}` is no body; a
    // `Host` that no policy names is the configuration's.
    assert_eq!(
        said(Some("own.test")),
        (
            Some("<p>own</p>".to_owned()),
            Some("top upstream".to_owned())
        )
    );
    assert_eq!(said(Some("off.test")), (None, None));
    assert_eq!(said(Some("silent.test")), top);
    assert_eq!(said(Some("other.test")), top);
    assert_eq!(said(Some("[::1]:8443")), top);
    // A request whose `Host` cannot be read gets none.
    for host in [None, Some("a.test:0443")] {
        assert_eq!(said(host), (None, None), "{host:?}");
    }
}

#[test]
fn the_longest_wildcard_policy_that_has_no_body_goes_on_with_the_configurations_not_with_a_shorter_ones()
 {
    let scopes = scopes(
        json!({
            "block_response": {"content_type": "text/plain", "body": "top"},
            "host_policies": [
                {"name": "wide", "hosts": ["*.example.test"],
                 "block_response": {"content_type": "text/plain", "body": "wide"}},
                {"name": "narrow", "hosts": ["*.a.example.test"], "access": {}},
            ],
        }),
        None,
    );
    let block = |host| bodies(&scopes, Some(host)).0;
    assert_eq!(block("x.a.example.test"), Some("top".to_owned()));
    assert_eq!(block("x.example.test"), Some("wide".to_owned()));
}

/// The `reputation` of the scope of a request with this `Host`.
fn listed(scopes: &Scopes, host: Option<&str>) -> bool {
    scopes.scope(host.map(str::as_bytes)).reputation()
}

#[test]
fn reputation_is_the_value_of_the_host_policy_that_has_it_and_else_of_the_configuration() {
    // The configuration with `top`, and a policy `a.test` with `own`, which leaves the key out if it is none, and a
    // policy `b.test` that has no key of it.
    let cases = [
        (None, None, false),
        (None, Some(false), false),
        (None, Some(true), true),
        (Some(false), Some(true), true),
        (Some(true), None, true),
        (Some(true), Some(false), false),
        (Some(true), Some(true), true),
    ];
    for (top, own, effective) in cases {
        let mut policy = json!({"host_policies": [
            {"name": "a", "hosts": ["a.test"], "access": {}},
            {"name": "b", "hosts": ["b.test"], "access": {}},
        ]});
        if let Some(top) = top {
            policy["reputation"] = json!(top);
        }
        if let Some(own) = own {
            policy["host_policies"][0]["reputation"] = json!(own);
        }
        let scopes = scopes(policy, None);
        assert_eq!(
            listed(&scopes, Some("a.test")),
            effective,
            "{top:?} {own:?}"
        );
        // A policy that leaves it out, and a host that no policy names, have the configuration's.
        let top = top.unwrap_or(false);
        assert_eq!(listed(&scopes, Some("b.test")), top);
        assert_eq!(listed(&scopes, Some("other.test")), top);
        assert_eq!(listed(&scopes, Some("[::1]:8443")), top);
        // A `Host` that cannot be read is asked by every policy, so it is on if any is.
        assert_eq!(listed(&scopes, None), top || own == Some(true));
        assert_eq!(
            listed(&scopes, Some("a.test:0443")),
            top || own == Some(true)
        );
    }
}

#[test]
fn a_policy_that_leaves_reputation_out_goes_on_with_the_configurations_and_not_with_a_wildcards() {
    let scopes = scopes(
        json!({"host_policies": [
            {"name": "wide", "hosts": ["*.example.test"], "reputation": true},
            {"name": "narrow", "hosts": ["*.a.example.test"], "access": {}},
        ]}),
        None,
    );
    assert!(listed(&scopes, Some("x.example.test")));
    assert!(!listed(&scopes, Some("x.a.example.test")));
}

#[test]
fn the_list_is_asked_after_the_access_and_before_the_rate_limit_and_each_refusal_is_counted_once() {
    let list = reputation_of(
        "20.0.0.0/8\n21.0.0.0/8\n",
        &["20.9.0.0/16"],
        std::time::Duration::from_secs(60),
        std::time::SystemTime::now(),
    );
    let scopes = scopes(
        json!({
            "reputation": true,
            "access": {"deny_cidrs": ["21.0.0.0/8"]},
            "rate_limit": {"rate": 1, "burst": 0, "keys": 1024},
        }),
        None,
    );
    let counters = Counters::start();
    let ask = |client: &str, list: Option<&Reputation>| {
        check(
            scopes.scope(Some(b"a.test")),
            &counters,
            client.parse().unwrap(),
            NONE,
            list,
        )
    };
    // The access comes first: a client that both turn away is the access's, and is not the list's.
    assert_eq!(ask("21.1.1.1", Some(&list)), Err(Refusal::Access));
    assert_eq!(counters.policy_refusals.samples()[2], ("reputation", 0));
    // The list's, and no table of the rate limit holds the client.
    assert_eq!(ask("20.1.1.1", Some(&list)), Err(Refusal::Reputation));
    assert_eq!(scopes.keys(), 0);
    // With no list in use, an exception or a client that is not in it, the rate limit counts the client.
    assert_eq!(ask("20.1.1.1", None), Ok(()));
    assert_eq!(scopes.keys(), 1);
    assert_eq!(ask("20.9.0.1", Some(&list)), Ok(()));
    assert_eq!(ask("20.9.0.1", Some(&list)), Err(Refusal::RateLimit(1)));
    assert_eq!(ask("22.1.1.1", Some(&list)), Ok(()));
    assert_eq!(scopes.keys(), 3);
    assert_eq!(
        counters.policy_refusals.samples(),
        [("access", 1), ("rate_limit", 1), ("reputation", 1)]
    );
    // The refusal is a 403 without a body, and has none of the seconds that the rate limit tells.
    assert_eq!(
        (
            Refusal::Reputation.status(),
            Refusal::Reputation.reason(),
            Refusal::Reputation.retry_after()
        ),
        (403, "denied by reputation", None)
    );
}
