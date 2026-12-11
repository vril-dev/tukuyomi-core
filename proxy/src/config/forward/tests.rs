use std::path::PathBuf;

use http::HeaderName;
use serde_json::{Value, json};

use tukuyomi_kernel::Engine;

use super::*;

fn server(address: &str) -> Value {
    json!({
        "address": address,
        "weight": 1,
        "max_fails": 1,
        "fail_timeout_ms": 1000,
        "backup": false,
    })
}

/// The `forward` object with the one group `g`.
fn forward(group: Value) -> Value {
    json!({
        "resolve_timeout_ms": 1000,
        "upstreams": {"g": group},
        "routes": [],
        "default_upstream": "g",
    })
}

/// The kernel values of a file whose `kernel` object has these keys besides the ones every file has.
fn kernel_with(extra: Value) -> KernelSettings {
    let mut object = json!({
        "inspector": "/opt/tukuyomi/inspector", "tmp_root": "/var/lib/tukuyomi/tmp", "gomaxprocs": 2,
        "gomemlimit": 1073741824u64, "slots": 4, "wait_queue": 16, "records": 20, "discard_limit": 4,
        "tick_ms": 100, "hello_wait_ms": 5000, "frame_io_ms": 1000, "verdict_wait_ms": 2000,
        "wait_deadline_ms": 3000, "closed_wait_ms": 2000, "stop_after_ms": 2000, "drain_wait_ms": 1000,
        "exit_wait_ms": 1000, "kill_grace_ms": 1000, "restarts": 3, "restart_window_ms": 60000,
    });
    for (key, value) in extra.as_object().unwrap() {
        object[key] = value.clone();
    }
    let raw = serde_json::from_value(object).unwrap();
    super::super::kernel::settings(raw, std::path::Path::new("/var/lib/tukuyomi/rules")).unwrap()
}

/// The kernel values of a file that has an inspector for ModSecurity too.
fn kernel_modsecurity(extra: Value) -> KernelSettings {
    let mut extra = extra;
    extra["engines"] = json!({"modsecurity": {"inspector": "/opt/tukuyomi/inspector-modsecurity"}});
    kernel_with(extra)
}

fn load_with(value: Value, kernel: &KernelSettings) -> Result<ForwardSettings, ConfigError> {
    let raw: RawForward = serde_json::from_value(value).map_err(|e| super::super::refusal(&e))?;
    check(raw, &[], 1 << 20, kernel)
}

fn load(value: Value) -> Result<ForwardSettings, ConfigError> {
    load_with(value, &kernel_with(json!({})))
}

/// The group `g` with a server at `address` and this `tls`.
fn with_tls(address: &str, tls: Value) -> Result<ForwardSettings, ConfigError> {
    load(forward(json!({"servers": [server(address)], "tls": tls})))
}

fn refusal(result: Result<ForwardSettings, ConfigError>) -> &'static str {
    result.expect_err("the object was taken").0
}

#[test]
fn a_group_may_have_tls_with_a_file_of_authorities_and_a_name_that_may_be_left_out() {
    let plain = load(forward(json!({"servers": [server("192.0.2.1:443")]}))).unwrap();
    assert_eq!(plain.groups[0].tls, None);
    let by = |settings: Settings| Some(settings);
    let taken = with_tls("192.0.2.1:443", json!({"ca_file": "/etc/ca.pem"})).unwrap();
    assert_eq!(
        taken.groups[0].tls,
        by(Settings {
            authorities: Authorities::File(PathBuf::from("/etc/ca.pem")),
            server_name: None,
        })
    );
    let named = json!({"ca_file": "/etc/ca.pem", "server_name": "api.test"});
    assert_eq!(
        with_tls("192.0.2.1:443", named).unwrap().groups[0].tls,
        by(Settings {
            authorities: Authorities::File(PathBuf::from("/etc/ca.pem")),
            server_name: Some("api.test".to_string()),
        })
    );
}

#[test]
fn tls_needs_its_file_has_no_other_key_and_is_never_null() {
    let address = "192.0.2.1:443";
    assert_eq!(
        refusal(with_tls(address, json!({}))),
        "configuration has a missing key"
    );
    assert_eq!(
        refusal(with_tls(
            address,
            json!({"ca_file": "/etc/ca.pem", "verify": false})
        )),
        "configuration has an unknown key"
    );
    // `null` is a value of the wrong type, in place of the object and of the name: it must not turn TLS off, or
    // take the name of the server in place of the name of the group.
    let wrong = "configuration has a value of the wrong type";
    assert_eq!(refusal(with_tls(address, Value::Null)), wrong);
    assert_eq!(
        refusal(with_tls(
            address,
            json!({"ca_file": "/etc/ca.pem", "server_name": null})
        )),
        wrong
    );
    assert_eq!(refusal(with_tls(address, json!({"ca_file": null}))), wrong);
    assert_eq!(refusal(with_tls(address, json!([]))), wrong);
}

#[test]
fn the_file_of_authorities_is_an_absolute_clean_path_of_at_most_3840_bytes() {
    let path = "an upstream tls ca_file is not an absolute clean path of at most 3840 bytes";
    let by = |ca_file: &str| with_tls("192.0.2.1:443", json!({"ca_file": ca_file}));
    let at_limit = format!("/{}", "a".repeat(3839));
    assert!(by(&at_limit).is_ok());
    assert_eq!(refusal(by(&format!("{at_limit}a"))), path);
    for bad in [
        "",
        "ca.pem",
        "/etc/../ca.pem",
        "/etc/./ca.pem",
        "/etc//ca.pem",
        "/etc/ca.pem/",
        "/",
    ] {
        assert_eq!(refusal(by(bad)), path, "{bad:?}");
    }
}

#[test]
fn a_name_that_a_server_is_checked_for_must_be_one_that_tls_can_use() {
    let name = "an upstream tls server_name is not a name that TLS can use";
    let own = "a server name of an upstream with tls is not a name that TLS can use";
    let by = |server_name: &str| {
        with_tls(
            "192.0.2.1:443",
            json!({"ca_file": "/etc/ca.pem", "server_name": server_name}),
        )
    };
    // The form of a server name, and a label that TLS takes.
    for good in ["api.test", "a_b.test", "a-b.test", "x"] {
        assert!(by(good).is_ok(), "{good}");
    }
    // Not a name: empty, an address, capitals, an empty label, a label of more than 63 bytes; a label that starts
    // or ends with `-`, which the form of a server name allows and TLS does not.
    for bad in [
        "",
        "192.0.2.1",
        "::1",
        "API.test",
        "a..test",
        "a.test.",
        "-a.test",
        "a-.test",
    ] {
        assert_eq!(refusal(by(bad)), name, "{bad:?}");
    }
    assert_eq!(refusal(by(&format!("{}.test", "a".repeat(64)))), name);
    // Without a `server_name` the name of each server is the name: a server written with an address has none to
    // be wrong, and with a `server_name` the names of the servers are not looked at.
    let servers = |address: &str, tls: Value| {
        load(forward(
            json!({"servers": [server("192.0.2.1:443"), server(address)], "tls": tls}),
        ))
    };
    let ca = json!({"ca_file": "/etc/ca.pem"});
    assert!(servers("app.test:443", ca.clone()).is_ok());
    assert_eq!(refusal(servers("a-.test:443", ca)), own);
    let named = json!({"ca_file": "/etc/ca.pem", "server_name": "api.test"});
    assert!(servers("a-.test:443", named).is_ok());
    // A group without `tls` takes such a name as it always did.
    assert!(load(forward(json!({"servers": [server("a-.test:443")]}))).is_ok());
}

#[test]
fn a_route_may_lower_the_limit_on_the_body_and_not_raise_it() {
    // The limit of the proxy is 1 MiB in `load`.
    let with = |max_body: Value| {
        let mut object = forward(json!({"servers": [server("192.0.2.1:80")]}));
        object["routes"] = json!([{"path": "/login/", "upstream": "g", "max_body": max_body}]);
        load(object)
    };
    let limit =
        |loaded: ForwardSettings| loaded.routes.targets().map(|route| route.max_body).next();
    assert_eq!(limit(with(json!(1u64 << 20)).unwrap()), Some(Some(1 << 20)));
    assert_eq!(limit(with(json!(0)).unwrap()), Some(Some(0)));
    assert_eq!(
        refusal(with(json!((1u64 << 20) + 1))),
        "a route max_body is above the max_body of the proxy"
    );
    // A route that says nothing has no limit of its own; a value of another type or `null` is no limit either.
    let mut object = forward(json!({"servers": [server("192.0.2.1:80")]}));
    object["routes"] = json!([{"path": "/login/", "upstream": "g"}]);
    assert_eq!(limit(load(object).unwrap()), Some(None));
    let wrong = "configuration has a value of the wrong type";
    for bad in [Value::Null, json!("1024"), json!(-1)] {
        assert_eq!(refusal(with(bad.clone())), wrong, "{bad:?}");
    }
}

/// The groups `a` and `b`, with these two objects.
fn two_groups(a: Value, b: Value) -> Value {
    let mut object = forward(a);
    object["upstreams"] = json!({"a": object["upstreams"]["g"].clone(), "b": b});
    object["default_upstream"] = json!("a");
    object
}

#[test]
fn a_group_has_the_engine_it_names_or_the_default_one() {
    let group = |engine: Value| {
        let mut group = json!({"servers": [server("192.0.2.1:80")]});
        if !engine.is_null() {
            group["engine"] = engine;
        }
        forward(group)
    };
    let engine_of = |loaded: ForwardSettings| loaded.groups[0].engine;
    let kernel = kernel_modsecurity(json!({}));
    let named = |engine: &str| engine_of(load_with(group(json!(engine)), &kernel).unwrap());
    assert_eq!(named("coraza"), Engine::Coraza);
    assert_eq!(named("modsecurity"), Engine::ModSecurity);
    // A group that names none has the default engine of the file.
    assert_eq!(
        engine_of(load_with(group(Value::Null), &kernel).unwrap()),
        Engine::Coraza
    );
    let by_default = kernel_modsecurity(json!({"default_engine": "modsecurity"}));
    assert_eq!(
        engine_of(load_with(group(Value::Null), &by_default).unwrap()),
        Engine::ModSecurity
    );
    assert_eq!(
        engine_of(load_with(group(json!("coraza")), &by_default).unwrap()),
        Engine::Coraza
    );
    // The name is the lowercase one, exactly, and a value that is not text is the wrong type.
    let bad = "an upstream engine is not coraza or modsecurity";
    for name in ["Coraza", ""] {
        assert_eq!(
            refusal(load_with(group(json!(name)), &kernel)),
            bad,
            "{name:?}"
        );
    }
    let wrong = "configuration has a value of the wrong type";
    for value in [json!(1), json!(["coraza"])] {
        assert_eq!(refusal(load_with(group(value), &kernel)), wrong);
    }
}

#[test]
fn the_engine_of_a_group_needs_an_inspector_in_the_file() {
    let group =
        |engine: &str| forward(json!({"servers": [server("192.0.2.1:80")], "engine": engine}));
    let missing = "kernel.engines has no inspector for the engine of an upstream";
    assert_eq!(refusal(load(group("modsecurity"))), missing);
    assert!(load(group("coraza")).is_ok());
    assert!(load_with(group("modsecurity"), &kernel_modsecurity(json!({}))).is_ok());
}

#[test]
fn two_groups_with_a_server_at_the_same_address_have_the_same_engine() {
    let kernel = kernel_modsecurity(json!({}));
    let one = |address: &str| json!({"servers": [server(address)], "engine": "coraza"});
    let other = |servers: Vec<Value>, engine: &str| json!({"servers": servers, "engine": engine});
    let apart = "two upstreams with a server at the same address have different engines";
    let load = |value: Value| load_with(value, &kernel);
    // The same address, written as a name or as an IP literal, is refused with another engine and taken with the
    // same one; a different address, or the same name at another port, is taken with any.
    assert_eq!(
        refusal(load(two_groups(
            one("192.0.2.1:80"),
            other(vec![server("192.0.2.1:80")], "modsecurity")
        ))),
        apart
    );
    assert!(
        load(two_groups(
            one("192.0.2.1:80"),
            other(vec![server("192.0.2.1:80")], "coraza")
        ))
        .is_ok()
    );
    assert!(
        load(two_groups(
            one("192.0.2.1:80"),
            other(vec![server("192.0.2.1:81")], "modsecurity")
        ))
        .is_ok()
    );
    assert_eq!(
        refusal(load(two_groups(
            one("app.test:80"),
            other(vec![server("app.test:80")], "modsecurity")
        ))),
        apart
    );
    // One server in common among several is enough, and an IPv4 address is the same address as its IPv6 form.
    assert_eq!(
        refusal(load(two_groups(
            one("192.0.2.1:80"),
            other(
                vec![server("192.0.2.9:80"), server("192.0.2.1:80")],
                "modsecurity"
            )
        ))),
        apart
    );
    assert_eq!(
        refusal(load(two_groups(
            one("192.0.2.1:80"),
            other(vec![server("[::ffff:192.0.2.1]:80")], "modsecurity")
        ))),
        apart
    );
    // A group that names no engine has the default one, and the check is made on that.
    let by_default = |default: &str| {
        load_with(
            two_groups(
                json!({"servers": [server("192.0.2.1:80")]}),
                other(vec![server("192.0.2.1:80")], "modsecurity"),
            ),
            &kernel_modsecurity(json!({"default_engine": default})),
        )
    };
    assert_eq!(refusal(by_default("coraza")), apart);
    assert!(by_default("modsecurity").is_ok());
}

/// The `forward` object with the group `g` and these routes.
fn with_routes(routes: Value) -> Value {
    let mut object = forward(json!({"servers": [server("192.0.2.1:80")]}));
    object["routes"] = routes;
    object
}

/// The `forward` object with the group `g` and one route to it that has these keys besides `upstream`.
fn with_route(keys: Value) -> Value {
    let mut route = json!({"upstream": "g"});
    for (key, value) in keys.as_object().unwrap() {
        route[key] = value.clone();
    }
    with_routes(json!([route]))
}

#[test]
fn a_route_may_have_a_path_regex_in_place_of_its_path_and_a_priority() {
    let loaded = load(with_routes(json!([
        {"path_regex": "^/api/v[0-9]+/", "upstream": "g"},
        {"path": "/api/", "priority": -5, "upstream": "g"},
        {"path": "/", "priority": 1000, "upstream": "g"},
    ])))
    .unwrap();
    let rules: Vec<_> = loaded
        .routes
        .rules()
        .map(|rule| (rule.path(), rule.path_regex(), rule.priority()))
        .collect();
    assert_eq!(
        rules,
        [
            (None, Some("^/api/v[0-9]+/"), 0),
            (Some("/api/"), None, -5),
            (Some("/"), None, 1000)
        ]
    );
    // Both of them is a refusal, and so is a value that is not text or not a whole number, `null` included.
    let both = json!({"path": "/a", "path_regex": "^/a"});
    assert_eq!(
        refusal(load(with_route(both))),
        "a route has both a path and a path regex"
    );
    let wrong = "configuration has a value of the wrong type";
    for bad in [
        json!({"path_regex": 5}),
        json!({"path_regex": null}),
        json!({"priority": 1.5}),
        json!({"priority": "1"}),
        json!({"priority": null}),
    ] {
        assert_eq!(refusal(load(with_route(bad.clone()))), wrong, "{bad}");
    }
}

#[test]
fn a_route_with_a_path_regex_has_no_access_list_and_no_path_to_rewrite_and_at_most_32_have_one() {
    let list = json!({"deny_cidrs": ["10.0.0.0/8"]});
    let regex = json!({"path_regex": "^/a"});
    let with = |key: &str, value: Value| {
        let mut keys = regex.clone();
        keys[key] = value;
        load(with_route(keys))
    };
    assert_eq!(
        refusal(with("access", list.clone())),
        "a route with a path regex has an access list"
    );
    // A list that turns nobody away is no list, as for the rule on the port of a host.
    assert!(with("access", json!({"allow_cidrs": []})).is_ok());
    assert_eq!(
        refusal(with("rewrite", json!({"path": "/v2/"}))),
        "a rewrite path is set on a route with a path regex"
    );
    assert!(with("rewrite", json!({"host": "inner.test"})).is_ok());
    // The port of a host is refused when a route has an access list, in a route with a path regex too.
    let ported = with_routes(json!([
        {"host": "h.test:8080", "path_regex": "^/a", "upstream": "g"},
        {"path": "/p/", "upstream": "g", "access": list},
    ]));
    assert_eq!(
        refusal(load(ported)),
        "a route host has a port while a route has an access list"
    );
    // At most 32 routes have a path regex; the routes with a path are not counted.
    let regexes = |n: usize| {
        let mut routes: Vec<Value> = (0..n)
            .map(|i| json!({"path_regex": format!("^/r{i}$"), "upstream": "g"}))
            .collect();
        routes.push(json!({"path": "/p/", "upstream": "g"}));
        with_routes(Value::Array(routes))
    };
    assert!(load(regexes(32)).is_ok());
    assert_eq!(
        refusal(load(regexes(33))),
        "routes has more than 32 entries with a path regex"
    );
}

/// The `forward` object with the group `g`, which has these keys besides `servers`.
fn with_balance(keys: Value) -> Value {
    let mut group = json!({"servers": [server("192.0.2.1:80")]});
    for (key, value) in keys.as_object().unwrap() {
        group[key] = value.clone();
    }
    forward(group)
}

#[test]
fn a_group_has_the_balance_it_names_and_a_hash_has_a_key_of_a_kind_it_names() {
    let balance_of = |keys: Value| load(with_balance(keys)).unwrap().groups[0].balance.clone();
    assert_eq!(balance_of(json!({})), Balance::RoundRobin);
    assert_eq!(
        balance_of(json!({"balance": "round_robin"})),
        Balance::RoundRobin
    );
    assert_eq!(
        balance_of(json!({"balance": "least_conn"})),
        Balance::LeastConn
    );
    let hash = |policy: &str, key: Option<&str>| {
        let mut keys = json!({"balance": "hash", "hash_policy": policy});
        if let Some(key) = key {
            keys["hash_key"] = json!(key);
        }
        balance_of(keys)
    };
    assert_eq!(hash("client_ip", None), Balance::Hash(HashKey::ClientIp));
    // The name of a header is not case sensitive, and the one of a cookie is.
    assert_eq!(
        hash("header", Some("X-User")),
        Balance::Hash(HashKey::Header(HeaderName::from_static("x-user")))
    );
    assert_eq!(
        hash("cookie", Some("Sid")),
        Balance::Hash(HashKey::Cookie("Sid".to_owned()))
    );
}

#[test]
fn a_balance_and_the_keys_of_a_hash_are_refused_with_a_sentence_for_each_and_the_first_wrong_key_counts()
 {
    let refused = |keys: Value| refusal(load(with_balance(keys)));
    let balance = "an upstream balance is not round_robin, least_conn or hash";
    let stray_policy = "an upstream has a hash_policy without balance hash";
    let bad_policy = "an upstream hash_policy is not client_ip, header or cookie";
    let bad_key = "an upstream hash_key is not a name of 1 to 64 token characters";
    assert_eq!(refused(json!({"balance": "Hash"})), balance);
    assert_eq!(
        refused(json!({"balance": "hash"})),
        "an upstream with balance hash has no hash_policy"
    );
    assert_eq!(
        refused(json!({"balance": "hash", "hash_policy": "jwt_sub"})),
        bad_policy
    );
    assert_eq!(refused(json!({"hash_policy": "client_ip"})), stray_policy);
    assert_eq!(
        refused(json!({"balance": "least_conn", "hash_key": "x"})),
        "an upstream has a hash_key without balance hash"
    );
    assert_eq!(
        refused(json!({"balance": "hash", "hash_policy": "cookie"})),
        "an upstream hash_policy header or cookie has no hash_key"
    );
    // A `hash_key` is refused for `client_ip` whatever it says.
    assert_eq!(
        refused(json!({"balance": "hash", "hash_policy": "client_ip", "hash_key": ""})),
        "an upstream hash_policy client_ip has a hash_key"
    );
    // A name is 1 to 64 token characters, for a header and for a cookie.
    let longest = "a".repeat(64);
    for policy in ["header", "cookie"] {
        let with = |key: &str| {
            let keys = json!({"balance": "hash", "hash_policy": policy, "hash_key": key});
            load(with_balance(keys))
        };
        assert!(with(&longest).is_ok(), "{policy}");
        assert_eq!(refusal(with(&format!("{longest}a"))), bad_key, "{policy}");
    }
    for key in ["", "a b"] {
        let keys = json!({"balance": "hash", "hash_policy": "header", "hash_key": key});
        assert_eq!(refused(keys), bad_key, "{key:?}");
    }
    // The name of a header has no `_`, as the proxy drops such a header; the name of a cookie may have one.
    let keys = json!({"balance": "hash", "hash_policy": "header", "hash_key": "X_User"});
    assert_eq!(
        refused(keys),
        "an upstream hash_key header name has an underscore"
    );
    let keys = json!({"balance": "hash", "hash_policy": "header", "hash_key": "X-User"});
    assert!(load(with_balance(keys)).is_ok());
    let keys = json!({"balance": "hash", "hash_policy": "cookie", "hash_key": "my_sid"});
    assert!(load(with_balance(keys)).is_ok());
    // Two keys are wrong: the first in the order of `balance`, `hash_policy`, `hash_key` is the one that counts.
    let keys = json!({"balance": "nope", "hash_policy": "client_ip", "hash_key": "x"});
    assert_eq!(refused(keys), balance);
    let keys = json!({"balance": "least_conn", "hash_policy": "client_ip", "hash_key": "x"});
    assert_eq!(refused(keys), stray_policy);
    let keys = json!({"balance": "hash", "hash_policy": "nope", "hash_key": ""});
    assert_eq!(refused(keys), bad_policy);
    // A value that is not text is the wrong type, and null is no value.
    for value in [json!(1), json!(null)] {
        assert_eq!(
            refused(json!({"balance": value})),
            "configuration has a value of the wrong type"
        );
    }
}

#[test]
fn a_group_has_the_health_it_writes_and_what_it_leaves_out_is_the_default() {
    let health_of = |health: Value| {
        load(with_balance(json!({"health": health})))
            .unwrap()
            .groups[0]
            .health
            .clone()
    };
    assert_eq!(
        load(with_balance(json!({}))).unwrap().groups[0].health,
        None
    );
    // The path alone: a check every 5 s that may take 2 s, one failure or one pass changes the verdict, 2xx and 3xx pass.
    assert_eq!(
        health_of(json!({"path": "/"})),
        Some(Health {
            path: "/".to_owned(),
            host: None,
            interval: Duration::from_millis(5000),
            timeout: Duration::from_millis(2000),
            fails: 1,
            passes: 1,
            status: 200..=399,
        })
    );
    let every = json!({
        "path": "/healthz", "host": "app.test:8080", "interval_ms": 1000, "timeout_ms": 1000, "fails": 100,
        "passes": 3, "status": [100, 599],
    });
    assert_eq!(
        health_of(every),
        Some(Health {
            path: "/healthz".to_owned(),
            host: Some("app.test:8080".to_owned()),
            interval: Duration::from_millis(1000),
            timeout: Duration::from_millis(1000),
            fails: 100,
            passes: 3,
            status: 100..=599,
        })
    );
    // A timeout that is left out is 2 s, or the interval when that is less.
    let timeout_of = |interval: u64| {
        health_of(json!({"path": "/", "interval_ms": interval}))
            .unwrap()
            .timeout
    };
    assert_eq!(timeout_of(1000), Duration::from_millis(1000));
    assert_eq!(timeout_of(2000), Duration::from_millis(2000));
    assert_eq!(timeout_of(3000), Duration::from_millis(2000));
    // The greatest time, a timeout as long as the interval, and one status.
    let health = health_of(
        json!({"path": "/a", "interval_ms": 3_600_000, "timeout_ms": 3_600_000, "status": [204, 204]}),
    )
    .unwrap();
    assert_eq!(
        (health.interval, health.timeout, health.status),
        (
            Duration::from_secs(3600),
            Duration::from_secs(3600),
            204..=204
        )
    );
}

#[test]
fn a_health_is_refused_with_a_sentence_for_each_key_and_the_first_wrong_key_counts() {
    let refused = |health: Value| refusal(load(with_balance(json!({"health": health}))));
    let ok = |health: Value| load(with_balance(json!({"health": health}))).is_ok();
    // `path` has to be there, and is a path of a route without a query.
    let no_path = "an upstream health has no path";
    assert_eq!(refused(json!({})), no_path);
    assert_eq!(refused(json!({"interval_ms": 1000})), no_path);
    let bad_path = "an upstream health path is malformed";
    for path in ["", "healthz", "/a?b=1", "/a//b", "/a/../b", "/a b", "/%zz"] {
        assert_eq!(refused(json!({"path": path})), bad_path, "{path:?}");
    }
    assert!(ok(json!({"path": "/a/b%20c"})));
    // A `host` is a name and a port of a route, with no wildcard.
    let bad_host = "an upstream health host is malformed";
    for host in [
        "",
        "*.app.test",
        "app..test",
        "App.test",
        "app.test:0",
        "a b",
    ] {
        assert_eq!(
            refused(json!({"path": "/", "host": host})),
            bad_host,
            "{host:?}"
        );
    }
    assert!(ok(json!({"path": "/", "host": "10.0.0.1:8080"})));
    // 1000 ms to 3600 s for the interval, 1 ms up to the interval for the timeout.
    let interval = "an upstream health interval_ms is out of range";
    let timeout = "an upstream health timeout_ms is out of range";
    let above = "an upstream health timeout_ms is above its interval_ms";
    for (keys, sentence) in [
        (json!({"interval_ms": 999}), Some(interval)),
        (json!({"interval_ms": 1000, "timeout_ms": 1000}), None),
        (json!({"interval_ms": 3_600_000, "timeout_ms": 2000}), None),
        (json!({"interval_ms": 3_600_001}), Some(interval)),
        (json!({"interval_ms": 1000, "timeout_ms": 0}), Some(timeout)),
        (json!({"interval_ms": 1000, "timeout_ms": 1}), None),
        (
            json!({"interval_ms": 3_600_000, "timeout_ms": 3_600_001}),
            Some(timeout),
        ),
        (
            json!({"interval_ms": 1000, "timeout_ms": 1001}),
            Some(above),
        ),
        (
            json!({"interval_ms": 3_600_000, "timeout_ms": 3_600_000}),
            None,
        ),
    ] {
        let mut health = json!({"path": "/"});
        for (key, value) in keys.as_object().unwrap() {
            health[key] = value.clone();
        }
        match sentence {
            Some(sentence) => assert_eq!(refused(health), sentence, "{keys}"),
            None => assert!(ok(health), "{keys}"),
        }
    }
    // 1 to 100 checks in a row.
    for (key, sentence) in [
        ("fails", "an upstream health fails is out of range"),
        ("passes", "an upstream health passes is out of range"),
    ] {
        for (number, fine) in [(0, false), (1, true), (100, true), (101, false)] {
            let health = json!({"path": "/", key: number});
            assert_eq!(ok(health.clone()), fine, "{key} {number}");
            if !fine {
                assert_eq!(refused(health), sentence, "{key} {number}");
            }
        }
    }
    // One range of 100 to 599, the least not above the greatest.
    let bad_status = "an upstream health status is not a range of 100 to 599";
    for status in [
        json!([99, 200]),
        json!([200, 600]),
        json!([300, 200]),
        json!([200]),
        json!([200, 300, 400]),
        json!([]),
        json!([-1, 200]),
    ] {
        assert_eq!(
            refused(json!({"path": "/", "status": status})),
            bad_status,
            "{status}"
        );
    }
    assert!(ok(json!({"path": "/", "status": [599, 599]})));
    // Two keys are wrong: the first in the order of the keys is the one that counts.
    assert_eq!(
        refused(json!({"path": "x", "host": "*", "interval_ms": 1, "fails": 0})),
        bad_path
    );
    assert_eq!(
        refused(json!({"path": "/", "interval_ms": 1, "timeout_ms": 0, "fails": 0})),
        interval
    );
    // A value of the wrong type, `null` for a key and an unknown key are not read as these.
    for health in [
        json!(null),
        json!([]),
        json!({"path": null}),
        json!({"path": "/", "interval_ms": "5000"}),
        json!({"path": "/", "status": ["200", "300"]}),
    ] {
        assert_eq!(
            refused(health.clone()),
            "configuration has a value of the wrong type",
            "{health}"
        );
    }
    assert_eq!(
        refused(json!({"path": "/", "retries": 3})),
        "configuration has an unknown key"
    );
}

#[test]
fn a_group_has_the_sticky_it_writes_and_what_it_leaves_out_is_the_default() {
    let sticky_of = |sticky: Value| {
        load(with_balance(json!({"sticky": sticky})))
            .unwrap()
            .groups[0]
            .sticky
            .clone()
    };
    assert_eq!(
        load(with_balance(json!({}))).unwrap().groups[0].sticky,
        None
    );
    // `{}` is the sticky with every default: the cookie of the group `g`, for a day, in every path, for the host alone.
    assert_eq!(
        sticky_of(json!({})),
        Some(Sticky {
            cookie: "tky_lb_g".to_owned(),
            ttl: Duration::from_secs(86_400),
            path: "/".to_owned(),
            domain: None,
            same_site: SameSite::Lax,
            http_only: true,
        })
    );
    assert_eq!(
        sticky_of(json!({
            "cookie": "SID", "ttl_ms": 2_592_000_000u64, "path": "/shop", "domain": "app.test",
            "same_site": "none", "http_only": false,
        })),
        Some(Sticky {
            cookie: "SID".to_owned(),
            ttl: Duration::from_secs(30 * 86_400),
            path: "/shop".to_owned(),
            domain: Some("app.test".to_owned()),
            same_site: SameSite::None,
            http_only: false,
        })
    );
    // The cookie that a group has by default is made of its name: lowercase, every other character `_`, none of them at
    // the end, and at most 64 characters.
    let named = |name: &str| {
        let group = json!({"servers": [server("192.0.2.1:80")], "sticky": {}});
        let forward = json!({
            "resolve_timeout_ms": 1000, "upstreams": {name: group}, "routes": [], "default_upstream": name,
        });
        load(forward).unwrap().groups[0]
            .sticky
            .clone()
            .unwrap()
            .cookie
    };
    assert_eq!(named("Api-v1"), "tky_lb_api_v1");
    assert_eq!(named("api_v1_"), "tky_lb_api_v1");
    assert_eq!(named("-"), "tky_lb");
    assert_eq!(named(&"a".repeat(64)), format!("tky_lb_{}", "a".repeat(57)));
    // A name that is cut at 64 may end in `_`, which is left.
    assert_eq!(
        named(&format!("{}-{}", "a".repeat(56), "b")),
        format!("tky_lb_{}_", "a".repeat(56))
    );
}

#[test]
fn a_sticky_is_refused_with_a_sentence_for_each_key_and_the_first_wrong_key_counts() {
    let refused = |sticky: Value| refusal(load(with_balance(json!({"sticky": sticky}))));
    let ok = |sticky: Value| load(with_balance(json!({"sticky": sticky}))).is_ok();
    // A name of 1 to 64 token characters.
    let bad_cookie = "an upstream sticky cookie is not a name of 1 to 64 token characters";
    for cookie in ["", "a b", &"a".repeat(65)] {
        assert_eq!(refused(json!({"cookie": cookie})), bad_cookie, "{cookie:?}");
    }
    assert!(ok(json!({"cookie": "a"})) && ok(json!({"cookie": "a".repeat(64)})));
    // Whole seconds from 1 s to 30 days.
    let bad_ttl = "an upstream sticky ttl_ms is not whole seconds from 1 s to 30 days";
    for ttl in [999u64, 1500, 2_592_001_000] {
        assert_eq!(refused(json!({"ttl_ms": ttl})), bad_ttl, "{ttl}");
    }
    assert!(ok(json!({"ttl_ms": 1000})) && ok(json!({"ttl_ms": 2_592_000_000u64})));
    // A path that starts with `/` of at most 256 visible characters, with no `;` and no `,`.
    let bad_path = "an upstream sticky path is malformed";
    for path in ["a", "/a;b", "/a,b", &format!("/{}", "a".repeat(256))] {
        assert_eq!(refused(json!({"path": path})), bad_path, "{path:?}");
    }
    assert!(ok(json!({"path": "/"})) && ok(json!({"path": format!("/{}", "a".repeat(255))})));
    // A name as the host of a route is written, with no port and no wildcard.
    let bad_domain = "an upstream sticky domain is malformed";
    for domain in ["App.test", "app.test:80", "*.app.test"] {
        assert_eq!(refused(json!({"domain": domain})), bad_domain, "{domain:?}");
    }
    assert!(ok(json!({"domain": "app.test"})));
    let bad_site = "an upstream sticky same_site is not lax, strict or none";
    for site in ["", "Lax", "weak"] {
        assert_eq!(refused(json!({"same_site": site})), bad_site, "{site:?}");
    }
    for site in ["lax", "strict", "none"] {
        assert!(ok(json!({"same_site": site})), "{site:?}");
    }
    // Two keys are wrong: the first in the order of the keys is the one that counts.
    assert_eq!(
        refused(json!({"same_site": "x", "domain": "A", "path": "x", "ttl_ms": 1, "cookie": ""})),
        bad_cookie
    );
    assert_eq!(
        refused(json!({"same_site": "x", "domain": "A", "path": "x"})),
        bad_path
    );
    // A value of the wrong type, `null` for a key or for the object, and an unknown key are not read as these.
    for sticky in [
        json!(null),
        json!([]),
        json!({"cookie": null}),
        json!({"ttl_ms": "1000"}),
        json!({"http_only": "yes"}),
    ] {
        assert_eq!(
            refused(sticky.clone()),
            "configuration has a value of the wrong type",
            "{sticky}"
        );
    }
    assert_eq!(
        refused(json!({"secure": true})),
        "configuration has an unknown key"
    );
}

#[test]
fn no_two_groups_have_the_same_cookie_whether_it_is_written_or_made_of_the_name() {
    let group = |sticky: Value| json!({"servers": [server("192.0.2.1:80")], "sticky": sticky});
    let object = |groups: Value| {
        json!({
            "resolve_timeout_ms": 1000, "upstreams": groups, "routes": [], "default_upstream": "",
        })
    };
    let same = "two upstream groups have the same sticky cookie";
    // Written alike, and made alike: `api-v1` and `api_v1` have the same default cookie.
    for groups in [
        json!({"a": group(json!({"cookie": "sid"})), "b": group(json!({"cookie": "sid"}))}),
        json!({"api-v1": group(json!({})), "api_v1": group(json!({}))}),
        json!({"app": group(json!({})), "b": group(json!({"cookie": "tky_lb_app"}))}),
    ] {
        assert_eq!(refusal(load(object(groups.clone()))), same, "{groups}");
    }
    // A group without `sticky` has no cookie, and the cookies that differ do not clash.
    let fine = json!({
        "a": group(json!({})), "b": group(json!({"cookie": "sid"})),
        "c": json!({"servers": [server("192.0.2.2:80")]}), "d": json!({"servers": [server("192.0.2.3:80")]}),
    });
    assert!(load(object(fine)).is_ok());
}
