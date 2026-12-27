use std::fs;

use serde_json::json;

use super::*;
use crate::admin::managed::Op;
use crate::admin::managed::routes::tests::rig;
use crate::rules::bundle::sha256;

/// The strings of `value` that are absolute paths. The `health` of a group is left out: its `path` is the path of a
/// request, which the answer shows as it is.
fn paths(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::String(text) if text.starts_with('/') => found.push(text.clone()),
        Value::Array(list) => list.iter().for_each(|entry| paths(entry, found)),
        Value::Object(object) => object
            .iter()
            .filter(|(key, _)| key.as_str() != "health")
            .for_each(|(_, entry)| paths(entry, found)),
        _ => {}
    }
}

#[test]
fn the_values_of_the_main_file_are_shown_without_its_paths() {
    let rig = rig(false);
    let path = rig.fixture.root().join("config.json");
    // The answer has none of the paths of the file, and `true` for each.
    let values = |path: &std::path::Path| {
        let answer = rig.get(Op::Config, "/api/config");
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        let file: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let mut written = Vec::new();
        paths(&file, &mut written);
        assert!(!written.is_empty());
        let text = answer.body.to_string();
        for written in written {
            assert!(!text.contains(&written), "{written}");
        }
        assert_eq!(
            answer.body["sha256"],
            json!(hex(&sha256(&fs::read(path).unwrap())))
        );
        answer.body
    };
    let managed = values(&path);
    assert_eq!(
        (
            &managed["managed"],
            &managed["kernel"]["inspector"],
            &managed["rules"]["store"]["dir"]
        ),
        (&json!(true), &json!(true), &json!(true))
    );
    assert_eq!(managed["forward"], json!({"resolve_timeout_ms": 30000}));
    // A key that the file leaves out is not shown, and one that it writes as `false` is.
    assert_eq!(managed.get("expose_waf_debug_headers"), None);
    assert_eq!(managed.get("reputation_store"), None);
    // Without `managed` the file writes its routing, which is shown, the paths in it too.
    fixture_without_managed(&rig.fixture);
    let unmanaged = values(&path);
    assert_eq!(unmanaged["managed"], json!(false));
    assert_eq!(unmanaged["expose_waf_debug_headers"], json!(false));
    // The store is shown without its directory, and without the age that the file leaves out.
    assert_eq!(unmanaged["reputation"], json!(true));
    assert_eq!(
        unmanaged["reputation_store"],
        json!({"dir": true, "exempt_cidrs": ["198.51.100.40/32"]})
    );
    assert_eq!(
        unmanaged["forward"]["upstreams"]["app"],
        json!({
            "servers": [{"address": "127.0.0.1:9000", "weight": 1, "max_fails": 1, "fail_timeout_ms": 1000, "backup": false}],
            "tls": {"ca_file": true, "server_name": "app.test"},
            "engine": "coraza",
            "balance": "hash",
            "hash_policy": "header",
            "hash_key": "X-User",
            "health": {"path": "/healthz", "interval_ms": 2000},
            "sticky": {"ttl_ms": 60000, "same_site": "none"},
        })
    );
    assert_eq!(unmanaged["kernel"]["default_engine"], json!("coraza"));
    assert_eq!(
        unmanaged["proxy"]["listeners"][0]["proxy_protocol"],
        json!({"trusted_cidrs": ["10.0.0.0/8"]})
    );
    assert_eq!(
        (
            &unmanaged["admin"]["control"],
            &unmanaged["admin"]["crs_dir"]
        ),
        (&json!(true), &Value::Null)
    );
    // A file that is refused is not shown.
    fs::write(&path, b"{}").unwrap();
    let refused = rig.get(Op::Config, "/api/config");
    assert_eq!(
        (refused.status, &refused.body["error"]),
        (
            StatusCode::CONFLICT,
            &json!("configuration has a missing key")
        )
    );
}

/// Writes the main file of `fixture` without `managed`, with its own routing and an `admin` without `crs_dir`.
fn fixture_without_managed(fixture: &crate::managed::store::tests::Fixture) {
    fixture.main_file(|m| {
        m.as_object_mut().unwrap().remove("managed");
        m["forward"]["upstreams"] = json!({"app": {
            "servers": [{"address": "127.0.0.1:9000", "weight": 1, "max_fails": 1, "fail_timeout_ms": 1000, "backup": false}],
            "tls": {"ca_file": "/etc/tukuyomi/ca.pem", "server_name": "app.test"},
            "engine": "coraza",
            "balance": "hash", "hash_policy": "header", "hash_key": "X-User",
            "health": {"path": "/healthz", "interval_ms": 2000},
            "sticky": {"ttl_ms": 60000, "same_site": "none"},
        }});
        m["kernel"]["default_engine"] = json!("coraza");
        m["expose_waf_debug_headers"] = json!(false);
        m["reputation"] = json!(true);
        m["reputation_store"] =
            json!({"dir": "/var/lib/tukuyomi-reputation", "exempt_cidrs": ["198.51.100.40/32"]});
        m["proxy"]["listeners"][0]["proxy_protocol"] = json!({"trusted_cidrs": ["10.0.0.0/8"]});
        m["forward"]["routes"] = json!([]);
        m["forward"]["default_upstream"] = json!("app");
        m["admin"] = json!({
            "listen": "127.0.0.1:9180", "control": "/run/tukuyomi/admin.sock",
            "store": {"kind": "file", "dir": "/var/lib/tukuyomi/admin"}, "origin": "https://admin.test",
            "trusted_proxies": [], "mfa": "optional", "session_idle_ms": 600_000, "session_total_ms": 3_600_000,
        });
    });
}

#[test]
fn the_notifications_are_shown_by_their_numbers_and_the_form_and_a_path_of_theirs_is_true_or_null()
{
    let rig = rig(false);
    let path = rig.fixture.root().join("config.json");
    let mut file: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    file["status"] = json!({"listen": "127.0.0.1:9180"});
    file["notifications"] = json!({
        "dir": "/var/lib/tukuyomi-notifications",
        "active": 100,
        "escalated": 500,
        "webhook": {
            "format": "slack",
            "url_file": "/etc/tukuyomi-notifications/webhook.url",
            "ca_file": "/etc/tukuyomi-notifications/roots.pem",
        },
    });
    fs::write(&path, file.to_string()).unwrap();
    let answer = rig.get(Op::Config, "/api/config");
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    // The numbers that are written are shown, the ones that are left out are not made up, and a path is `true`.
    assert_eq!(
        answer.body["notifications"],
        json!({
            "dir": true,
            "active": 100,
            "escalated": 500,
            "webhook": {"format": "slack", "url_file": true, "ca_file": true, "secret_file": null},
        })
    );
    let text = answer.body.to_string();
    assert!(!text.contains("tukuyomi-notifications"));
}

#[test]
fn the_feed_of_the_reputation_store_is_shown_with_its_paths_as_true_and_left_out_it_is_not_shown() {
    let rig = rig(false);
    let path = rig.fixture.root().join("config.json");
    let mut file: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    file["reputation_store"] = json!({"dir": "/var/lib/tukuyomi-reputation"});
    fs::write(&path, file.to_string()).unwrap();
    let answer = rig.get(Op::Config, "/api/config");
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(answer.body["reputation_store"], json!({"dir": true}));
    file["reputation_store"]["feed"] = json!({
        "url_file": "/etc/tukuyomi-reputation/feed.url",
        "ca_file": "/etc/tukuyomi-reputation/roots.pem",
    });
    fs::write(&path, file.to_string()).unwrap();
    let answer = rig.get(Op::Config, "/api/config");
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert_eq!(
        answer.body["reputation_store"],
        json!({"dir": true, "feed": {"url_file": true, "ca_file": true}})
    );
    assert!(!answer.body.to_string().contains("tukuyomi-reputation"));
}

#[test]
fn the_capture_is_shown_by_its_numbers_and_the_names_that_are_written_and_its_dir_is_true() {
    let rig = rig(false);
    let path = rig.fixture.root().join("config.json");
    let mut file: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    file["capture"] = json!({
        "dir": "/var/lib/tukuyomi-capture",
        "file_bytes": 4_194_304,
        "files": 4,
        "queue_bytes": 8_388_608,
        "body_bytes": 16_384,
        "requests": "judged",
        "redact_headers": ["cookie"],
    });
    fs::write(&path, file.to_string()).unwrap();
    let answer = rig.get(Op::Config, "/api/config");
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    // What is written is shown and what is left out is not made up; the directory is `true`.
    assert_eq!(
        answer.body["capture"],
        json!({
            "dir": true,
            "file_bytes": 4_194_304,
            "files": 4,
            "queue_bytes": 8_388_608,
            "body_bytes": 16_384,
            "requests": "judged",
            "redact_headers": ["cookie"],
        })
    );
    assert!(!answer.body.to_string().contains("tukuyomi-capture"));
    // Left out, the key is not shown.
    file.as_object_mut().unwrap().remove("capture");
    fs::write(&path, file.to_string()).unwrap();
    let answer = rig.get(Op::Config, "/api/config");
    assert!(answer.body.get("capture").is_none(), "{}", answer.body);
}
