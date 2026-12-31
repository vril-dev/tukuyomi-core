use serde_json::{Value, json};

use super::*;
use crate::admin::managed::Op;
use crate::admin::managed::routes::tests::{Rig, bare_version, rig, rig_with};
use crate::rules::bundle::{hex, sha256};
use std::sync::atomic::Ordering;

fn save(rig: &Rig, body: &Value) -> Answer {
    rig.call(Op::Save, "POST", "/api/managed/save", &body.to_string())
}

/// A version that is not the one that the rig has chosen: its route differs.
fn another() -> Value {
    let mut version = bare_version();
    version["routes"] = json!([{"path": "/app", "upstream": "app"}]);
    version
}

fn actions(rig: &Rig) -> Vec<(Value, Value, Value)> {
    rig.audit()
        .into_iter()
        .map(|line| {
            (
                line["action"].clone(),
                line["result"].clone(),
                line["target"].clone(),
            )
        })
        .collect()
}

#[test]
fn a_version_is_saved_after_the_audit_and_nothing_is_put_in_force() {
    let rig = rig(true);
    let version = another();
    let name = hex(&sha256(&serde_json::to_vec(&version).unwrap()));
    // `expect` may be any value, or left out: the saving does not look at what is chosen.
    for expect in [json!(hex(&rig.first)), json!("not a version"), Value::Null] {
        let mut body = json!({"version": version, "files": []});
        if !expect.is_null() {
            body["expect"] = expect;
        }
        let answer = save(&rig, &body);
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        assert_eq!(answer.body["version"], json!(name));
    }
    // The first call made it, the others found it.
    let store = rig.fixture.store();
    assert_eq!(
        store
            .version(sha256(&serde_json::to_vec(&version).unwrap()))
            .unwrap(),
        serde_json::to_vec(&version).unwrap()
    );
    // The store still chooses the first version, the proxy was not asked to take anything and no job ran.
    assert_eq!(store.current(), Ok(Some(rig.first)));
    assert!(rig.proxy().orders.lock().unwrap().is_empty());
    assert_eq!(
        rig.get(Op::Job, "/api/managed/job").body["job"],
        Value::Null
    );
    let target = json!(name);
    assert_eq!(
        actions(&rig),
        vec![(json!("managed-save"), json!("ok"), target); 3]
    );
}

#[test]
fn what_the_audit_log_does_not_take_is_not_saved_and_a_refused_body_is_not_audited() {
    let rig = rig(true);
    let before = rig.entries("versions");
    let body = json!({"version": another(), "files": []});
    rig.audit_fails.store(true, Ordering::SeqCst);
    let answer = save(&rig, &body);
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(rig.entries("versions"), before);
    rig.audit_fails.store(false, Ordering::SeqCst);
    // A body that is not the JSON of the route, a key that it does not know, and a version that is not one.
    for text in [
        "not json".to_owned(),
        json!({"version": another(), "files": [], "extra": 1}).to_string(),
        json!({"version": {"sites": []}, "files": []}).to_string(),
        json!({"files": []}).to_string(),
    ] {
        let answer = rig.call(Op::Save, "POST", "/api/managed/save", &text);
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{text}");
    }
    assert_eq!(rig.entries("versions"), before);
    assert!(rig.audit().is_empty());
    // The seat of the check is given back, and the right to change too: the next request is not turned away.
    assert_eq!(save(&rig, &body).status, StatusCode::OK);
}

#[test]
fn a_configuration_without_managed_has_nothing_to_save_into() {
    let rig = rig_with(true, false);
    let answer = save(&rig, &json!({"version": another(), "files": []}));
    assert_eq!(answer.status, StatusCode::CONFLICT);
    assert_eq!(
        answer.body["error"],
        json!("the configuration has no managed object")
    );
    assert!(rig.audit().is_empty());
}
