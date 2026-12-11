use super::*;
use crate::rules::trial::Failed;
use std::path::PathBuf;

fn body(text: &str) -> Body {
    serde_json::from_str(text).unwrap()
}

fn new_of(request: Request) -> Uploads {
    match request.source {
        Source::New(uploads) => uploads,
        Source::Derive(_) => panic!("a request from a base"),
    }
}

fn derived_of(text: &str) -> derive::Request {
    match body(text)
        .request(Some(Path::new("/crs")), Engine::Coraza)
        .unwrap()
        .source
    {
        Source::Derive(request) => request,
        Source::New(_) => panic!("a new generation"),
    }
}

const BASE: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn refusal(text: &str, crs_dir: Option<&Path>) -> (&'static str, Option<OsString>) {
    match body(text).request(crs_dir, Engine::Coraza) {
        Err(e) => (e.reason, e.subject),
        Ok(_) => panic!("accepted"),
    }
}

#[test]
fn the_body_makes_the_uploads_and_the_options_of_rules_import() {
    let request = body(
        r#"{"rules":[{"name":"a.conf","data":"YQo="}],"data":[{"name":"l.data","data":"b25lCg=="}],
            "crs":true,"crs_off":["X.conf"],"routes":[{"path":"/api/generations","action":"bypass"}],
            "detect_only":true,"accept_block":true}"#,
    )
    .request(Some(Path::new("/crs")), Engine::Coraza)
    .unwrap();
    assert!(request.accept_block);
    let uploads = new_of(request);
    assert_eq!(uploads.crs.as_deref(), Some(Path::new("/crs")));
    assert_eq!(uploads.crs_off, [OsString::from("X.conf")]);
    assert_eq!(
        uploads.rules,
        [Upload {
            name: "a.conf".to_owned(),
            data: b"a\n".to_vec()
        }]
    );
    assert_eq!(uploads.data[0].data, b"one\n");
    assert_eq!(uploads.mode, Mode::Detect);
    let routes: Value = serde_json::from_slice(&uploads.routes.unwrap()).unwrap();
    assert_eq!(routes[0]["path"], "/api/generations");
    // Every key may be left out.
    let empty = body("{}").request(None, Engine::Coraza).unwrap();
    assert!(!empty.accept_block);
    let empty = new_of(empty);
    assert_eq!((empty.crs, empty.mode), (None, Mode::Block));
}

#[test]
fn a_body_is_refused_for_a_key_it_may_not_have_a_crs_that_is_not_configured_or_a_file_that_is_not_base64()
 {
    assert!(serde_json::from_str::<Body>(r#"{"crs_dir":"/etc"}"#).is_err());
    assert!(
        serde_json::from_str::<Body>(r#"{"rules":[{"name":"a","data":"","path":"/x"}]}"#).is_err()
    );
    assert_eq!(
        refusal(r#"{"crs":true}"#, None).0,
        "the CRS is asked for but admin.crs_dir is not set"
    );
    assert_eq!(
        refusal(r#"{"rules":[{"name":"a.conf","data":"YQo"}]}"#, None),
        (
            "an input file is not base64 (the standard alphabet, with padding)",
            Some(OsString::from("a.conf"))
        )
    );
    let big = "A".repeat(ENCODED_MAX + 4);
    assert_eq!(
        refusal(
            &format!(r#"{{"rules":[{{"name":"big.conf","data":"{big}"}}]}}"#),
            None
        )
        .0,
        "an input file is over 2 MiB"
    );
    let part = r#"{"name":"a.conf","data":""}"#;
    let parts = vec![part; 129].join(",");
    assert_eq!(
        refusal(&format!(r#"{{"rules":[{parts}]}}"#), None).0,
        "the request has more than 128 files"
    );
    let off = vec![r#""X.conf""#; 129].join(",");
    assert_eq!(
        refusal(&format!(r#"{{"crs_off":[{off}]}}"#), None).0,
        "the request turns off more than 128 files of the CRS"
    );
}

#[test]
fn a_body_with_a_base_is_an_edit_or_an_upgrade_and_each_kind_takes_its_own_keys() {
    let edit = derived_of(&format!(
        r#"{{"base":"{BASE}","put":[{{"path":"rules/a.conf","data":"YQo="}}],"remove":["rules/b.conf"],
            "load":["rules/a.conf"],"routes":[],"detect_only":false}}"#
    ));
    assert_eq!(edit.base, Fingerprint::from_hex(BASE.as_bytes()).unwrap());
    assert_eq!(edit.engine, None);
    let expected = Edit::new(
        vec![("rules/a.conf".to_owned(), b"a\n".to_vec())],
        vec!["rules/b.conf".to_owned()],
        Some(vec!["rules/a.conf".to_owned()]),
        Some(b"[]".to_vec()),
        Some(Mode::Block),
    )
    .unwrap();
    assert_eq!(edit.change, Change::Edit(expected));
    let upgrade = derived_of(&format!(
        r#"{{"base":"{BASE}","crs":true,"crs_off":["X.conf"],"engine":"modsecurity"}}"#
    ));
    assert_eq!(upgrade.engine, Some(Engine::ModSecurity));
    let expected = Upgrade {
        crs: PathBuf::from("/crs"),
        crs_off: vec![OsString::from("X.conf")],
    };
    assert_eq!(upgrade.change, Change::Upgrade(expected));

    let reason = |text: &str, crs_dir: Option<&Path>| refusal(text, crs_dir).0;
    let crs = Some(Path::new("/crs"));
    let part = r#"[{"name":"a.conf","data":""}]"#;
    let with = |keys: &str| format!(r#"{{"base":"{BASE}",{keys}}}"#);
    // The form of the base, and the keys that a kind does not take.
    for bad in [&BASE[1..], &BASE.to_uppercase(), "", "zz"] {
        let text = format!(r#"{{"base":"{bad}"}}"#);
        assert_eq!(
            reason(&text, crs),
            "base is not 64 lowercase hexadecimal digits"
        );
    }
    for keys in [
        r#""put":[{"path":"rules/a.conf","data":""}]"#,
        r#""remove":["rules/a.conf"]"#,
        r#""load":[]"#,
    ] {
        assert_eq!(
            reason(&format!("{{{keys}}}"), crs),
            "put, remove and load need base",
            "{keys}"
        );
    }
    for key in ["rules", "data", "rules_before"] {
        assert_eq!(
            reason(&with(&format!(r#""{key}":{part}"#)), crs),
            "rules, data and rules_before cannot be given with base",
            "{key}"
        );
    }
    assert_eq!(
        reason(&with(r#""crs_off":["X.conf"]"#), crs),
        "a file of the CRS is turned off but no CRS is given"
    );
    // An upgrade changes nothing else.
    for keys in [
        r#""put":[{"path":"rules/a.conf","data":""}]"#,
        r#""remove":["rules/a.conf"]"#,
        r#""load":["rules/a.conf"]"#,
        r#""routes":[]"#,
        r#""detect_only":false"#,
    ] {
        assert_eq!(
            reason(&with(&format!(r#""crs":true,{keys}"#)), crs),
            "a CRS upgrade takes no put, remove, load, routes or detect_only",
            "{keys}"
        );
    }
    assert_eq!(
        reason(&with(r#""crs":true"#), None),
        "the CRS is asked for but admin.crs_dir is not set"
    );
    // The counts come before anything is decoded or looked at.
    let many = |key: &str, one: &str| {
        format!(
            r#"{{"base":"{BASE}","{key}":[{}]}}"#,
            vec![one; 129].join(",")
        )
    };
    for (key, one) in [
        ("put", r#"{"path":"rules/a.conf","data":"!"}"#),
        ("remove", r#""rules/a.conf""#),
        ("load", r#""rules/a.conf""#),
    ] {
        assert_eq!(
            reason(&many(key, one), crs),
            "the request has more than 128 entries in put, remove or load",
            "{key}"
        );
    }
    let (rules, before) = (
        vec![r#"{"name":"a","data":"!"}"#; 100],
        vec![r#"{"name":"b","data":"!"}"#; 29],
    );
    let text = format!(
        r#"{{"rules":[{}],"rules_before":[{}]}}"#,
        rules.join(","),
        before.join(",")
    );
    assert_eq!(reason(&text, None), "the request has more than 128 files");
}

#[test]
fn a_key_that_is_there_has_a_value_and_null_is_not_taken_for_a_key_that_is_left_out() {
    // serde refuses `null` for these before the request is made.
    for key in [
        "engine",
        "detect_only",
        "base",
        "load",
        "rules_before",
        "put",
        "remove",
        "rules",
        "crs",
    ] {
        let text = format!(r#"{{"{key}":null}}"#);
        assert!(serde_json::from_str::<Body>(&text).is_err(), "{key}");
    }
    // `routes: null` is a routes file that is not an array, for a new generation and for an edit alike.
    let new = body(r#"{"routes":null}"#)
        .request(None, Engine::Coraza)
        .unwrap();
    assert_eq!(new_of(new).routes, Some(b"null".to_vec()));
    let edit = format!(r#"{{"base":"{BASE}","routes":null}}"#);
    assert_eq!(
        refusal(&edit, None),
        (
            "the routes file is not a JSON array of routes of the expected form",
            Some(OsString::from("routes"))
        )
    );
}

#[test]
fn the_report_of_a_trial_shows_what_it_accepted_or_why_it_failed_and_what_the_inspector_said() {
    let accepted = Finish {
        result: Ok(vec![Accepted::Block {
            probe: "GET /",
            phase: 2,
            rule_id: 942_100,
            status: 403,
        }]),
        detail: Some(b"bad\xff\n".to_vec()),
        clean: true,
    };
    let shown = report(&accepted);
    assert_eq!(shown["passed"], true);
    assert_eq!(shown["accepted"][0]["kind"], "block");
    assert_eq!(shown["accepted"][0]["rule"], 942_100);
    assert_eq!(shown["detail"], escaped(b"bad\xff"));
    assert_ne!(shown["detail"], "bad\u{fffd}");
    let failed = Finish {
        result: Err(Failed::NotReady),
        detail: None,
        clean: true,
    };
    let shown = report(&failed);
    assert_eq!(shown["passed"], false);
    assert_eq!(shown["failure"], describe(&Failed::NotReady));
    let unclean = Finish {
        result: Ok(Vec::new()),
        detail: None,
        clean: false,
    };
    assert_eq!(report(&unclean)["passed"], false);
}
