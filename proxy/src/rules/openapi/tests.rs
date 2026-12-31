//! The key points of `rules openapi`: the text of the rules, what is refused and what is not checked, the numbers, the
//! escaping, the expressions of a pattern and of the scope. What the engines do with the rules is the matter of the
//! acceptance run (a real proxy with both inspectors and the CRS); nothing here starts one.

use regex_automata::Input;
use regex_automata::dfa::{Automaton, dense};
use tukuyomi_kernel::Engine;

use super::read::{json, pattern};
use super::*;

const SMALL: &str = include_str!("testdata/small.json");
const GOLDEN_CORAZA: &str = include_str!("testdata/small.coraza.conf");
const GOLDEN_MODSECURITY: &str = include_str!("testdata/small.modsecurity.conf");

fn options(engine: Engine, block: bool) -> Options {
    Options {
        hosts: vec!["api.example.test".to_owned()],
        prefix: "/api/v1".to_owned(),
        name: "api".to_owned(),
        engine,
        block,
        id_base: 60_000,
    }
}

fn make(document: &str) -> Result<Output, Refusal> {
    generate(document.as_bytes(), &options(Engine::Coraza, false), None)
}

fn refused(document: &str) -> String {
    make(document).expect_err("refused").0
}

/// The text of what is not checked, in one string.
fn unchecked(document: &str) -> String {
    make(document).expect("made").unenforced.join("\n")
}

/// A document with one operation: `{parameters}` is the list of its parameters, `{extra}` is more of the operation.
fn one(parameters: &str, extra: &str) -> String {
    format!(
        r#"{{"openapi":"3.0.3","paths":{{"/a/{{id}}":{{"get":{{"parameters":[{{"name":"id","in":"path","required":true,"schema":{{"type":"string"}}}}{parameters}]{extra}}}}}}}}}"#
    )
}

fn golden(name: &str, text: &str, expected: &str) {
    if std::env::var_os("OPENAPI_GOLDEN").is_some() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/rules/openapi/testdata")
            .join(name);
        std::fs::write(path, text).unwrap();
        return;
    }
    assert!(
        text == expected,
        "{name} differs from the golden text; run the tests with OPENAPI_GOLDEN=1 to write it, and read the difference"
    );
}

#[test]
fn the_rules_of_a_small_document_are_as_the_golden_text_for_each_engine() {
    let coraza = generate(SMALL.as_bytes(), &options(Engine::Coraza, true), None).unwrap();
    let modsecurity =
        generate(SMALL.as_bytes(), &options(Engine::ModSecurity, true), None).unwrap();
    golden("small.coraza.conf", &coraza.conf, GOLDEN_CORAZA);
    golden(
        "small.modsecurity.conf",
        &modsecurity.conf,
        GOLDEN_MODSECURITY,
    );
    // Only Coraza has the schema of a body: a file, and a rule that reads it.
    assert_eq!(coraza.schemas.len(), 1);
    assert!(
        coraza
            .conf
            .contains("@validateSchema rules/openapi-api-1.json")
    );
    assert!(modsecurity.schemas.is_empty());
    assert!(!modsecurity.conf.contains("validateSchema"));
    assert_eq!(coraza.conf_name, "openapi-api-coraza.conf");
    assert_eq!(modsecurity.conf_name, "openapi-api-modsecurity.conf");
    // The two engines have the same numbers for the same checks, from one table.
    let id = |text: &str| {
        text.lines()
            .find(|l| l.contains("GET /pets|query:limit:type"))
            .map(str::to_owned)
    };
    assert!(id(&coraza.table).is_some());
    let again = generate(
        SMALL.as_bytes(),
        &options(Engine::ModSecurity, true),
        Some(coraza.table.as_bytes()),
    )
    .unwrap();
    assert_eq!(id(&again.table), id(&coraza.table));
    assert!(
        again.table.contains("body:schema"),
        "the check of the schema stays in the table for the other engine"
    );
}

#[test]
fn a_detect_file_only_logs_and_a_block_file_stops() {
    let detect = generate(SMALL.as_bytes(), &options(Engine::Coraza, false), None)
        .unwrap()
        .conf;
    let block = generate(SMALL.as_bytes(), &options(Engine::Coraza, true), None)
        .unwrap()
        .conf;
    assert!(!detect.contains("deny"));
    assert!(detect.contains("pass,log"));
    assert!(block.contains("deny,status:404,log"));
    assert!(block.contains("deny,status:405,log"));
    assert!(block.contains("deny,status:415,log"));
}

#[test]
fn the_rules_hold_no_word_of_the_document_and_no_byte_outside_ascii() {
    let out = generate(SMALL.as_bytes(), &options(Engine::Coraza, true), None).unwrap();
    for text in [out.conf.as_str(), out.table.as_str(), out.report.as_str()] {
        assert!(
            text.bytes()
                .all(|b| b == b'\n' || (0x20..=0x7e).contains(&b))
        );
    }
    let lower = out.conf.to_ascii_lowercase();
    // The words that the checks of the inspectors look for are in no rule, except the `skipAfter` of the file itself.
    for word in [
        "setenv",
        "reserved_body_cut",
        "@rbl",
        "exec:",
        "ctl:",
        "@inspectfile",
        "%{json",
    ] {
        assert!(!lower.contains(word), "{word}");
    }
    assert!(lower.matches("skipafter").count() == lower.matches("skipafter:oas_api_").count());
    // The quote of a value is the escape of one byte, not a quote.
    assert!(out.conf.contains("\\x{22}"));
    for line in out
        .conf
        .lines()
        .filter(|l| l.starts_with("SecRule") || l.starts_with("    SecRule"))
    {
        assert_eq!(line.matches('"').count() % 2, 0, "{line}");
    }
}

#[test]
fn text_that_does_not_fit_a_rule_is_refused_or_left_unchecked() {
    // A byte of a value that is not 0x20 to 0x7e.
    assert!(
        unchecked(&one(
            r#",{"name":"k","in":"query","schema":{"type":"string","enum":["caf\u00e9"]}}"#,
            ""
        ))
        .contains("0x20 to 0x7e")
    );
    // A name of a parameter that a rule cannot write as a variable: allowed, and nothing of its value checked.
    let text = unchecked(&one(
        r#",{"name":"a[0]","in":"query","required":true,"schema":{"type":"integer"}}"#,
        "",
    ));
    assert!(text.contains("cannot be written as a variable"));
    let out = make(&one(
        r#",{"name":"a[0]","in":"query","schema":{"type":"integer"}}"#,
        "",
    ))
    .unwrap();
    assert!(
        out.conf.contains("\\x{61}\\x{5b}\\x{30}\\x{5d}"),
        "the name is still allowed in the query"
    );
    // A name that is not a name of a header: refused as a name with a byte outside ASCII.
    assert!(
        refused(&one(
            r#",{"name":"x\u3042","in":"header","schema":{"type":"string"}}"#,
            ""
        ))
        .contains("0x20 to 0x7e")
    );
    // Names that a selector cannot tell apart.
    assert!(refused(&one(r#",{"name":"a.b","in":"query","schema":{"type":"string"}},{"name":"a_b","in":"query","schema":{"type":"string"}}"#, "")).contains("cannot tell apart"));
    assert!(refused(&one(r#",{"name":"Id","in":"query","schema":{"type":"string"}},{"name":"id","in":"query","schema":{"type":"string"}}"#, "")).contains("cannot tell apart"));
}

#[test]
fn what_the_document_declares_and_no_rule_checks_is_named() {
    let text = unchecked(&one(
        r#",{"name":"p","in":"query","schema":{"type":"string","pattern":"^(?=a)a$","minLength":2}},{"name":"m","in":"query","schema":{"type":"number","multipleOf":2}},{"name":"u","in":"query","schema":{"type":"array","items":{"type":"string"},"uniqueItems":true}},{"name":"o","in":"query","style":"deepObject","schema":{"type":"object"}},{"name":"z","in":"query","schema":{"type":"string","typo":1}}"#,
        "",
    ));
    for part in [
        "pattern:",
        "multipleOf",
        "uniqueItems",
        "deepObject",
        "the keyword typo",
    ] {
        assert!(text.contains(part), "{part} in {text}");
    }
    // A keyword of a body that is not on the list takes no part in the check, so it is said.
    let body = r#""requestBody":{"content":{"application/json":{"schema":{"type":"object","propertees":{}}}}}"#;
    assert!(unchecked(&one("", &format!(",{body}"))).contains("the keyword propertees"));
    // A body that no request can reach.
    let octet =
        r#""requestBody":{"content":{"application/octet-stream":{"schema":{"type":"string"}}}}"#;
    assert!(unchecked(&one("", &format!(",{octet}"))).contains("415"));
    // Left out by design and not an error: cookies, a format, security.
    let ok = make(&one(r#",{"name":"c","in":"cookie","schema":{"type":"string"}},{"name":"e","in":"query","schema":{"type":"string","format":"email"}}"#, r#","security":[{"k":[]}]"#)).unwrap();
    assert!(ok.unenforced.is_empty());
    assert!(ok.report.contains("cookie parameter") && ok.report.contains("format email"));
}

#[test]
fn references_are_followed_only_inside_the_document_and_only_so_far() {
    for reference in [
        "http://example.test/a.json#/x",
        "other.json#/components/schemas/A",
        "#/paths",
        "#/components/schemas/Missing",
        "#/components/schemas/a/b",
    ] {
        let doc = one(
            "",
            &format!(
                r##","requestBody":{{"content":{{"application/json":{{"schema":{{"$ref":"{reference}"}}}}}}}}"##
            ),
        );
        assert!(refused(&doc).contains("reference"), "{reference}");
    }
    // A chain of 16 references is followed; one more is not. A schema that refers to itself is written once.
    let chain = |n: usize| {
        let mut schemas = String::new();
        for i in 0..n {
            schemas.push_str(&format!(
                r##""S{i}":{{"$ref":"#/components/schemas/S{}"}},"##,
                i + 1
            ));
        }
        format!(
            r##"{{"openapi":"3.0.3","paths":{{"/a":{{"get":{{"parameters":[{{"name":"q","in":"query","schema":{{"$ref":"#/components/schemas/S0"}}}}]}}}}}},"components":{{"schemas":{{{schemas}"S{n}":{{"type":"integer"}}}}}}}}"##
        )
    };
    assert!(make(&chain(15)).unwrap().unenforced.is_empty());
    assert!(unchecked(&chain(16)).contains("chain of references"));
    let cyclic = r##"{"openapi":"3.0.3","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/T"}}}}}}},"components":{"schemas":{"T":{"type":"object","properties":{"c":{"type":"array","items":{"$ref":"#/components/schemas/T"}}}}}}}"##;
    let out = make(cyclic).unwrap();
    assert_eq!(out.schemas[0].1.matches("\"T\":{").count(), 1);
    assert!(out.schemas[0].1.contains("\"$ref\":\"#/$defs/T\""));
}

#[test]
fn the_limits_of_the_document_are_checked_at_the_limit_and_one_past() {
    // Operations: 500 are taken, 501 are not.
    let paths = |n: usize| {
        let items: Vec<String> = (0..n)
            .map(|i| format!(r#""/p{i}":{{"get":{{}}}}"#))
            .collect();
        format!(r#"{{"openapi":"3.1.0","paths":{{{}}}}}"#, items.join(","))
    };
    assert_eq!(make(&paths(500)).unwrap().operations, 500);
    assert!(refused(&paths(501)).contains("more than 500 operations"));
    // Parameters of one operation: 32 and 33.
    let many = |n: usize| {
        let list: Vec<String> = (0..n)
            .map(|i| format!(r#"{{"name":"q{i}","in":"query","schema":{{"type":"string"}}}}"#))
            .collect();
        format!(
            r#"{{"openapi":"3.0.3","paths":{{"/a":{{"get":{{"parameters":[{}]}}}}}}}}"#,
            list.join(",")
        )
    };
    assert!(make(&many(32)).is_ok());
    assert!(refused(&many(33)).contains("more than 32 parameters"));
    // Nesting: 64 levels of arrays and objects are read, 65 are not.
    let deep = |n: usize| {
        format!(
            r#"{{"openapi":"3.0.3","paths":{{}},"x-a":{}{}}}"#,
            "[".repeat(n - 2),
            "]".repeat(n - 2)
        )
    };
    assert!(
        !refused(&deep(65)).contains("nesting"),
        "paths is empty, which is the reason here"
    );
    assert!(refused(&deep(66)).contains("too deep"));
    // Size: 4 MiB is read, one byte more is not.
    let padded = |n: usize| {
        let head = r#"{"openapi":"3.0.3","paths":{"/a":{"get":{}}}}"#;
        format!("{head}{}", " ".repeat(n - head.len()))
    };
    assert!(make(&padded(4 << 20)).is_ok());
    assert!(refused(&padded((4 << 20) + 1)).contains("4 MiB"));
    // An enumeration of 64 values is checked, 65 are not (and it is said).
    let values = |n: usize| {
        (0..n)
            .map(|i| format!(r#""v{i}""#))
            .collect::<Vec<_>>()
            .join(",")
    };
    let enumeration = |n: usize| {
        one(
            &format!(
                r#",{{"name":"e","in":"query","schema":{{"type":"string","enum":[{}]}}}}"#,
                values(n)
            ),
            "",
        )
    };
    assert!(make(&enumeration(64)).unwrap().unenforced.is_empty());
    assert!(unchecked(&enumeration(65)).contains("more than 64"));
}

#[test]
fn a_document_is_refused_when_it_cannot_be_read_in_one_way() {
    assert!(refused("not json").contains("not JSON"));
    assert!(refused("\u{feff}{}").contains("not JSON"));
    assert!(refused(r#"{"openapi":"3.0.3","paths":{"/a":{"get":{},"get":{}}}}"#).contains("twice"));
    assert!(
        refused(r#"{"swagger":"2.0","paths":{"/a":{"get":{}}}}"#)
            .contains("not OpenAPI 3.0 or 3.1")
    );
    assert!(
        refused(r#"{"openapi":"3.2.0","paths":{"/a":{"get":{}}}}"#)
            .contains("not OpenAPI 3.0 or 3.1")
    );
    assert!(refused(r#"{"openapi":"3.0.3","paths":{}}"#).contains("no operation"));
    assert!(
        refused(r##"{"openapi":"3.0.3","paths":{"/a":{"$ref":"#/x"}}}"##).contains("path item")
    );
    assert!(refused(r#"{"openapi":"3.0.3","paths":{"/a":{"get":{"parameters":[{"name":"q","in":"query"},{"name":"q","in":"query"}]}}}}"#).contains("twice"));
    // The text that is not in a message as it is: a name with a control character and a long name.
    assert!(!refused("{\"openapi\":\"3.0.3\",\"paths\":{\"/a\":{\"get\":{\"parameters\":[{\"name\":\"a\\u0007b\",\"in\":\"query\",\"schema\":{\"type\":1},\"x\":1}]}}},\"x\":\"\\u0007\",\"x\":0}").bytes().any(|b| b < 0x20));
}

#[test]
fn the_templates_of_paths_are_ordered_and_refused_by_what_they_match() {
    let paths = |list: &[&str]| {
        let items: Vec<String> = list
            .iter()
            .map(|p| format!(r#""{p}":{{"get":{{}}}}"#))
            .collect();
        format!(r#"{{"openapi":"3.0.3","paths":{{{}}}}}"#, items.join(","))
    };
    // A concrete path, a suffix and a parameter of the same place: the more exact comes first in the file.
    let out = make(&paths(&[
        "/u/{id}",
        "/u/{id}.json",
        "/u/me",
        "/u/{id}:renew",
    ]))
    .unwrap();
    let at = |what: &str| out.conf.find(what).unwrap_or_else(|| panic!("{what}"));
    let literal = |text: &str| {
        text.bytes()
            .map(|b| format!("\\x{{{b:02x}}}"))
            .collect::<String>()
    };
    let plain = at("[^\\x{2f}]+\\z\" \"id:");
    assert!(at(&format!("{}\\z", literal("/api/v1/u/me"))) < plain);
    assert!(at("[^\\x{2f}]+\\x{2e}\\x{6a}") < plain);
    assert!(at("[^\\x{2f}]+\\x{3a}\\x{72}") < plain);
    for (list, why) in [
        (&["/a/{x}", "/a/{y}"][..], "same path"),
        (&["/a/{x}/c", "/a/b/{y}"], "neither is the more exact"),
        (&["/a/{x}.json", "/a/x{y}"], "neither is the more exact"),
        (&["/a/{x}{y}"], "more than one parameter"),
        (&["/a/{x"], "alone"),
        (&["/a//b"], "empty segment"),
        (&["/a/../b"], "segment that is . or .."),
        (&["/a/b%2fc"], "not allowed"),
        (&["/a/b;c"], "not allowed"),
        (&["/a/{x}/{x}"], "twice"),
        (&["a"], "start with /"),
    ] {
        assert!(
            refused(&paths(list)).contains(why),
            "{list:?}: {}",
            refused(&paths(list))
        );
    }
    // A path that ends in `/` is its own path; the template of the root is the prefix and a `/`.
    assert!(make(&paths(&["/a/", "/a", "/"])).is_ok());
}

#[test]
fn the_numbers_of_the_checks_stay_when_the_document_changes() {
    let first = generate(SMALL.as_bytes(), &options(Engine::Coraza, false), None).unwrap();
    let again = generate(
        SMALL.as_bytes(),
        &options(Engine::Coraza, false),
        Some(first.table.as_bytes()),
    )
    .unwrap();
    assert_eq!(
        first.conf, again.conf,
        "the same document and the same table make the same file"
    );
    assert_eq!(first.table, again.table);
    // An operation that is added takes new numbers; the others keep theirs. One that is taken away is retired.
    let more = SMALL.replace(r#""/pets/mine": {"get": {}},"#, r#""/pets/mine": {"get": {}}, "/zebras": {"get": {"parameters": [{"name": "n", "in": "query", "schema": {"type": "integer"}}]}},"#);
    let added = generate(
        more.as_bytes(),
        &options(Engine::Coraza, false),
        Some(first.table.as_bytes()),
    )
    .unwrap();
    let row = |table: &str, key: &str| {
        table
            .lines()
            .find(|l| l.contains("\"check\":") && l.contains(&format!("\"key\":\"{key}\"")))
            .map(str::to_owned)
    };
    for key in [
        "GET /pets|query:limit:type",
        "DELETE /pets/{id}|match",
        "GET /pets/mine|match",
        "path:undeclared",
    ] {
        assert_eq!(row(&first.table, key), row(&added.table, key), "{key}");
    }
    assert!(row(&added.table, "GET /zebras|query:n:type").is_some());
    let less = more.replace(r#""/pets/mine": {"get": {}},"#, "");
    let gone = generate(
        less.as_bytes(),
        &options(Engine::Coraza, false),
        Some(added.table.as_bytes()),
    )
    .unwrap();
    let id_of = |table: &str, key: &str| {
        row(table, key).and_then(|r| {
            r.split("\"id\":")
                .nth(1)
                .map(|s| s.split(',').next().unwrap().to_owned())
        })
    };
    let old = id_of(&first.table, "GET /pets/mine|match").unwrap();
    assert!(row(&gone.table, "GET /pets/mine|match").is_none());
    assert!(
        gone.table.contains(&format!(
            "{{\"id\":{old},\"key\":\"GET /pets/mine|match\"}}"
        )),
        "retired"
    );
    // A number that is retired is not given again, to a new check or to the same check that comes back.
    let back = generate(
        more.as_bytes(),
        &options(Engine::Coraza, false),
        Some(gone.table.as_bytes()),
    )
    .unwrap();
    assert_ne!(id_of(&back.table, "GET /pets/mine|match").unwrap(), old);
    // A table of another name or base is not used.
    let mut other = options(Engine::Coraza, false);
    other.id_base = 70_000;
    assert!(
        generate(SMALL.as_bytes(), &other, Some(first.table.as_bytes()))
            .unwrap_err()
            .0
            .contains("--id-base")
    );
    other = options(Engine::Coraza, false);
    other.name = "other".to_owned();
    assert!(
        generate(SMALL.as_bytes(), &other, Some(first.table.as_bytes()))
            .unwrap_err()
            .0
            .contains("another name")
    );
    assert!(
        generate(
            SMALL.as_bytes(),
            &options(Engine::Coraza, false),
            Some(b"{}")
        )
        .unwrap_err()
        .0
        .contains("cannot be used")
    );
}

#[test]
fn the_range_of_numbers_can_be_full_and_then_it_says_so() {
    let mut table = table::Table::new("api", 60_000);
    let mut last = Ok(0);
    for n in 0..=10_000u32 {
        last = table.id(&format!("k{n}"), "op", "check", 0);
        if last.is_err() {
            assert_eq!(n, 9_900, "from base + 100 to base + 9999");
            break;
        }
    }
    let why = last.unwrap_err().0;
    assert!(
        why.contains("needs more checks")
            && why.contains("--id-base")
            && why.contains("Split the document"),
        "{why}"
    );
    assert!(
        !why.contains("that are gone"),
        "no number is held for a check that is gone: {why}"
    );
    // A table that holds the number of a check that is gone says so, and what a new table does.
    let mut first = table::Table::new("api", 60_000);
    first.id("a", "op", "check", 0).unwrap();
    first.id("b", "op", "check", 0).unwrap();
    let mut second = table::Table::read(first.finish("x").as_bytes(), "api", 60_000).unwrap();
    second.id("a", "op", "check", 0).unwrap();
    let mut third = table::Table::read(second.finish("x").as_bytes(), "api", 60_000).unwrap();
    let why = (0..10_000u32)
        .find_map(|n| third.id(&format!("k{n}"), "op", "check", 0).err())
        .unwrap()
        .0;
    assert!(why.contains("checks that are gone (1)"), "{why}");
}

#[test]
fn schema_files_are_one_for_each_content_and_keep_their_names() {
    let twice = SMALL.replace(r#""/blobs""#, r##""/pets2": {"post": {"requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}}}}}, "/blobs""##);
    let out = generate(twice.as_bytes(), &options(Engine::Coraza, false), None).unwrap();
    assert_eq!(out.schemas.len(), 1, "the same schema is one file");
    // A schema that is gone is a stale file, named for `--remove`.
    let without = twice.replace(
        r##""schema": {"$ref": "#/components/schemas/Pet"}"##,
        r#""schema": {"type": "object"}"#,
    );
    let next = generate(
        without.as_bytes(),
        &options(Engine::Coraza, false),
        Some(out.table.as_bytes()),
    )
    .unwrap();
    assert_eq!(next.schemas[0].0, "openapi-api-2.json");
    assert_eq!(next.stale_schemas, ["openapi-api-1.json"]);
}

#[test]
fn a_body_schema_is_written_from_a_list_of_keywords() {
    let out = generate(SMALL.as_bytes(), &options(Engine::Coraza, false), None).unwrap();
    let schema = &out.schemas[0].1;
    assert!(schema.starts_with("{\"$schema\":\"https://json-schema.org/draft/2020-12/schema\""));
    // 3.0 into 2020-12: nullable is a type with null, the flag of the limit is a limit, a readOnly property is not asked for.
    assert!(schema.contains("\"nick\":{\"type\":[\"string\",\"null\"]}"));
    assert!(schema.contains("\"exclusiveMinimum\":0"));
    assert!(schema.contains("\"required\":[\"name\"]"));
    // A `$ref` is to a schema of the document only, written as one of `$defs`.
    let referred = r##"{"openapi":"3.1.0","paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/A"}}}}}}},"components":{"schemas":{"A":{"type":"object","properties":{"b":{"$ref":"#/components/schemas/B"}}},"B":{"type":"string","format":"date-time","x-extra":1}}}}"##;
    let out = make(referred).unwrap();
    assert!(
        out.schemas[0].1.contains("\"$defs\":{\"A\":{")
            && out.schemas[0].1.contains("\"B\":{\"type\":\"string\"}")
    );
    assert!(!out.schemas[0].1.contains("format"));
}

#[test]
fn the_options_are_checked_before_anything_is_read() {
    let bad = |change: &dyn Fn(&mut Options)| {
        let mut o = options(Engine::Coraza, false);
        change(&mut o);
        o.problem().is_some()
    };
    assert!(!bad(&|_| {}));
    assert!(bad(&|o| o.hosts.clear()));
    assert!(bad(&|o| o.hosts = vec!["a b".to_owned()]));
    assert!(bad(&|o| o.hosts = vec!["a.example.test:80".to_owned()]));
    assert!(bad(&|o| o.hosts = vec!["*".to_owned()]));
    assert!(!bad(
        &|o| o.hosts = vec!["*.example.test".to_owned(), "EXAMPLE.test".to_owned()]
    ));
    assert!(bad(&|o| o.hosts = vec!["a.test".to_owned(); 17]));
    for prefix in [
        "", "api", "/api/", "/a//b", "/a/../b", "/a;b", "/a%2fb", "/a b", "/a\"b",
    ] {
        assert!(bad(&|o| o.prefix = prefix.to_owned()), "{prefix}");
    }
    assert!(!bad(&|o| o.prefix = "/".to_owned()));
    for name in ["", "a b", "a.b", &"a".repeat(33)] {
        assert!(bad(&|o| o.name = name.to_owned()), "{name}");
    }
    for base in [0, 1, 65_000, 100_000] {
        assert!(bad(&|o| o.id_base = base), "{base}");
    }
}

/// Whether the expression of a rule (as written for both engines) matches somewhere in `text`.
fn matches(expression: &str, text: &[u8]) -> bool {
    let mut syntax = regex_automata::util::syntax::Config::new()
        .unicode(false)
        .utf8(false);
    syntax = syntax.multi_line(false);
    let dfa = dense::Builder::new()
        .configure(dense::Config::new().start_kind(regex_automata::dfa::StartKind::Both))
        .syntax(syntax)
        .thompson(regex_automata::nfa::thompson::Config::new().utf8(false))
        .build(expression)
        .unwrap_or_else(|e| panic!("{expression}: {e}"));
    dfa.try_search_fwd(&Input::new(text)).unwrap().is_some()
}

/// The expression between `"!@rx ` or `"@rx ` and the closing quote of the first rule on a line that has `key`.
fn expression(conf: &str, id: &str) -> String {
    let line = conf
        .lines()
        .find(|l| l.contains(&format!("id:{id},")))
        .unwrap_or_else(|| panic!("{id}"));
    let start = line.find("@rx ").unwrap() + 4;
    let end = line[start..].find("\" \"").unwrap() + start;
    line[start..end].to_owned()
}

#[test]
fn every_spelling_that_a_server_could_read_into_the_prefix_is_in_the_scope_and_ordinary_pages_are_not()
 {
    let conf = generate(SMALL.as_bytes(), &options(Engine::Coraza, true), None)
        .unwrap()
        .conf;
    let line = conf.lines().find(|l| l.contains("id:60002,")).unwrap();
    let rest: Vec<&str> = conf
        .lines()
        .skip_while(|l| !l.contains("id:60002,"))
        .take(4)
        .collect();
    let direct = line
        .split("!@rx ")
        .nth(1)
        .unwrap()
        .split("\" \"")
        .next()
        .unwrap()
        .to_owned();
    let cleaned = rest[1]
        .split("!@rx ")
        .nth(1)
        .unwrap()
        .split("\" \"")
        .next()
        .unwrap()
        .to_owned();
    let second = rest[2]
        .split("!@rx ")
        .nth(1)
        .unwrap()
        .split("\" \"")
        .next()
        .unwrap()
        .to_owned();
    let again = conf
        .lines()
        .skip_while(|l| !l.contains("id:60002,"))
        .nth(3)
        .unwrap();
    assert!(again.contains("t:urlDecodeUni,t:normalisePath"), "{again}");
    // `normalise` is what the transformation `normalisePath` does: it takes out `//`, `/./`, and `/dir/../`.
    let normalise = |path: &str| {
        let mut out: Vec<&str> = Vec::new();
        for part in path.split('/').skip(1) {
            match part {
                "" | "." => {}
                ".." => {
                    out.pop();
                }
                other => out.push(other),
            }
        }
        format!("/{}", out.join("/"))
    };
    // `urlDecodeUni` decodes `%XX` once more (the value is decoded once already when the rule reads it).
    let decode = |text: &str| {
        let bytes = text.as_bytes();
        let mut out = String::new();
        let mut at = 0;
        while at < bytes.len() {
            let hex = |b: u8| (b as char).to_digit(16);
            match (
                bytes[at],
                bytes.get(at + 1).and_then(|b| hex(*b)),
                bytes.get(at + 2).and_then(|b| hex(*b)),
            ) {
                (b'%', Some(high), Some(low)) => {
                    out.push(char::from((high * 16 + low) as u8));
                    at += 3;
                }
                (byte, _, _) => {
                    out.push(char::from(byte));
                    at += 1;
                }
            }
        }
        out
    };
    let in_scope = |decoded: &str| {
        matches(&direct, decoded.as_bytes())
            || matches(&cleaned, normalise(decoded).as_bytes())
            || matches(&second, decoded.as_bytes())
            || matches(&cleaned, normalise(&decode(decoded)).as_bytes())
    };
    for spelling in [
        "/api/v1/zzz",
        "/API/V1/zzz",
        "//api/v1/zzz",
        "/api//v1/zzz",
        "/api/./v1/zzz",
        "/x/../api/v1/zzz",
        "/api/v1/../v1/zzz",
        "/api;x=1/v1/zzz",
        "/api/v1;jsessionid=1/zzz",
        "/api;/v1/zzz",
        "/x/..;/api/v1/zzz",
        "/api/v1/..;/v1/zzz",
        "/api\\v1/zzz",
        "/api/v1\0/zzz",
        "/api/v1\t/zzz",
        "/api./v1/zzz",
        "/api/v1./zzz",
        "/api /v1/zzz",
        "/api%2fv1/zzz",
        "/x/%2e%2e/api/v1/zzz",
        "/api%252fv1/zzz",
        "/api/v1",
        "/api/v1/",
        // A letter written as %2561 is %61 once decoded, and a server may decode it once more.
        "/%61pi/v1/secret",
        "/api/%76%31/secret",
        "/x/%2e%2e/%61pi/v1/secret",
    ] {
        assert!(in_scope(spelling), "{spelling:?}");
    }
    for page in [
        "//images/x.png",
        "/shop;jsessionid=1",
        "/shop;jsessionid=1/cart",
        "/static/a b.png",
        "/api/v10/zzz",
        "/apix/v1/zzz",
        "/other//x",
        "/images/a..b",
        "/a/b/../c",
        "/x/./y",
        "/files/a.tar.gz",
        "/api",
        "/api/v2/zzz",
        "/v1/api/zzz",
        "/a;b/c;d",
        "//cdn//lib.js",
        // What the browser sent as %25 is a percent sign, and is not decoded again by a page that has no such name.
        "/search/100%",
        "/files/%41bc",
    ] {
        assert!(!in_scope(page), "{page:?}");
    }
}

#[test]
fn a_path_is_ambiguous_as_the_route_says_and_the_host_is_the_one_of_the_options() {
    let conf = generate(SMALL.as_bytes(), &options(Engine::Coraza, true), None)
        .unwrap()
        .conf;
    let ambiguous = expression(&conf, "60003");
    for target in [
        "/a//b", "/a/./b", "/a/../b", "/a/b/..", "/a\\b", "/a;b", "/a%2eb", "/a%2Fb", "/a%5cb",
        "/a%00b", "/a%25b", "/a?x=%2e",
    ] {
        assert_eq!(
            matches(&ambiguous, target.as_bytes()),
            !target.contains('?'),
            "{target}"
        );
    }
    for target in ["/a/b", "/a/b/", "/a.b", "/a/b%20c", "/a/b?x=//", "/a/%41"] {
        assert!(!matches(&ambiguous, target.as_bytes()), "{target}");
    }
    let host = conf.lines().find(|l| l.contains("id:60001,")).unwrap();
    let hosts = host
        .split("!@rx ")
        .nth(1)
        .unwrap()
        .split("\" \"")
        .next()
        .unwrap();
    // Named: listed, in any case, with a dot and a port. Not named: other names, suffixes and prefixes.
    let inside = |name: &str| !matches(hosts, name.as_bytes());
    assert!(
        inside("other.test")
            && inside("xapi.example.test")
            && inside("api.example.test.evil")
            && inside("sub.api.example.test")
    );
    for named in [
        "api.example.test",
        "API.Example.TEST",
        "api.example.test.",
        "api.example.test:8080",
        "api.example.test.:8080",
    ] {
        assert!(!inside(named), "{named}");
    }
}

#[test]
fn a_pattern_is_taken_when_both_engines_read_it_in_one_way() {
    let take = |p: &str| pattern::convert(p);
    assert_eq!(
        take("^[a-z]{1,16}$").unwrap(),
        "\\A[\\x{61}-\\x{7a}]{1,16}\\z"
    );
    assert_eq!(take("a|b").unwrap(), "\\x{61}|\\x{62}");
    assert_eq!(
        take("^\\d+-(?:x|y)?$").unwrap(),
        "\\A[0-9]+\\x{2d}(?:\\x{78}|\\x{79})?\\z"
    );
    assert_eq!(take("^[\\w.]+").unwrap(), "\\A[A-Za-z0-9_\\x{2e}]+");
    assert_eq!(take("\"%x").unwrap(), "\\x{22}\\x{25}\\x{78}");
    for (bad, why) in [
        ("(?=a)", "regular expression that both engines read"),
        ("(a)\\1", "regular expression that both engines read"),
        ("a.b", "dot"),
        ("[^a]", "negated"),
        ("\\s", "\\s"),
        ("\\bx", "assertion"),
        ("(?i)a", "flags"),
        ("(?P<n>a)", "name or with flags"),
        ("a*?", "not greedy"),
        ("(a+)+", "repeats a group"),
        ("(a|b)*", "repeats a group"),
        ("(?:a|b){1,5}", "repeats a group"),
        ("a{1001}", "over 1000"),
        ("a{1000}b{1000}c{1000}d{1000}e{1000}f{1000}", "too large"),
        ("\u{e9}", "not 0x20 to 0x7e"),
        ("\\x7f", "not 0x20 to 0x7e"),
        ("\\p{L}", "class of Unicode"),
        ("[[:alpha:][:punct:]]", "not taken"),
        ("a\\", "regular expression that both engines read"),
    ] {
        let why_not = take(bad).unwrap_err();
        assert!(why_not.contains(why), "{bad:?}: {why_not}");
    }
    assert!(take(&format!("^{}", "a".repeat(254))).is_ok());
    assert!(take(&"a".repeat(256)).unwrap_err().contains("255 bytes"));
    assert!(take("(((((((((((((((((((((((((a)))))))))))))))))))))))))").is_err());
}

#[test]
fn a_pattern_that_backtracks_more_than_in_proportion_to_the_value_is_not_taken() {
    // What real documents write is taken ...
    for good in [
        "^[A-Za-z0-9_-]{3,32}$",
        "^\\d+(\\.\\d+)?$",
        "^[\\w.+-]+@[\\w-]+\\.[\\w.-]+$",
        "^(?:\\+|00)?[0-9]+$",
        "^[a-z]+(?:-[a-z]+)?$",
        "^(?:png|jpg|jpeg|gif)$",
        "^[a-z]*x[0-9]*$",
        "^[a-z]*[a-z]$",
        // Not at the start of the value only, but of a few characters; counts that no repeat without an end leads to.
        "\\d{4}-\\d{2}-\\d{2}",
        "a{3}[a-z]{3}",
        "^[a-z]{1,1000}[a-z]?[a-z]?[a-z]?[0-9]$",
        "^[a-z]+-\\d{200}$",
        "^[a-z]+[a-z]{32}$",
    ] {
        assert!(pattern::convert(good).is_ok(), "{good}");
    }
    // ... and what PCRE2 would try in every way is not: repeats of the same characters next to each other, also with a part that
    // may be absent between them, and a chain of parts that may be absent.
    for bad in [
        "^[a-z]*[a-z]*[a-z]*[a-z]*[0-9]$",
        "^[a-z]+[a-z]+$",
        "^[a-z]*[0-9]?[a-z]*$",
        "^[a-z]*x?[a-z]*$",
        "^[a-z]{1,3}[a-z]{1,3}$",
        "^(?:ab)?[a-z]*(?:ab)?[a-z]*$",
        "^a?a?a?a?a?a?a?a?a?a?b$",
        "^(?:a|a)(?:a|a)(?:a|a)(?:a|a)(?:a|a)b$",
        // A repeat without an end, and then as many characters of the same kind as a count says: one thread of the engine for each.
        "^[a-z]+[a-z]{801}",
        "^[a-z0-9]{2,}\\d{94}@$",
        "^[a-z]+a{33}$",
        // Not at the start of the value only: tried at every place of it.
        "[a-z]{1,1000}(?:[a-z][a-z])?(?:[a-z][a-z])?(?:[a-z][a-z])?[0-9]",
        "[a-z]{1,1000}[a-z]?[a-z]?[a-z]?[0-9]",
        "[a-z]{1,500}[0-9]",
        "[a-z]{1000}[a-z]{1000}[a-z]{1000}",
        "[a-f0-9]{1,}$",
        "[a-z]+@[a-z]+\\.[a-z]{2,}",
        "[a-z]{33}",
        "^a|[a-z]{33}",
    ] {
        let why = pattern::convert(bad).unwrap_err();
        assert!(
            why.contains("same character")
                || why.contains("too many parts")
                || why.contains("does not begin with")
                || why.contains("is followed by more than 32"),
            "{bad}: {why}"
        );
    }
}

#[test]
fn the_reader_of_json_is_strict() {
    let bad = |text: &str| json::parse(text.as_bytes()).unwrap_err().what;
    assert_eq!(bad("{\"a\":1,\"a\":2}"), "a key is written twice");
    assert_eq!(bad("[1,]"), "this is not a value");
    assert_eq!(bad("{\"a\":01}"), "a , or a } is expected");
    assert_eq!(bad("[1e]"), "this is not a number");
    assert_eq!(bad("\"\\ud800\""), "a surrogate is alone");
    assert_eq!(bad("\"\\udc00\""), "a surrogate is alone");
    assert_eq!(bad("\"a\nb\""), "a control character is in a text");
    assert_eq!(bad("{} x"), "there is more after the value");
    assert_eq!(
        json::parse(b"\xff").unwrap_err().what,
        "the text is not UTF-8"
    );
    assert_eq!(
        bad(&format!("[{}]", "9".repeat(65))),
        "a number is longer than 64 bytes"
    );
    assert!(json::parse("\"\\ud83d\\ude00\"".as_bytes()).is_ok());
    let nested = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    assert!(json::parse(nested(64).as_bytes()).is_ok());
    assert_eq!(bad(&nested(65)), "the nesting is too deep");
    // A number is kept as written, and an integer is one only if it is written as one.
    let value = json::parse(b"[1e999, 12, 1.0, 9007199254740993]").unwrap();
    let items = value.items().unwrap();
    assert_eq!(
        (
            items[0].float(),
            items[1].integer(),
            items[2].integer(),
            items[3].integer()
        ),
        (None, Some(12), None, None)
    );
}

#[test]
fn what_is_written_of_a_document_is_text_of_the_document_only_as_escapes() {
    // A name with a control character and a letter outside ASCII is refused, and the refusal does not carry the bytes.
    let name = r#"{"openapi":"3.0.3","paths":{"/a":{"get":{"parameters":[{"name":"q\u0001\u3042","in":"query","schema":{"type":"string"}}]}}}}"#;
    let why = refused(name);
    assert!(why.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{why}");
    assert!(why.contains("q\\x01\\xe3\\x81\\x82"));
    // A keyword with an escape character is named without it.
    let keyword = r#"{"openapi":"3.0.3","paths":{"/a":{"get":{"parameters":[{"name":"q","in":"query","schema":{"type":"string","bogus\u001b[31m":1}}]}}}}"#;
    let all = unchecked(keyword);
    assert!(
        all.bytes()
            .all(|b| (0x20..=0x7e).contains(&b) || b == b'\n'),
        "{all}"
    );
    assert!(all.contains("\\x1b"));
}

#[test]
fn head_is_read_as_get_only_when_the_document_has_no_head() {
    let head = "\\x{48}\\x{45}\\x{41}\\x{44}";
    let gates = |doc: &str| -> Vec<String> {
        let out = make(doc).unwrap();
        out.conf
            .lines()
            .filter(|l| l.contains("REQUEST_METHOD \"!@rx") && l.contains("skipAfter:OAS_api_O"))
            .map(str::to_owned)
            .collect()
    };
    let only_get = gates(r#"{"openapi":"3.0.3","paths":{"/a":{"get":{}}}}"#);
    assert!(only_get.len() == 1 && only_get[0].contains(head));
    let both = gates(r#"{"openapi":"3.0.3","paths":{"/a":{"get":{},"head":{}}}}"#);
    assert_eq!(both.len(), 2);
    assert!(
        !both[0].contains(head),
        "the gate of GET lets no HEAD in when HEAD has its own operation"
    );
    assert!(both[1].contains(head));
}

#[test]
fn a_document_that_is_changed_in_any_way_is_made_or_refused_and_never_stops_the_process() {
    // A fixed series of changes of the bytes of a document: a byte changed, taken out, doubled, or the text cut.
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = move |bound: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state % bound as u64) as usize
    };
    let base = SMALL.as_bytes();
    let mut made = 0;
    for _ in 0..1500 {
        let mut bytes = base.to_vec();
        for _ in 0..1 + next(3) {
            let at = next(bytes.len());
            match next(4) {
                0 => bytes[at] = b" \"{}[]:,\\%/.;0a\x01\x7f\xc3"[next(18)],
                1 => {
                    bytes.remove(at);
                }
                2 => {
                    let end = (at + 1 + next(40)).min(bytes.len());
                    let piece = bytes[at..end].to_vec();
                    bytes.splice(at..at, piece);
                }
                _ => bytes.truncate(at.max(1)),
            }
            if bytes.is_empty() {
                break;
            }
        }
        for engine in [Engine::Coraza, Engine::ModSecurity] {
            match generate(&bytes, &options(engine, true), None) {
                Ok(out) => {
                    made += 1;
                    assert!(
                        out.conf
                            .bytes()
                            .all(|b| b == b'\n' || (0x20..=0x7e).contains(&b))
                    );
                    assert!(out.conf.lines().all(|l| l.len() <= 60_000));
                }
                Err(why) => assert!(why.0.bytes().all(|b| (0x20..=0x7e).contains(&b)), "{why:?}"),
            }
        }
    }
    assert!(
        made > 100,
        "{made} of the changed documents were made, so the changes reach the rules too"
    );
}

/// The expression of the first rule that has `needle` in its line, between `@rx ` and the closing quote.
fn expression_of(conf: &str, needle: &str) -> String {
    let line = conf
        .lines()
        .find(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("no rule with {needle}"));
    let start = line.find("@rx ").unwrap() + 4;
    let end = line[start..].find("\" \"").unwrap() + start;
    line[start..end].to_owned()
}

fn make_with(document: &str, engine: Engine, hosts: &[&str]) -> Output {
    let mut options = options(engine, false);
    options.hosts = hosts.iter().map(|h| (*h).to_owned()).collect();
    generate(document.as_bytes(), &options, None).unwrap()
}

#[test]
fn a_wildcard_host_is_every_depth_of_labels_as_a_route_says() {
    let conf = make_with(&one("", ""), Engine::Coraza, &["*.example.test"]).conf;
    let hosts = expression_of(&conf, "id:60001,");
    let named = |name: &str| matches(&hosts, name.as_bytes());
    for yes in [
        "a.example.test",
        "a.b.example.test",
        "a.b.c.example.test:8080",
        "A.B.EXAMPLE.TEST.",
        "a-1.b-2.example.test",
    ] {
        assert!(named(yes), "{yes}");
    }
    for no in [
        "example.test",
        "xexample.test",
        "a.example.test.evil",
        "a..example.test",
        ".example.test",
        "a.example.tes",
        "evil.com",
    ] {
        assert!(!named(no), "{no}");
    }
}

#[test]
fn an_integer_is_taken_as_far_as_its_format_allows_and_a_long_one_is_decided_by_its_sign() {
    let param = |schema: &str| {
        make(&one(
            &format!(r#",{{"name":"n","in":"query","schema":{schema}}}"#),
            "",
        ))
        .unwrap()
        .conf
    };
    let check = |schema: &str| expression_of(&param(schema), "ARGS_GET:n \"!@rx");
    let int64 = check(r#"{"type":"integer","format":"int64"}"#);
    for yes in [
        "0",
        "-1",
        "1234567890123456789",
        "9223372036854775807",
        "-9223372036854775808",
    ] {
        assert!(matches(&int64, yes.as_bytes()), "int64 {yes}");
    }
    for no in [
        "9223372036854775808",
        "-9223372036854775809",
        "9999999999999999999",
        "1.5",
        "",
        "-",
        "+1",
        "1e3",
    ] {
        assert!(!matches(&int64, no.as_bytes()), "int64 {no}");
    }
    let int32 = check(r#"{"type":"integer","format":"int32"}"#);
    for yes in ["2147483647", "-2147483648", "999999999", "-0"] {
        assert!(matches(&int32, yes.as_bytes()), "int32 {yes}");
    }
    for no in ["2147483648", "-2147483649", "3000000000", "12345678901"] {
        assert!(!matches(&int32, no.as_bytes()), "int32 {no}");
    }
    // Without a format, 19 digits are taken, up to 40; one more is not.
    let plain = check(r#"{"type":"integer"}"#);
    let digits = |n: usize| format!("1{}", "0".repeat(n - 1));
    assert!(matches(&plain, digits(19).as_bytes()) && matches(&plain, digits(40).as_bytes()));
    assert!(!matches(&plain, digits(41).as_bytes()));
    assert!(matches(&plain, format!("-{}", digits(40)).as_bytes()));
    // With limits, the engines compare numbers of 18 digits; a longer one is decided here by its sign.
    let limited = param(r#"{"type":"integer","minimum":5,"maximum":100}"#);
    let too_large = expression_of(&limited, "ARGS_GET:n \"@rx \\A[1-9]");
    assert!(
        matches(&too_large, digits(19).as_bytes()) && !matches(&too_large, b"99"),
        "{too_large}"
    );
    assert!(
        limited.contains("@rx \\A-[1-9][0-9]{18,}\\z"),
        "a negative of 19 digits is below the minimum"
    );
    assert!(
        limited.contains("@rx \\A[1-9][0-9]{18,}\\z"),
        "a positive of 19 digits is above the maximum"
    );
    // The compare of the engines gets only what has at most 18 digits.
    assert!(limited.contains("@rx \\A-?[0-9]{1,18}\\z"));
}

#[test]
fn the_names_of_the_query_are_those_of_an_object_and_of_a_deep_object() {
    let conf = |param: &str| make(&one(param, "")).unwrap();
    let names = |param: &str| expression_of(&conf(param).conf, "ARGS_GET_NAMES \"!@rx");
    let deep = names(
        r#",{"name":"filter","in":"query","style":"deepObject","explode":true,"schema":{"type":"object","properties":{"a":{"type":"string"}}}}"#,
    );
    for yes in ["filter", "filter[a]", "filter[a][b]", "filter[]"] {
        assert!(matches(&deep, yes.as_bytes()), "{yes}");
    }
    for no in ["filterx", "filter[a", "filter[a]x", "other", "a"] {
        assert!(!matches(&deep, no.as_bytes()), "{no}");
    }
    let closed = names(
        r#",{"name":"obj","in":"query","explode":true,"schema":{"type":"object","properties":{"x":{"type":"integer"},"y":{"type":"string"}},"additionalProperties":false}}"#,
    );
    for yes in ["x", "y", "obj"] {
        assert!(matches(&closed, yes.as_bytes()), "{yes}");
    }
    for no in ["z", "xy", "objx"] {
        assert!(!matches(&closed, no.as_bytes()), "{no}");
    }
    // An object that allows other properties: the names of the query are not checked for that operation, and it is said.
    let open = conf(
        r#",{"name":"obj","in":"query","explode":true,"schema":{"type":"object","properties":{"x":{"type":"integer"}}}}"#,
    );
    assert!(!open.conf.contains("ARGS_GET_NAMES \"!@rx"));
    assert!(open.report.contains("names of the query are not checked"));
}

#[test]
fn a_list_with_a_count_and_limits_that_do_not_fit_are_not_written_as_a_file_that_the_import_refuses()
 {
    // A limit of 1000 items of a type with counts in it: every expression is one that Coraza reads (no nested counts over 1000),
    // or the command says it cannot make the rule.
    for item in [
        r#"{"type":"integer"}"#,
        r#"{"type":"string","format":"uuid"}"#,
        r#"{"type":"string","minLength":3,"maxLength":40}"#,
    ] {
        let document = one(
            &format!(
                r#",{{"name":"l","in":"query","style":"form","explode":false,"schema":{{"type":"array","items":{item},"minItems":1,"maxItems":1000}}}}"#
            ),
            "",
        );
        match make(&document) {
            Ok(out) => {
                for line in out.conf.lines() {
                    for marker in ["\"!@rx ", "\"@rx "] {
                        if let Some(at) = line.find(marker) {
                            let rest = &line[at + marker.len()..];
                            let end = rest.find("\" \"").or(rest.find('"')).unwrap();
                            assert!(pattern::repeats_ok(&rest[..end]), "{item}: {line}");
                        }
                    }
                }
            }
            Err(why) => assert!(
                why.0.contains("counts") || why.0.contains("repeat"),
                "{}",
                why.0
            ),
        }
    }
    // A minimum above the maximum is refused: no value can pass, and the rule would be one that blocks everything.
    for (schema, word) in [
        (
            r#"{"type":"array","items":{"type":"integer"},"minItems":5,"maxItems":2}"#,
            "minItems",
        ),
        (
            r#"{"type":"string","minLength":5,"maxLength":2}"#,
            "minLength",
        ),
        (r#"{"type":"integer","minimum":5,"maximum":2}"#, "minimum"),
    ] {
        let text = refused(&one(
            &format!(r#",{{"name":"k","in":"query","schema":{schema}}}"#),
            "",
        ));
        assert!(text.contains(word), "{word}: {text}");
    }
}

#[test]
fn a_length_in_bytes_is_exact_for_a_value_of_ascii_and_loose_for_other_text() {
    let exact = make(&one(
        r#",{"name":"e","in":"query","schema":{"type":"string","enum":["abc","def"],"maxLength":10}}"#,
        "",
    ))
    .unwrap();
    assert!(
        exact.conf.contains("@gt 10\"") && !exact.conf.contains("@gt 40\""),
        "a value that can only be ASCII is counted exactly"
    );
    // A pattern that holds the whole value to ASCII does the same.
    let by_pattern = make(&one(
        r#",{"name":"p","in":"query","schema":{"type":"string","pattern":"^[a-z]+$","maxLength":10}}"#,
        "",
    ))
    .unwrap();
    assert!(by_pattern.conf.contains("@gt 10\"") && !by_pattern.conf.contains("@gt 40\""));
    assert!(!by_pattern.report.contains("exact length"));
    // A pattern that does not hold the whole value does not.
    let open = make(&one(
        r#",{"name":"p","in":"query","schema":{"type":"string","pattern":"^[a-z]+","maxLength":10}}"#,
        "",
    ))
    .unwrap();
    assert!(open.conf.contains("@gt 40\""));
    let loose = make(&one(
        r#",{"name":"s","in":"query","schema":{"type":"string","minLength":2,"maxLength":10}}"#,
        "",
    ))
    .unwrap();
    // Four bytes for a character at most (5 Japanese letters are 15 bytes), and the number of characters itself for a value
    // that has no other character than ASCII.
    assert!(loose.conf.contains("@gt 40\""), "{}", loose.conf);
    let ascii_rule = loose
        .conf
        .lines()
        .find(|l| l.contains("ARGS_GET:s \"@gt 10\""))
        .expect("the rule for a value of ASCII");
    assert!(ascii_rule.ends_with("chain\""), "{ascii_rule}");
    assert!(
        loose
            .conf
            .contains("ARGS_GET:s \"!@rx [^\\x{00}-\\x{7f}]\"")
    );
    assert!(loose.report.contains("exact length"));
    assert!(
        loose.unenforced.is_empty(),
        "it is a note, not a thing that is not checked"
    );
    // A path parameter has the same rules.
    let path = make(
        r#"{"openapi":"3.0.3","paths":{"/a/{id}":{"get":{"parameters":[{"name":"id","in":"path","required":true,"schema":{"type":"string","maxLength":10}}]}}}}"#,
    )
    .unwrap();
    assert!(path.conf.contains("TX:1 \"@gt 40\""), "{}", path.conf);
    assert!(path.conf.contains("TX:1 \"@gt 10\""), "{}", path.conf);
    assert!(path.conf.contains("TX:1 \"!@rx [^\\x{00}-\\x{7f}]\""));
    assert!(path.report.contains("exact length"));
}

#[test]
fn what_the_document_declares_beside_the_checks_is_in_the_report_and_an_empty_value_is_let_through()
{
    let document = r##"{"openapi":"3.0.3","servers":[{"url":"https://x.example.test/other"}],"security":[{"k":[]}],
        "paths":{"/api/v1/a":{"get":{"security":[{"k":[]}],"parameters":[
            {"name":"q","in":"query","allowEmptyValue":true,"schema":{"type":"integer"}},
            {"name":"r","in":"query","allowReserved":true,"schema":{"type":"string"}}],
          "responses":{"200":{"description":"ok"}},"callbacks":{"c":{}}},
          "post":{"requestBody":{"content":{"application/json":{"schema":{"allOf":[{"type":"object"}],"nullable":true}}}}}}},
        "components":{"securitySchemes":{"k":{"type":"apiKey","in":"header","name":"x-k"}}}}"##;
    let out = make(document).unwrap();
    for part in [
        "security requirements",
        "security schemes",
        "servers",
        "responses",
        "callbacks",
        "allowReserved",
        "allowEmptyValue",
        "nullable",
    ] {
        assert!(
            out.report.contains(part),
            "{part} in the report:\n{}",
            out.report
        );
    }
    // `?q=` is not a wrong integer: a value that is not empty is the one that is checked.
    let guard = out
        .conf
        .lines()
        .position(|l| l.contains("ARGS_GET:q \"@rx (?s:.)\""))
        .expect("a guard on a value that is not empty");
    let next = out.conf.lines().nth(guard + 1).unwrap();
    assert!(
        next.contains("ARGS_GET:q") && next.contains("!@rx"),
        "{next}"
    );
}

#[test]
fn a_hostile_document_costs_time_and_size_in_proportion_and_is_refused_when_it_is_too_much() {
    // 100000 members of one object: the check of a key written twice is not a search through the others.
    let members: Vec<String> = (0..100_000).map(|i| format!(r#""k{i}":1"#)).collect();
    let big = format!(
        r#"{{"openapi":"3.0.3","paths":{{"/a":{{"get":{{}}}}}},"x-big":{{{}}}}}"#,
        members.join(",")
    );
    let started = std::time::Instant::now();
    assert!(make(&big).is_ok());
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    // Many parameters that refer to one enumeration: what they would make is counted while it is written, and the command stops
    // at 8 MiB of expressions and does not make a file of 100 MiB first.
    let values: Vec<String> = (0..64)
        .map(|i| format!(r#""{}{i}""#, "v".repeat(100)))
        .collect();
    let params: Vec<String> = (0..32)
        .map(|i| {
            format!(
                r##"{{"name":"p{i}","in":"query","schema":{{"$ref":"#/components/schemas/E"}}}}"##
            )
        })
        .collect();
    let paths: Vec<String> = (0..500)
        .map(|i| {
            format!(
                r#""/p{i}":{{"get":{{"parameters":[{}]}}}}"#,
                params.join(",")
            )
        })
        .collect();
    let document = format!(
        r#"{{"openapi":"3.0.3","paths":{{{}}},"components":{{"schemas":{{"E":{{"type":"string","enum":[{}]}}}}}}}}"#,
        paths.join(","),
        values.join(",")
    );
    let started = std::time::Instant::now();
    let why = refused(&document);
    assert!(why.contains("8 MiB") || why.contains("2 MiB"), "{why}");
    assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    // A table that has a schema file of the number 4294967295 is refused, and does not end in an overflow.
    let with_schema = generate(SMALL.as_bytes(), &options(Engine::Coraza, false), None).unwrap();
    let table = with_schema.table.replace("\"n\":1,", "\"n\":4294967295,");
    assert_ne!(table, with_schema.table);
    let result = generate(
        SMALL.as_bytes(),
        &options(Engine::Coraza, false),
        Some(table.as_bytes()),
    );
    assert!(result.is_err());
}

#[test]
fn the_numbers_of_a_check_of_a_schema_stay_when_the_other_engine_makes_its_rules() {
    let coraza = generate(SMALL.as_bytes(), &options(Engine::Coraza, false), None).unwrap();
    let modsecurity = generate(
        SMALL.as_bytes(),
        &options(Engine::ModSecurity, false),
        Some(coraza.table.as_bytes()),
    )
    .unwrap();
    // The table is the same for both: the number of the check of the body is in it, and the report of ModSecurity does not
    // name a check that its file does not have.
    assert_eq!(coraza.table, modsecurity.table);
    assert!(!modsecurity.report.contains("body:schema"));
}

#[test]
fn two_names_that_differ_in_a_dash_and_an_underscore_do_not_share_a_variable() {
    let variable = |name: &str| {
        let mut options = options(Engine::Coraza, false);
        options.name = name.to_owned();
        let conf = generate(one("", "").as_bytes(), &options, None)
            .unwrap()
            .conf;
        let at = conf.find("setvar:'tx.oas_").unwrap() + "setvar:'tx.".len();
        conf[at..at + conf[at..].find('=').unwrap()].to_owned()
    };
    assert_ne!(variable("a-b"), variable("a_b"));
    assert_eq!(variable("api"), "oas_api_op");
}

#[test]
fn an_optional_parameter_that_is_not_there_is_not_counted_as_too_few() {
    // A count of what is not there is 0: no rule may stop a request for a count that is below a minimum unless the parameter is
    // there (`required` is the rule for a parameter that has to be).
    let list = |extra: &str| {
        format!(
            r#",{{"name":"x","in":"query"{extra},"schema":{{"type":"array","items":{{"type":"integer"}},"minItems":2,"maxItems":4}}}},{{"name":"y","in":"query","explode":false,"schema":{{"type":"array","items":{{"type":"integer"}},"minItems":2}}}},{{"name":"X-H","in":"header","schema":{{"type":"string","minLength":3}}}}"#
        )
    };
    let optional = make(&one(&list(""), "")).unwrap().conf;
    for line in optional.lines() {
        if let Some(rest) = line.strip_prefix("SecRule &") {
            assert!(
                !rest.contains("\"@lt ") || !rest.contains("id:"),
                "a count that is below a minimum stops a request without the parameter: {line}"
            );
        }
    }
    let at = optional.find("&ARGS_GET:x \"@gt 0\"").expect("the guard");
    assert!(optional[at..].contains("&ARGS_GET:x \"@lt 2\""));
    // A parameter that is required is stopped when it is not there, by its own rule.
    let required = make(&one(&list(",\"required\":true"), "")).unwrap().conf;
    assert!(required.contains("&ARGS_GET:x \"@eq 0\""));
}

#[test]
fn a_required_name_that_a_selector_cannot_read_is_looked_for_in_the_names_of_the_query() {
    let document = one(
        r#",{"name":"page[size]","in":"query","required":true,"schema":{"type":"integer"}},{"name":"flt","in":"query","style":"deepObject","explode":true,"required":true,"schema":{"type":"object","properties":{"k":{"type":"string"}}}}"#,
        "",
    );
    let out = make(&document).unwrap();
    let conf = &out.conf;
    // The rule that notes the name, with the names of the query as they are (one for the name, one for the form `flt[...]`).
    let names: Vec<String> = conf
        .lines()
        .filter(|l| l.contains("ARGS_GET_NAMES \"@rx \\A(?:"))
        .map(|l| expression_of(l, "ARGS_GET_NAMES"))
        .collect();
    assert_eq!(names.len(), 2, "{conf}");
    assert!(matches(&names[0], b"page[size]") && !matches(&names[0], b"page[sizes]"));
    assert!(matches(&names[1], b"flt[k]") && matches(&names[1], b"flt[k][z]"));
    assert!(!matches(&names[1], b"flt") && !matches(&names[1], b"flt[k"));
    // The rule that stops the request when no name was noted, by the variable that the first one sets.
    let marks = conf.matches("setvar:'tx.oas_api_p").count();
    assert_eq!(marks, 2);
    assert!(conf.contains("\"@eq 0\" \"id:") && conf.contains("&TX:oas_api_p"));
    // A header or a form object that is required: it cannot be looked for, and the report says that.
    let object = make(&one(
        r#",{"name":"o","in":"query","required":true,"explode":true,"schema":{"type":"object","properties":{"k":{"type":"string"}},"additionalProperties":false}}"#,
        "",
    ))
    .unwrap();
    assert!(unchecked_of(&object).contains("whether any of the properties"));
}

fn unchecked_of(output: &Output) -> String {
    output.unenforced.join("\n")
}
