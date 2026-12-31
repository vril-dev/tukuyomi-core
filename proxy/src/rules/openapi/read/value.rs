//! The schema of a parameter as what the rules check of its value.
//!
//! Only what both engines check in the same way is taken (see `pattern` for the expressions). What the document
//! declares and the rules do not check is recorded as `unenforced`, so that the command does not let the document look
//! more protected than it is. The keywords of the schema are read from a list; a keyword that is on neither list (a
//! mistake in a name, or a keyword that is not known) is `unenforced` too, because a rule that silently leaves it
//! out is the same as a rule that does not check it.

use super::super::escape::lit;
use super::super::model::{Check, Findings, Kind, Rx};
use super::json::Json;
use super::pattern;
use super::resolver::Resolver;

const MAX_ENUM: usize = 64;
const MAX_ITEMS: u64 = 1000;
const DEPTH: usize = 8;

/// Keywords that say nothing a rule checks.
pub(super) fn is_annotation(key: &str) -> bool {
    matches!(
        key,
        "title"
            | "description"
            | "example"
            | "examples"
            | "default"
            | "deprecated"
            | "readOnly"
            | "writeOnly"
            | "externalDocs"
            | "xml"
            | "nullable"
            | "$comment"
            | "discriminator"
    ) || key.starts_with("x-")
}

fn whole(json: &Json) -> Option<f64> {
    json.float().filter(|n| n.abs() <= 9_007_199_254_740_991.0)
}

/// The kind of value that `schema` describes for a parameter. `explode` is the style of an array in a query.
pub(super) fn kind_of(
    res: &Resolver,
    schema: &Json,
    explode: bool,
    at: &str,
    findings: &mut Findings,
) -> Kind {
    let Some(schema) = settle(res, schema, at, findings) else {
        return Kind::Name;
    };
    let Some(members) = schema.members() else {
        findings.unenforced(at, "the schema is not an object");
        return Kind::Name;
    };
    let kind = type_of(members, at, findings);
    match kind.as_deref() {
        Some("array") => array(res, schema, explode, at, findings),
        Some("object") => {
            findings.unenforced(at, "an object as a value of a parameter is not checked");
            Kind::Name
        }
        _ => match scalar(res, schema, at, findings, 0) {
            Some(check) => Kind::Value(check),
            None => Kind::Name,
        },
    }
}

fn settle<'a>(
    res: &Resolver<'a>,
    schema: &'a Json,
    at: &str,
    findings: &mut Findings,
) -> Option<&'a Json> {
    match res.follow(schema, "schemas") {
        Ok(found) => Some(found),
        Err(why) => {
            findings.unenforced(at, why);
            None
        }
    }
}

/// The one type of the schema, if it has one (a type of `null` beside it does not count).
fn type_of(members: &[(String, Json)], at: &str, findings: &mut Findings) -> Option<String> {
    let value = members.iter().find(|(k, _)| k == "type").map(|(_, v)| v)?;
    let names: Vec<&str> = match value {
        Json::Text(name) => vec![name.as_str()],
        Json::Array(items) => items.iter().filter_map(Json::text).collect(),
        _ => {
            findings.unenforced(at, "the type is not a name or a list of names");
            return None;
        }
    };
    let names: Vec<&str> = names.into_iter().filter(|name| *name != "null").collect();
    match names.as_slice() {
        [one] => Some((*one).to_owned()),
        [] => None,
        _ => {
            findings.unenforced(at, "the schema has more than one type");
            None
        }
    }
}

fn array(res: &Resolver, schema: &Json, explode: bool, at: &str, findings: &mut Findings) -> Kind {
    let mut min_items = None;
    let mut max_items = None;
    let mut item = None;
    for (key, value) in schema.members().unwrap_or_default() {
        match key.as_str() {
            "type" => {}
            "items" => item = Some(value),
            "minItems" | "maxItems" => match value
                .integer()
                .filter(|n| (0..=MAX_ITEMS as i64).contains(n))
            {
                Some(n) if key == "minItems" => min_items = Some(n as u64),
                Some(n) => max_items = Some(n as u64),
                None => findings.unenforced(at, format!("{key} is not a whole number up to 1000")),
            },
            "uniqueItems" => {
                if value.boolean() != Some(false) {
                    findings.unenforced(at, "uniqueItems is not checked");
                }
            }
            other if is_annotation(other) => {}
            other => findings.unenforced(
                at,
                format!("the keyword {other} of an array is not checked"),
            ),
        }
    }
    if let (Some(low), Some(high)) = (min_items, max_items)
        && low > high
    {
        findings.refuse(at, "minItems is larger than maxItems");
    }
    let Some(item) = item else {
        findings.unenforced(at, "the array has no items");
        return Kind::Name;
    };
    let Some(item) = settle(res, item, at, findings) else {
        return Kind::Name;
    };
    match scalar(res, item, &format!("{at}.items"), findings, 0) {
        Some(item) => Kind::Array {
            item,
            explode,
            min_items,
            max_items,
        },
        None => Kind::Name,
    }
}

/// The integers of `n` digits, the first not 0, that are at most `bound` (a text of `n` digits).
fn up_to(bound: &str) -> String {
    let digits = bound.as_bytes();
    let n = digits.len();
    let rest = |k: usize| match k {
        0 => String::new(),
        1 => "[0-9]".to_owned(),
        _ => format!("[0-9]{{{k}}}"),
    };
    let mut parts = Vec::new();
    for (at, digit) in digits.iter().enumerate() {
        let (low, d) = (if at == 0 { 1 } else { 0 }, digit - b'0');
        if d > low {
            let class = if d - 1 == low {
                format!("{low}")
            } else {
                format!("[{low}-{}]", d - 1)
            };
            parts.push(format!("{}{class}{}", &bound[..at], rest(n - at - 1)));
        }
    }
    parts.push(bound.to_owned());
    parts.join("|")
}

/// The expression of an integer: with the format `int32` or `int64`, the integers of that range; without, up to 40
/// digits. An integer of up to 18 characters is any digits (the engines compare it as a number); a longer one starts with
/// a digit that is not 0, so that its length is its size.
fn integer_rx(format: Option<&str>) -> String {
    match format {
        Some("int32") => format!(
            "(?:[0-9]{{1,9}}|{})|-(?:[0-9]{{1,9}}|{})",
            up_to("2147483647"),
            up_to("2147483648")
        ),
        Some("int64") => format!(
            "(?:[0-9]{{1,18}}|{})|-(?:[0-9]{{1,18}}|{})",
            up_to("9223372036854775807"),
            up_to("9223372036854775808")
        ),
        _ => "-?(?:[0-9]{1,18}|[1-9][0-9]{18,39})".to_owned(),
    }
}

const UUID: &str = "[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}";
const DATE: &str = "[0-9]{4}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])";
const TIME: &str = "(?:[01][0-9]|2[0-3]):[0-5][0-9]:(?:[0-5][0-9]|60)(?:\\.[0-9]{1,9})?(?:[Zz]|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])";
const NUMBER: &str = "-?(?:0|[1-9][0-9]*)(?:\\.[0-9]+)?(?:[eE][+-]?[0-9]+)?";

/// A value that is not an array or an object. `None`: nothing of it can be checked (and it was said why).
fn scalar(
    res: &Resolver,
    schema: &Json,
    at: &str,
    findings: &mut Findings,
    depth: usize,
) -> Option<Check> {
    if depth > DEPTH {
        findings.unenforced(at, "the schema is nested too deep");
        return None;
    }
    let schema = settle(res, schema, at, findings)?;
    let members = schema.members()?;
    let kind = type_of(members, at, findings);
    let mut check = Check::default();
    let (mut min, mut max) = (None::<f64>, None::<f64>);
    let (mut min_exclusive, mut max_exclusive) = (false, false);
    let (mut exclusive_min_number, mut exclusive_max_number) = (None::<f64>, None::<f64>);
    let mut enumeration: Option<&[Json]> = None;
    let mut format = None;
    let mut pattern_text = None;
    for (key, value) in members {
        match key.as_str() {
            "type" => {}
            "enum" => match value.items() {
                Some(items) => enumeration = Some(items),
                None => findings.unenforced(at, "enum is not a list"),
            },
            "minimum" => min = whole(value).or_else(|| bad(findings, at, key)),
            "maximum" => max = whole(value).or_else(|| bad(findings, at, key)),
            "exclusiveMinimum" => match value {
                Json::Bool(flag) => min_exclusive = *flag,
                other => exclusive_min_number = whole(other).or_else(|| bad(findings, at, key)),
            },
            "exclusiveMaximum" => match value {
                Json::Bool(flag) => max_exclusive = *flag,
                other => exclusive_max_number = whole(other).or_else(|| bad(findings, at, key)),
            },
            "minLength" | "maxLength" => match value.integer().filter(|n| *n >= 0) {
                Some(n) if key == "minLength" => check.min_len = Some(n as u64),
                Some(n) => check.max_len = Some(n as u64),
                None => findings.unenforced(at, format!("{key} is not a whole number")),
            },
            "pattern" => pattern_text = value.text(),
            "format" => format = value.text(),
            "items" | "minItems" | "maxItems" | "uniqueItems" => {
                findings.unenforced(at, format!("the keyword {key} is not for this type"));
            }
            other if is_annotation(other) => {}
            other => findings.unenforced(at, format!("the keyword {other} is not checked")),
        }
    }
    let integer = kind.as_deref() == Some("integer")
        || (kind.is_none() && matches!(format, Some("int32" | "int64")));
    check.integer = integer;
    // The expression of the type, the format or the enumeration (the form that holds for the whole value).
    let mut closed = None::<String>;
    if let Some(items) = enumeration {
        closed = Some(enum_rx(items, at, findings)?);
    } else {
        match kind.as_deref() {
            Some("integer") => closed = Some(integer_rx(format)),
            None if integer => closed = Some(integer_rx(format)),
            Some("number") => closed = Some(NUMBER.to_owned()),
            Some("boolean") => closed = Some("true|false".to_owned()),
            _ => {}
        }
        match format {
            Some("uuid") if matches!(kind.as_deref(), None | Some("string")) => {
                closed = Some(UUID.to_owned())
            }
            Some("date") if matches!(kind.as_deref(), None | Some("string")) => {
                closed = Some(DATE.to_owned())
            }
            Some("date-time") if matches!(kind.as_deref(), None | Some("string")) => {
                closed = Some(format!("{DATE}[Tt]{TIME}"));
            }
            Some("int32" | "int64" | "float" | "double") | None => {}
            Some(other) => findings.note(at, format!("the format {other} is not checked")),
        }
    }
    if let Some(text) = closed {
        check.rx.push(Rx {
            text,
            anchored: true,
        });
        check.ascii = true;
    }
    if !res.spend(check.rx.iter().map(|rx| rx.text.len()).sum()) {
        findings.refuse(at, "the document makes more than 8 MiB of expressions");
        return None;
    }
    if let Some(source) = pattern_text {
        match pattern::convert(source) {
            Ok(text) if !text.is_empty() => {
                // A pattern that holds the whole value to ASCII characters makes the length of the value exact.
                if pattern::anchored_both_ends(source) {
                    check.ascii = true;
                }
                check.rx.push(Rx {
                    text,
                    anchored: false,
                })
            }
            Ok(_) => {}
            Err(why) => findings.unenforced(at, format!("pattern: {why}")),
        }
    }
    bounds(
        &mut check,
        integer,
        [min, max],
        [min_exclusive, max_exclusive],
        [exclusive_min_number, exclusive_max_number],
        at,
        findings,
    );
    if let (Some(low), Some(high)) = (check.min_len, check.max_len)
        && low > high
    {
        findings.refuse(at, "minLength is larger than maxLength");
    }
    if !check.ascii && (check.min_len.is_some() || check.max_len.is_some()) {
        findings.note(
            at,
            "a value of ASCII characters only is held to the exact length; a value with other characters is checked as 1 to 4 bytes for a character, so one that is a little too long or too short can pass",
        );
    }
    Some(check)
}

fn bad(findings: &mut Findings, at: &str, key: &str) -> Option<f64> {
    findings.unenforced(
        at,
        format!("{key} is not a whole number from -9007199254740991 to 9007199254740991, the range in which a limit is written into a rule"),
    );
    None
}

/// The limits of an integer as whole numbers, from the keywords of 3.0 (a flag beside `minimum`) and of 3.1 (a
/// number).
#[allow(clippy::too_many_arguments)]
fn bounds(
    check: &mut Check,
    integer: bool,
    inclusive: [Option<f64>; 2],
    flags: [bool; 2],
    exclusive: [Option<f64>; 2],
    at: &str,
    findings: &mut Findings,
) {
    let [mut min_value, mut max_value] = inclusive;
    let [mut min_flag, mut max_flag] = flags;
    if min_value.is_none() {
        min_flag = false;
    }
    if max_value.is_none() {
        max_flag = false;
    }
    let has_bound = min_value.is_some()
        || max_value.is_some()
        || exclusive[0].is_some()
        || exclusive[1].is_some();
    if !integer {
        if has_bound {
            findings.unenforced(
                at,
                "a limit on a number that is not an integer is not checked",
            );
        }
        return;
    }
    let mut lo = None::<i64>;
    let mut hi = None::<i64>;
    let tighten_lo = |lo: &mut Option<i64>, n: i64| *lo = Some(lo.map_or(n, |m| m.max(n)));
    let tighten_hi = |hi: &mut Option<i64>, n: i64| *hi = Some(hi.map_or(n, |m| m.min(n)));
    if let Some(m) = min_value.take() {
        tighten_lo(
            &mut lo,
            if min_flag {
                m.floor() as i64 + 1
            } else {
                m.ceil() as i64
            },
        );
    }
    if let Some(m) = max_value.take() {
        tighten_hi(
            &mut hi,
            if max_flag {
                m.ceil() as i64 - 1
            } else {
                m.floor() as i64
            },
        );
    }
    if let Some(x) = exclusive[0] {
        tighten_lo(&mut lo, x.floor() as i64 + 1);
    }
    if let Some(x) = exclusive[1] {
        tighten_hi(&mut hi, x.ceil() as i64 - 1);
    }
    if let (Some(low), Some(high)) = (lo, hi)
        && low > high
    {
        findings.refuse(at, "the minimum is larger than the maximum");
    }
    check.min = lo;
    check.max = hi;
}

fn enum_rx(items: &[Json], at: &str, findings: &mut Findings) -> Option<String> {
    let mut parts = Vec::new();
    for item in items {
        let text = match item {
            Json::Text(text) => text.clone(),
            Json::Number(text) => text.clone(),
            Json::Bool(flag) => flag.to_string(),
            // A value that the schema allows as null is not a value of a parameter.
            Json::Null => continue,
            _ => {
                findings.unenforced(
                    at,
                    "an enumeration has a value that is not a text, a number or a boolean",
                );
                return None;
            }
        };
        match lit(&text) {
            Some(text) if text.len() <= 128 * 6 => parts.push(text),
            _ => {
                findings.unenforced(at, "an enumeration has a value that is longer than 128 bytes or has a byte that is not 0x20 to 0x7e");
                return None;
            }
        }
    }
    if parts.len() > MAX_ENUM {
        findings.unenforced(at, "an enumeration has more than 64 values");
        return None;
    }
    if parts.is_empty() {
        findings.unenforced(at, "an enumeration has no value");
        return None;
    }
    Some(parts.join("|"))
}

/// For the schema of an object: the names of its properties and whether it allows others (it does unless
/// `additionalProperties` is `false` and no composition adds more).
pub(super) fn object_shape(res: &Resolver, schema: &Json) -> Option<(Vec<String>, bool)> {
    let schema = res.follow(schema, "schemas").ok()?;
    let members = schema.members()?;
    let mut quiet = Findings::default();
    if type_of(members, "", &mut quiet).as_deref() != Some("object") {
        return None;
    }
    let names = schema
        .get("properties")
        .and_then(Json::members)
        .map(|m| m.iter().map(|(k, _)| k.clone()).collect())
        .unwrap_or_default();
    let composed = ["allOf", "anyOf", "oneOf", "patternProperties"]
        .iter()
        .any(|key| schema.get(key).is_some());
    let closed = matches!(schema.get("additionalProperties"), Some(Json::Bool(false)));
    Some((names, composed || !closed))
}
