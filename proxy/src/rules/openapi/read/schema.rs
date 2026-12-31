//! The schema of a JSON body as the file that `@validateSchema` of Coraza reads.
//!
//! The file is written from the schema of the document, keyword by keyword, from a list. This is the safe way, because
//! `@validateSchema` leaves out what it does not know, without a word: a keyword that is mistyped (`propertees`) takes
//! the whole `properties` out of the check, a `$ref` to an address on the network is not loaded and the value passes, and
//! an expression that RE2 cannot read makes every value fail. So a keyword that is not on the list is `unenforced`, a
//! reference is only to a schema of the same document (`#/components/schemas/<name>`, written as `#/$defs/<name>`), and a
//! `pattern` is only one that `pattern` takes. The writing of 3.0 into 2020-12 is done here (`nullable`, the flags
//! `exclusiveMinimum` and `exclusiveMaximum`). A format is an annotation, as the engine reads it, and is not checked.

use std::collections::HashSet;

use super::super::Refusal;
use super::super::escape::{json_string, plain};
use super::super::model::Findings;
use super::json::Json;
use super::pattern;
use super::resolver::Resolver;
use super::value::is_annotation;

const MAX_BYTES: usize = 256 << 10;
const MAX_DEFS: usize = 100;
const MAX_ENTRIES: usize = 1000;
const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

/// The text of the file for the schema `root`.
pub(super) fn file(
    res: &Resolver,
    oas31: bool,
    root: &Json,
    at: &str,
    findings: &mut Findings,
) -> Result<String, Refusal> {
    let mut writer = Writer {
        res,
        oas31,
        order: Vec::new(),
        seen: HashSet::new(),
        findings,
        written: 0,
    };
    let at = format!("{at}.schema");
    let mut members = vec![format!("\"$schema\":{}", json_string(DIALECT))];
    members.extend(writer.members(root, &at, 0)?);
    let mut at_def = 0;
    let mut defs = Vec::new();
    while at_def < writer.order.len() {
        let name = writer.order[at_def].clone();
        at_def += 1;
        let (_, node) = res
            .target(&format!("#/components/schemas/{name}"), "schemas")
            .map_err(|why| Refusal(format!("{at}: {why}")))?;
        let text = writer.schema(node, &format!("{at}.$defs.{name}"), 0)?;
        defs.push(format!("{}:{text}", json_string(&name)));
    }
    if !defs.is_empty() {
        members.push(format!("\"$defs\":{{{}}}", defs.join(",")));
    }
    let text = format!("{{{}}}", members.join(","));
    if text.len() > MAX_BYTES {
        return Err(Refusal(format!("{at}: the schema is larger than 256 KiB")));
    }
    Ok(text)
}

struct Writer<'a, 'b> {
    res: &'b Resolver<'a>,
    oas31: bool,
    /// The components that are referred to, in the order of the first reference; each is written once, under `$defs`.
    order: Vec<String>,
    seen: HashSet<String>,
    findings: &'b mut Findings,
    written: usize,
}

fn types_ok(name: &str) -> bool {
    matches!(
        name,
        "string" | "number" | "integer" | "boolean" | "array" | "object" | "null"
    )
}

fn list(parts: &[String]) -> String {
    format!("[{}]", parts.join(","))
}

impl Writer<'_, '_> {
    fn schema(&mut self, node: &Json, at: &str, depth: usize) -> Result<String, Refusal> {
        if depth > 64 {
            return Err(Refusal(format!(
                "{at}: the schema is nested deeper than 64 levels"
            )));
        }
        match node {
            Json::Object(_) => Ok(format!("{{{}}}", self.members(node, at, depth)?.join(","))),
            Json::Bool(flag) => Ok(flag.to_string()),
            _ => {
                self.findings.unenforced(at, "a schema is not an object");
                Ok("{}".to_owned())
            }
        }
    }

    fn sub(
        &mut self,
        node: Option<&Json>,
        at: &str,
        depth: usize,
    ) -> Result<Option<String>, Refusal> {
        node.map(|n| self.schema(n, at, depth + 1)).transpose()
    }

    fn count(&mut self, text: &str) -> Result<(), Refusal> {
        self.written += text.len();
        if self.written > 4 * MAX_BYTES {
            return Err(Refusal(
                "a schema of a body is much larger than 256 KiB".to_owned(),
            ));
        }
        Ok(())
    }

    fn members(&mut self, node: &Json, at: &str, depth: usize) -> Result<Vec<String>, Refusal> {
        let Some(entries) = node.members() else {
            self.findings.unenforced(at, "a schema is not an object");
            return Ok(Vec::new());
        };
        let mut out: Vec<String> = Vec::new();
        let nullable = node.get("nullable").and_then(Json::boolean) == Some(true);
        let min_flag = node.get("exclusiveMinimum").and_then(Json::boolean) == Some(true);
        let max_flag = node.get("exclusiveMaximum").and_then(Json::boolean) == Some(true);
        for (key, value) in entries {
            let here = format!("{at}.{}", plain(key));
            match key.as_str() {
                "$ref" => {
                    let Some(reference) = value.text() else {
                        return Err(Refusal(format!("{here}: a $ref is not a text")));
                    };
                    let (name, _) = self
                        .res
                        .target(reference, "schemas")
                        .map_err(|why| Refusal(format!("{here}: {why}")))?;
                    if self.seen.insert(name.to_owned()) {
                        if self.order.len() >= MAX_DEFS {
                            return Err(Refusal(format!(
                                "{here}: the schema refers to more than 100 components"
                            )));
                        }
                        self.order.push(name.to_owned());
                    }
                    out.push(format!(
                        "\"$ref\":{}",
                        json_string(&format!("#/$defs/{name}"))
                    ));
                    if !self.oas31 && entries.len() > 1 {
                        self.findings.note(
                            &here,
                            "the keys beside $ref are left out, as OpenAPI 3.0 says",
                        );
                        return Ok(out);
                    }
                }
                "type" => {
                    let names: Vec<&str> = match value {
                        Json::Text(name) => vec![name.as_str()],
                        Json::Array(items) => items.iter().filter_map(Json::text).collect(),
                        _ => Vec::new(),
                    };
                    if names.is_empty() || !names.iter().all(|n| types_ok(n)) {
                        self.findings.unenforced(
                            &here,
                            "the type is not a name of a type or a list of them",
                        );
                        continue;
                    }
                    let mut parts: Vec<String> = names.iter().map(|n| json_string(n)).collect();
                    if nullable && !names.contains(&"null") {
                        parts.push(json_string("null"));
                    }
                    out.push(if parts.len() == 1 {
                        format!("\"type\":{}", parts[0])
                    } else {
                        format!("\"type\":{}", list(&parts))
                    });
                }
                "enum" | "const" => {
                    let mut text = String::new();
                    write_json(value, &mut text);
                    if key == "enum" && value.items().is_none_or(|i| i.len() > MAX_ENTRIES) {
                        self.findings
                            .unenforced(&here, "enum is not a list of at most 1000 values");
                        continue;
                    }
                    self.count(&text)?;
                    out.push(format!("{}:{text}", json_string(key)));
                }
                "required" => {
                    let names: Vec<&str> = value
                        .items()
                        .unwrap_or_default()
                        .iter()
                        .filter_map(Json::text)
                        .collect();
                    if value
                        .items()
                        .is_none_or(|i| i.len() != names.len() || i.len() > MAX_ENTRIES)
                    {
                        self.findings
                            .unenforced(&here, "required is not a list of at most 1000 names");
                        continue;
                    }
                    // A property that only the server writes is not asked of a request (OpenAPI: `readOnly`).
                    let kept: Vec<String> = names
                        .iter()
                        .filter(|name| !self.read_only(node, name))
                        .map(|name| json_string(name))
                        .collect();
                    if kept.len() != names.len() {
                        self.findings.note(
                            &here,
                            "a property with readOnly is not asked for in a request",
                        );
                    }
                    out.push(format!("\"required\":{}", list(&kept)));
                }
                "properties" | "patternProperties" | "dependentSchemas" => {
                    let Some(map) = value.members().filter(|m| m.len() <= MAX_ENTRIES) else {
                        self.findings.unenforced(
                            &here,
                            format!("{key} is not an object of at most 1000 entries"),
                        );
                        continue;
                    };
                    let mut parts = Vec::new();
                    for (name, schema) in map {
                        if key == "patternProperties" && pattern::convert(name).is_err() {
                            self.findings.unenforced(
                                &here,
                                format!("the pattern of a name {} is not taken", plain(name)),
                            );
                            continue;
                        }
                        let text =
                            self.schema(schema, &format!("{here}.{}", plain(name)), depth + 1)?;
                        self.count(&text)?;
                        parts.push(format!("{}:{text}", json_string(name)));
                    }
                    out.push(format!("{}:{{{}}}", json_string(key), parts.join(",")));
                }
                "additionalProperties"
                | "items"
                | "not"
                | "if"
                | "then"
                | "else"
                | "contains"
                | "propertyNames"
                | "unevaluatedProperties"
                | "unevaluatedItems" => {
                    if matches!(value, Json::Array(_)) {
                        self.findings
                            .unenforced(&here, format!("{key} as a list is not checked"));
                        continue;
                    }
                    if let Some(text) = self.sub(Some(value), &here, depth)? {
                        self.count(&text)?;
                        out.push(format!("{}:{text}", json_string(key)));
                    }
                }
                "allOf" | "anyOf" | "oneOf" | "prefixItems" => {
                    let Some(items) = value
                        .items()
                        .filter(|i| !i.is_empty() && i.len() <= MAX_ENTRIES)
                    else {
                        self.findings
                            .unenforced(&here, format!("{key} is not a list of 1 to 1000 schemas"));
                        continue;
                    };
                    let mut parts = Vec::new();
                    for (n, schema) in items.iter().enumerate() {
                        let text = self.schema(schema, &format!("{here}[{n}]"), depth + 1)?;
                        self.count(&text)?;
                        parts.push(text);
                    }
                    out.push(format!("{}:{}", json_string(key), list(&parts)));
                }
                "dependentRequired" => {
                    let mut text = String::new();
                    write_json(value, &mut text);
                    self.count(&text)?;
                    out.push(format!("\"dependentRequired\":{text}"));
                }
                "minimum" | "maximum" => {
                    if value.float().is_none() {
                        self.findings.unenforced(
                            &here,
                            format!("{key} is not a number that the engine can compare"),
                        );
                        continue;
                    }
                    let Json::Number(text) = value else { continue };
                    let flagged = if key == "minimum" { min_flag } else { max_flag };
                    let name = match (key.as_str(), flagged) {
                        ("minimum", true) => "exclusiveMinimum",
                        ("maximum", true) => "exclusiveMaximum",
                        (other, _) => other,
                    };
                    out.push(format!("\"{name}\":{text}"));
                }
                "exclusiveMinimum" | "exclusiveMaximum" | "multipleOf" => {
                    if let Json::Bool(_) = value {
                        continue;
                    }
                    if value.float().is_none() {
                        self.findings.unenforced(
                            &here,
                            format!("{key} is not a number that the engine can compare"),
                        );
                        continue;
                    }
                    if let Json::Number(text) = value {
                        out.push(format!("{}:{text}", json_string(key)));
                    }
                }
                "minLength" | "maxLength" | "minItems" | "maxItems" | "minProperties"
                | "maxProperties" | "minContains" | "maxContains" => {
                    match value.integer().filter(|n| *n >= 0) {
                        Some(n) => out.push(format!("{}:{n}", json_string(key))),
                        None => self
                            .findings
                            .unenforced(&here, format!("{key} is not a whole number")),
                    }
                }
                "uniqueItems" => match value.boolean() {
                    Some(flag) => out.push(format!("\"uniqueItems\":{flag}")),
                    None => self
                        .findings
                        .unenforced(&here, "uniqueItems is not true or false"),
                },
                "pattern" => match value.text().map(|text| (text, pattern::convert(text))) {
                    Some((text, Ok(_))) => out.push(format!("\"pattern\":{}", json_string(text))),
                    Some((_, Err(why))) => {
                        self.findings.unenforced(&here, format!("pattern: {why}"))
                    }
                    None => self.findings.unenforced(&here, "pattern is not a text"),
                },
                "format" => {
                    if let Some(format) = value.text() {
                        self.findings.note(
                            &here,
                            format!("the format {} is not checked in a body", plain(format)),
                        );
                    }
                }
                "nullable" if value.boolean() == Some(true) && node.get("type").is_none() => {
                    self.findings.note(
                        &here,
                        if self.oas31 {
                            "nullable is not a keyword of OpenAPI 3.1 and is left out; a type that allows null is written as a list with \"null\""
                        } else {
                            "nullable has no effect without a type beside it (so beside allOf, anyOf or oneOf too), and a null is still refused"
                        },
                    );
                }
                "nullable" => {}
                other if is_annotation(other) => {}
                other => {
                    self.findings.unenforced(
                        &here,
                        format!("the keyword {} is not checked", plain(other)),
                    );
                }
            }
        }
        Ok(out)
    }

    /// Whether the property `name` of the schema `node` is `readOnly`.
    fn read_only(&self, node: &Json, name: &str) -> bool {
        node.get("properties")
            .and_then(|p| p.get(name))
            .and_then(|property| self.res.follow(property, "schemas").ok())
            .and_then(|property| property.get("readOnly"))
            .and_then(Json::boolean)
            == Some(true)
    }
}

/// A value of the document as JSON text.
fn write_json(value: &Json, out: &mut String) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
        Json::Number(text) => out.push_str(text),
        Json::Text(text) => out.push_str(&json_string(text)),
        Json::Array(items) => {
            out.push('[');
            for (n, item) in items.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                write_json(item, out);
            }
            out.push(']');
        }
        Json::Object(members) => {
            out.push('{');
            for (n, (key, item)) in members.iter().enumerate() {
                if n > 0 {
                    out.push(',');
                }
                out.push_str(&json_string(key));
                out.push(':');
                write_json(item, out);
            }
            out.push('}');
        }
    }
}
