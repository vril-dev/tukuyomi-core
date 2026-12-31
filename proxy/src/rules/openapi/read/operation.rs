//! Reads one operation of the document: its parameters and its body.

use super::super::Refusal;
use super::super::escape::{header_ok, lit, plain, selector_ok};
use super::super::model::{Body, Document, Findings, Kind, Names, Operation, Param, Where};
use super::json::Json;
use super::resolver::Resolver;
use super::schema;
use super::template::{Segment, Template};
use super::value;

const MAX_PARAMETERS: usize = 32;
const MAX_SCHEMA_FILES: usize = 60;

#[allow(clippy::too_many_arguments)]
pub(super) fn read_operation(
    res: &Resolver,
    oas31: bool,
    template: &Template,
    shared: Option<&Json>,
    operation: &Json,
    method: &str,
    at: &str,
    doc: &mut Document,
) -> Result<Operation, Refusal> {
    let Some(members) = operation.members() else {
        return Err(Refusal::at(at, "the operation is not an object"));
    };
    let mut params: Vec<Param> = Vec::new();
    // The parameters of the path first, then those of the operation, which replace the ones with the same place and name.
    for (list, op_level) in [(shared, false), (operation.get("parameters"), true)] {
        let Some(list) = list else { continue };
        let Some(items) = list.items() else {
            return Err(Refusal::at(at, "parameters is not a list"));
        };
        if items.len() > MAX_PARAMETERS {
            return Err(Refusal::at(
                at,
                "a list of parameters has more than 32 parameters",
            ));
        }
        let mut seen: Vec<(Where, String)> = Vec::new();
        for (n, item) in items.iter().enumerate() {
            let at_param = if op_level {
                format!("{at}.parameters[{n}]")
            } else {
                format!("{at}(parameters of the path)[{n}]")
            };
            let Some(param) = read_param(res, item, &at_param, &mut doc.findings)? else {
                continue;
            };
            let id = (param.at, param.name.clone());
            if seen.contains(&id) {
                return Err(Refusal::at(
                    &at_param,
                    "the parameter is declared twice in one list",
                ));
            }
            seen.push(id);
            if op_level {
                params.retain(|p| !(p.at == param.at && p.name == param.name));
            }
            params.push(param);
        }
    }
    // The parameters that the template names are checked in the path; the others of the path are left out.
    let mut named: Vec<&str> = Vec::new();
    for segment in &template.segments {
        if let Segment::Param { name, .. } = segment {
            named.push(name);
        }
    }
    for param in params
        .iter()
        .filter(|p| p.at == Where::Path && !named.contains(&p.name.as_str()))
    {
        doc.findings.note(
            at,
            format!(
                "the path parameter {} is not in the path and is left out",
                plain(&param.name)
            ),
        );
    }
    params.retain(|p| p.at != Where::Path || named.contains(&p.name.as_str()));
    for name in named {
        if !params.iter().any(|p| p.at == Where::Path && p.name == name) {
            doc.findings.note(
                at,
                format!(
                    "the path parameter {} is not declared; any value is allowed",
                    plain(name)
                ),
            );
            params.push(Param {
                name: name.to_owned(),
                at: Where::Path,
                required: true,
                kind: Kind::Name,
                names: Names::Own,
                allow_empty: false,
            });
        }
    }
    if params.len() > MAX_PARAMETERS {
        return Err(Refusal::at(at, "the operation has more than 32 parameters"));
    }
    clashes(&params, at)?;
    let body = match operation.get("requestBody") {
        Some(node) => Some(read_body(res, oas31, node, at, doc)?),
        None => None,
    };
    for (key, _) in members {
        match key.as_str() {
            "responses" => doc.findings.count("responses"),
            "security" => doc.findings.count("operation security"),
            "callbacks" => doc.findings.count("callbacks"),
            _ => {}
        }
        if !matches!(
            key.as_str(),
            "parameters"
                | "requestBody"
                | "responses"
                | "tags"
                | "summary"
                | "description"
                | "operationId"
                | "deprecated"
                | "security"
                | "servers"
                | "externalDocs"
                | "callbacks"
        ) && !key.starts_with("x-")
        {
            doc.findings
                .note(at, format!("the key {} is not read", plain(key)));
        }
    }
    let names_open = params
        .iter()
        .any(|p| matches!(p.names, Names::Properties { open: true, .. }));
    if names_open {
        doc.findings.note(
            at,
            "an object in the query allows properties that the document does not name, so the names of the query are not checked for this operation",
        );
    }
    Ok(Operation {
        method: method.to_ascii_uppercase(),
        params,
        body,
        names_open,
    })
}

/// Two parameters that a selector of a rule cannot tell apart: Coraza and ModSecurity pick a name without regard to the
/// case, and Coraza picks `a_b` for `a.b` as well.
fn clashes(params: &[Param], at: &str) -> Result<(), Refusal> {
    let key = |p: &Param| (p.at, p.name.to_ascii_lowercase().replace('.', "_"));
    for (n, a) in params.iter().enumerate() {
        if a.at == Where::Path {
            continue;
        }
        if params[n + 1..].iter().any(|b| key(a) == key(b)) {
            return Err(Refusal::at(
                at,
                &format!(
                    "two parameters have names that a rule cannot tell apart ({})",
                    plain(&a.name)
                ),
            ));
        }
    }
    Ok(())
}

fn read_param(
    res: &Resolver,
    node: &Json,
    at: &str,
    findings: &mut Findings,
) -> Result<Option<Param>, Refusal> {
    let node = res
        .follow(node, "parameters")
        .map_err(|why| Refusal::at(at, &why))?;
    let Some(name) = node.get("name").and_then(Json::text) else {
        return Err(Refusal::at(at, "the parameter has no name"));
    };
    let Some(place) = node.get("in").and_then(Json::text) else {
        return Err(Refusal::at(at, "the parameter has no `in`"));
    };
    let at = format!("{at}({})", plain(name));
    let place = match place {
        "path" => Where::Path,
        "query" => Where::Query,
        "header" => Where::Header,
        "cookie" => {
            findings.note(&at, "a cookie parameter is not checked");
            return Ok(None);
        }
        _ => {
            return Err(Refusal::at(
                &at,
                "`in` is not path, query, header or cookie",
            ));
        }
    };
    if place == Where::Header
        && ["accept", "content-type", "authorization"].contains(&name.to_ascii_lowercase().as_str())
    {
        findings.note(
            &at,
            "a parameter named Accept, Content-Type or Authorization is left out, as OpenAPI says",
        );
        return Ok(None);
    }
    if name.len() > 128 || lit(name).is_none() {
        return Err(Refusal::at(
            &at,
            "the name has more than 128 bytes or a byte that is not 0x20 to 0x7e",
        ));
    }
    let required =
        place == Where::Path || node.get("required").and_then(Json::boolean) == Some(true);
    let style = node.get("style").and_then(Json::text);
    let form = place == Where::Query && matches!(style, None | Some("form"));
    let simple = place != Where::Query && matches!(style, None | Some("simple"));
    let explode = node.get("explode").and_then(Json::boolean).unwrap_or(form);
    if node.get("allowReserved").is_some() {
        findings.count("allowReserved");
    }
    let allow_empty =
        place == Where::Query && node.get("allowEmptyValue").and_then(Json::boolean) == Some(true);
    if allow_empty {
        findings.count("allowEmptyValue");
    }
    // The names that the parameter puts in the query: an object is written as `name[property]` (deepObject) or as one
    // name for each property (form, exploded).
    let mut names = Names::Own;
    if place == Where::Query {
        let shape = node
            .get("schema")
            .and_then(|schema| value::object_shape(res, schema));
        if style == Some("deepObject") {
            names = Names::Deep;
        } else if let (true, true, Some((props, open))) = (form, explode, shape) {
            let open = open || props.iter().any(|p| lit(p).is_none() || p.len() > 128);
            names = Names::Properties { names: props, open };
        }
    }
    let mut kind = if node.get("content").is_some() {
        findings.unenforced(&at, "a parameter with `content` is not checked");
        Kind::Name
    } else if !(form || simple) {
        let what = if style == Some("deepObject") {
            "the properties of a deepObject are not checked; a name of the form name[...] is allowed in the query".to_owned()
        } else {
            format!("the style {} is not checked", plain(style.unwrap_or("")))
        };
        findings.unenforced(&at, what);
        Kind::Name
    } else {
        match node.get("schema") {
            Some(schema) => value::kind_of(res, schema, explode, &at, findings),
            None => Kind::Name,
        }
    };
    if let Kind::Array { item, explode, .. } = &mut kind {
        if place == Where::Header {
            *explode = false;
        }
        // A list in one value is checked by the expression of the type; the other limits of an item are not checked.
        let rest = item.rx.iter().any(|rx| !rx.anchored)
            || item.min.is_some()
            || item.max.is_some()
            || item.min_len.is_some()
            || item.max_len.is_some();
        if !*explode && rest {
            findings.unenforced(&at, "the items of a list in one value are checked by their type only, not by their other limits");
            item.rx.retain(|rx| rx.anchored);
            (item.min, item.max, item.min_len, item.max_len) = (None, None, None, None);
        }
    }
    if place == Where::Path && matches!(kind, Kind::Array { .. }) {
        findings.unenforced(&at, "an array in a path is not checked");
        kind = Kind::Name;
    }
    let selectable = match place {
        Where::Query => selector_ok(name),
        Where::Header => header_ok(name),
        Where::Path => true,
    };
    if !selectable {
        if required || kind != Kind::Name {
            findings.unenforced(
                &at,
                if required && place == Where::Query {
                    "the name cannot be written as a variable of a rule, so the name is allowed and nothing of the value is checked (that the name is there is checked)"
                } else if required {
                    "the name cannot be written as a variable of a rule, so the name is allowed and nothing of the value is checked, nor whether it is there"
                } else {
                    "the name cannot be written as a variable of a rule, so the name is allowed and nothing of the value is checked"
                },
            );
        }
        kind = Kind::Name;
    }
    if required && matches!(names, Names::Properties { .. }) {
        findings.unenforced(
            &at,
            "the parameter is required, and the rules do not check whether any of the properties of its object is in the query",
        );
    }
    Ok(Some(Param {
        names,
        allow_empty,
        name: name.to_owned(),
        at: place,
        required,
        kind,
    }))
}

/// The media types that the proxy lets through on a route that is inspected (`proxy/src/gateway/inbound/head.rs`).
fn reachable(media: &str) -> bool {
    matches!(
        media,
        "application/x-www-form-urlencoded"
            | "multipart/form-data"
            | "application/json"
            | "application/xml"
            | "text/xml"
    ) || (media.starts_with("application/")
        && (media.ends_with("+json") || media.ends_with("+xml")))
        || media.contains('*')
}

fn json_type(media: &str) -> bool {
    media == "application/json" || (media.starts_with("application/") && media.ends_with("+json"))
}

fn read_body(
    res: &Resolver,
    oas31: bool,
    node: &Json,
    at: &str,
    doc: &mut Document,
) -> Result<Body, Refusal> {
    let at = format!("{at}.requestBody");
    let node = res
        .follow(node, "requestBodies")
        .map_err(|why| Refusal::at(&at, &why))?;
    let required = node.get("required").and_then(Json::boolean) == Some(true);
    let mut types: Vec<String> = Vec::new();
    let mut schema = None;
    let mut schema_text: Option<String> = None;
    let content = node
        .get("content")
        .and_then(Json::members)
        .unwrap_or_default();
    if content.is_empty() {
        doc.findings.note(
            &at,
            "the request body declares no media type, so its type is not checked",
        );
    }
    for (media, entry) in content {
        let essence = media
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let ok = !essence.is_empty()
            && essence.len() <= 100
            && essence
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+*/-".contains(&b));
        if !ok {
            doc.findings.unenforced(
                &at,
                format!(
                    "the media type {} is not a media type that a rule can check",
                    plain(media)
                ),
            );
            continue;
        }
        if media.contains(';') {
            doc.findings.note(
                &at,
                format!(
                    "the parameters of the media type {} are not checked",
                    plain(media)
                ),
            );
        }
        if !types.contains(&essence) {
            types.push(essence.clone());
        }
        if json_type(&essence) {
            if let Some(root) = entry.get("schema") {
                // A schema that is only a reference is the same file wherever it is used, so it is made once.
                let by_ref = root
                    .members()
                    .filter(|m| m.len() == 1)
                    .and_then(|_| root.get("$ref"))
                    .and_then(Json::text);
                let cached = by_ref.and_then(|r| doc.by_ref.get(r).cloned());
                let text = match cached {
                    Some(text) => text,
                    None => {
                        let text = schema::file(
                            res,
                            oas31,
                            root,
                            &format!("{at}.content"),
                            &mut doc.findings,
                        )?;
                        if let Some(r) = by_ref {
                            doc.by_ref.insert(r.to_owned(), text.clone());
                        }
                        text
                    }
                };
                match &schema_text {
                    None => schema_text = Some(text),
                    Some(first) if *first == text => {}
                    Some(_) => doc.findings.unenforced(
                        &at,
                        "the JSON media types of the body have different schemas; only the first is checked",
                    ),
                }
            }
        } else if essence.contains('*') {
            doc.findings.note(
                &at,
                "a media type with * is declared, so the type of the body is not checked",
            );
        } else if !essence.contains("json") {
            doc.findings.note(
                &at,
                format!("the content of a body of type {essence} is not checked"),
            );
        }
    }
    if !types.is_empty() && !types.iter().any(|t| reachable(t)) {
        doc.findings.unenforced(
            &at,
            "the proxy answers 415 to every media type of this body, so no request reaches the rules",
        );
    }
    if let Some(text) = schema_text {
        let found = match doc.schemas.iter().position(|s| *s == text) {
            Some(found) => found,
            None => {
                if doc.schemas.len() >= MAX_SCHEMA_FILES {
                    return Err(Refusal::at(
                        &at,
                        "the document has more than 60 different schemas of bodies",
                    ));
                }
                doc.schemas.push(text);
                doc.schemas.len() - 1
            }
        };
        schema = Some(found);
        doc.json_bodies += 1;
    }
    Ok(Body {
        required,
        types,
        schema,
    })
}
