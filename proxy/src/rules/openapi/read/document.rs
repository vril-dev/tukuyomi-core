//! Reads the document: the paths and their operations, what is left out, and `servers`.
//!
//! The text is JSON of OpenAPI 3.0 or 3.1 (no Swagger 2.0, no YAML). Every limit that bounds the work or the output is
//! checked while the document is read. A reference (`$ref`) is followed only to a component of the same document, only to
//! the kind that the place needs (`#/components/parameters/<name>` for a parameter, and so on), with a chain of at most 16
//! and at most 100000 references followed in all, so that a document in which a reference comes round or grows by every
//! step ends in a refusal and not in a long run (`resolver`).

use std::collections::HashMap;

use super::super::Refusal;
use super::super::escape::plain;
use super::super::model::{Document, Findings, PathItem};
use super::json::{self, Json};
use super::operation::read_operation;
use super::resolver::Resolver;
use super::template::{self, Template};

pub(crate) const MAX_BYTES: usize = 4 << 20;
const MAX_OPERATIONS: usize = 500;

const METHODS: [&str; 8] = [
    "get", "put", "post", "delete", "options", "head", "patch", "trace",
];

/// Reads the text of a document.
pub(crate) fn read(bytes: &[u8], prefix: &str) -> Result<Document, Refusal> {
    if bytes.len() > MAX_BYTES {
        return Err(Refusal("the document is larger than 4 MiB".to_owned()));
    }
    let root = json::parse(bytes).map_err(|e| match &e.key {
        Some(key) => Refusal(format!(
            "the document has the key {} twice in one object (line {}, column {})",
            plain(key),
            e.line,
            e.column
        )),
        None => Refusal(format!("the document is not JSON: {e}")),
    })?;
    let version = root.get("openapi").and_then(Json::text).unwrap_or("");
    let oas31 = version.starts_with("3.1.");
    if !(oas31 || version.starts_with("3.0.")) {
        return Err(Refusal(
            "the document is not OpenAPI 3.0 or 3.1 (its openapi is not 3.0.x or 3.1.x)".to_owned(),
        ));
    }
    let Some(paths) = root.get("paths").and_then(Json::members) else {
        return Err(Refusal("the document has no paths".to_owned()));
    };
    let res = Resolver::new(&root);
    let mut doc = Document {
        paths: Vec::new(),
        schemas: Vec::new(),
        findings: Findings::default(),
        json_bodies: 0,
        by_ref: HashMap::new(),
    };
    let mut operations = 0;
    for (path, item) in paths {
        if path.starts_with("x-") {
            continue;
        }
        let at = format!("paths.{}", plain(path));
        let template = Template::parse(path).map_err(|why| Refusal::at(&at, why))?;
        let Some(item_members) = item.members() else {
            return Err(Refusal::at(&at, "the path item is not an object"));
        };
        if item.get("$ref").is_some() {
            return Err(Refusal::at(&at, "a path item with $ref is not supported"));
        }
        let mut ops = Vec::new();
        for method in METHODS {
            let Some(operation) = item.get(method) else {
                continue;
            };
            operations += 1;
            if operations > MAX_OPERATIONS {
                return Err(Refusal(
                    "the document has more than 500 operations".to_owned(),
                ));
            }
            let at_op = format!("{at}.{method}");
            ops.push(read_operation(
                &res,
                oas31,
                &template,
                item.get("parameters"),
                operation,
                method,
                &at_op,
                &mut doc,
            )?);
            // What cannot be made is not read to the end: the rest would be as costly as the whole.
            if let Some(why) = doc.findings.refusal.take() {
                return Err(Refusal(why));
            }
        }
        for (key, _) in item_members {
            if !METHODS.contains(&key.as_str())
                && !matches!(
                    key.as_str(),
                    "parameters" | "summary" | "description" | "servers"
                )
                && !key.starts_with("x-")
            {
                doc.findings
                    .note(&at, format!("the key {} is not read", plain(key)));
            }
        }
        if ops.is_empty() {
            doc.findings.note(&at, "the path has no operation");
            continue;
        }
        doc.paths.push(PathItem { template, ops });
    }
    if operations == 0 {
        return Err(Refusal("the document has no operation".to_owned()));
    }
    let templates: Vec<Template> = doc.paths.iter().map(|p| p.template.clone()).collect();
    let order = template::order(&templates).map_err(|(a, b, same)| {
        Refusal(if same {
            format!(
                "the paths {} and {} are the same path with other names of parameters",
                plain(&templates[a].text),
                plain(&templates[b].text)
            )
        } else {
            format!(
                "the paths {} and {} can match one request and neither is the more exact",
                plain(&templates[a].text),
                plain(&templates[b].text)
            )
        })
    })?;
    let mut slots: Vec<Option<PathItem>> = doc.paths.drain(..).map(Some).collect();
    doc.paths = order
        .into_iter()
        .filter_map(|at| slots[at].take())
        .collect();
    for (key, _) in root
        .get("callbacks")
        .and_then(Json::members)
        .unwrap_or_default()
    {
        doc.findings
            .note("callbacks", format!("{} is not checked", plain(key)));
    }
    if root.get("webhooks").is_some() {
        doc.findings.note("webhooks", "webhooks are not checked");
    }
    if root.get("security").is_some() {
        doc.findings
            .note("security", "security requirements are not checked");
    }
    if root
        .get("components")
        .and_then(|c| c.get("securitySchemes"))
        .is_some()
    {
        doc.findings.note(
            "components.securitySchemes",
            "security schemes are not checked",
        );
    }
    servers(&root, prefix, &mut doc.findings);
    let counts = std::mem::take(&mut doc.findings.counts);
    for (kind, n) in counts {
        let what = match kind {
            "responses" => "responses are not checked",
            "operation security" => "security requirements are not checked",
            "callbacks" => "callbacks are not checked",
            "allowReserved" => {
                "allowReserved is not read: the rules read the value after it is decoded"
            }
            "allowEmptyValue" => "an empty value is let through, as allowEmptyValue says",
            _ => "is not checked",
        };
        doc.findings.note(
            kind,
            format!("{what} ({})", super::super::counted(n, "place", "places")),
        );
    }
    if let Some(why) = doc.findings.refusal.take() {
        return Err(Refusal(why));
    }
    Ok(doc)
}

/// `servers` is not read for the host and the prefix, which `--host` and `--prefix` give; what it says of the path is
/// compared with the prefix, so that a document and an option that do not fit are seen.
fn servers(root: &Json, prefix: &str, findings: &mut Findings) {
    let Some(list) = root.get("servers").and_then(Json::items) else {
        return;
    };
    findings.note(
        "servers",
        "servers is not used: --host and --prefix say where the API is",
    );
    for (n, server) in list.iter().enumerate() {
        let Some(url) = server.get("url").and_then(Json::text) else {
            continue;
        };
        let at = format!("servers[{n}]");
        if url.contains('{') {
            findings.note(&at, "the url has variables, which are not read, so its path is not compared with --prefix");
            continue;
        }
        let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
        let path = rest.find('/').map_or("", |at| &rest[at..]);
        let path = path
            .split(['?', '#'])
            .next()
            .unwrap_or("")
            .trim_end_matches('/');
        let wanted = if prefix == "/" { "" } else { prefix };
        if path != wanted {
            findings.note(
                &at,
                format!("the path of the url ({}) is not the --prefix ({}), and the document's paths are taken after the prefix", plain(if path.is_empty() { "/" } else { path }), plain(prefix)),
            );
        }
    }
}
