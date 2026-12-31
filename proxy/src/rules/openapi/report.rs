//! The report: what the rules check of each operation, what they do not check, and what was left out.

use super::escape::plain;
use super::model::{Findings, Note, Unenforced};
use super::table::Entry;

/// A number and what it counts, in the singular for one.
pub(crate) fn counted(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

pub(super) struct Facts<'a> {
    pub(super) name: &'a str,
    pub(super) engine: &'a str,
    pub(super) block: bool,
    pub(super) document_sha256: &'a str,
    pub(super) operations: usize,
    pub(super) rules: usize,
    pub(super) json_bodies: usize,
    pub(super) schema_files: usize,
}

fn lines(out: &mut String, title: &str, items: &[(&str, &str)], more: usize) {
    out.push_str(&format!("{title}: {}\n", items.len() + more));
    for (at, what) in items {
        out.push_str(&format!("  {at}: {what}\n"));
    }
    if more > 0 {
        out.push_str(&format!("  and {more} more\n"));
    }
    out.push('\n');
}

pub(super) fn unenforced_lines(findings: &Findings) -> Vec<String> {
    findings
        .unenforced
        .iter()
        .map(|Unenforced { at, what }| format!("{at}: {what}"))
        .collect()
}

pub(super) fn text(facts: &Facts, findings: &Findings, entries: &[Entry]) -> String {
    let mut out = String::new();
    out.push_str("Report of tukuyomi-proxy rules openapi\n\n");
    out.push_str(&format!(
        "name {}, engine {}, rules {}\ndocument sha256 {}\n{}, {}",
        facts.name,
        facts.engine,
        if facts.block { "block" } else { "detect" },
        facts.document_sha256,
        counted(facts.operations, "operation", "operations"),
        counted(facts.rules, "rule", "rules")
    ));
    out.push_str(&format!(
        ", {}\n\n",
        counted(facts.schema_files, "schema file", "schema files")
    ));
    let unenforced: Vec<(&str, &str)> = findings
        .unenforced
        .iter()
        .map(|u| (u.at.as_str(), u.what.as_str()))
        .collect();
    lines(
        &mut out,
        "Declared in the document and not checked by any rule",
        &unenforced,
        findings.more_unenforced,
    );
    let notes: Vec<(&str, &str)> = findings
        .notes
        .iter()
        .map(|Note { at, what }| (at.as_str(), what.as_str()))
        .collect();
    lines(
        &mut out,
        "Left out, by design or because it says nothing to check",
        &notes,
        findings.more_notes,
    );
    if facts.json_bodies > 0 && facts.schema_files == 0 {
        out.push_str(&format!(
            "{} with a JSON body. ModSecurity does not check the content of a body, only its type and whether there is one.\n\n",
            counted(facts.json_bodies, "operation", "operations")
        ));
    }
    out.push_str("Numbers of the rules (the log tells only the number)\n");
    let mut last = "";
    for entry in entries {
        if entry.operation != last {
            last = &entry.operation;
            out.push_str(&format!(
                "\n  {}\n",
                if last.is_empty() { "(the file)" } else { last }
            ));
        }
        let status = if entry.status == 0 {
            String::new()
        } else {
            format!(" -> {}", entry.status)
        };
        out.push_str(&format!(
            "    {} {}{status}\n",
            entry.id,
            plain(&entry.check)
        ));
    }
    out
}
