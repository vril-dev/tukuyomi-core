//! The text of the rule file.
//!
//! Every rule is a `SecRule` of the common form of both engines, in the order: the scope, the paths (the more exact
//! first), the answer for a path that no rule names, and then the body in phase 2. A request that is not in the scope
//! is taken to the end (`skipAfter`); a path that matches takes the request to the end of its rules. The rules that
//! stop a request in the end of the paths (no path, an ambiguous path, a method that is not declared) also take it to
//! the end when the file only detects, so that the log has the one reason and not the ones that follow from it.
//!
//! What is in a rule that the document gave is written by `escape`; no text of the document is in a comment, a `msg`
//! or a name of a marker. The checks of the inspectors (`checkRules`, `checkMarkers`, and `guard` of ModSecurity) look
//! at the whole text of a rule file; nothing of the document is in it as a word.

use super::escape::{lit_bytes, plain};
use super::model::{Document, Operation, Where};
use super::read::pattern;
use super::table::Table;
use super::{Options, Refusal};
use crate::rules::bundle::MAX_FILE_BYTES;

mod body;
mod param;
mod path;

/// The rule of every request that the proxy has, and CRS has, ambiguous in the sense of `gateway/route/path.rs`: a
/// `\` or `;`, `//`, a segment `.` or `..`, and the escapes of `.`, `/`, `%` and `\` and of NUL. It is read in the target
/// as it was sent, up to the `?`.
const AMBIGUOUS: &str = "(?i)\\A[^?]*(?:[\\x{5c}\\x{3b}]|\\x{2f}\\x{2f}|\\x{25}(?:2[ef5]|5c|00)|\\x{2f}\\.\\.?(?:[\\x{2f}?]|\\z))";
/// A `Host` that the proxy reads: names of letters, digits, `-` and `.`, or an address in brackets, and a port.
const READABLE_HOST: &str =
    "(?i)\\A(?:\\x{5b}[0-9a-f:.]+\\x{5d}|(?:[a-z0-9-]+\\.)*[a-z0-9-]+\\.?)(?::[1-9][0-9]{0,4})?\\z";
/// What a back end may read in a second way, in the path after one decoding, which ordinary pages do not have: a control
/// character or a `\`, `/.;` and `/..;` (Tomcat), and the escapes of `.`, `/`, `%` and `\` that are left (written twice).
const SECOND_READING: &str =
    "(?i)[\\x{00}-\\x{1f}\\x{5c}\\x{7f}]|\\x{2f}\\.\\.?;|\\x{25}(?:2[ef5]|5c)";
/// A JSON media type, with parameters.
pub(super) const JSON_TYPE: &str = "(?i)\\Aapplication\\x{2f}(?:json|[^\\x{2f};\\x{20}\\x{09}]+\\+json)(?:[\\x{20}\\x{09}]*;(?s:.)*)?\\z";

/// Conditions of a rule, from the first to the last of a chain. `how` is the transformation that comes after `t:none`.
pub(super) struct Cond {
    pub(super) var: String,
    pub(super) op: String,
    pub(super) how: &'static str,
}

pub(super) fn cond(var: &str, op: &str) -> Cond {
    Cond {
        var: var.to_owned(),
        op: op.to_owned(),
        how: "",
    }
}

pub(super) struct Emitter<'a> {
    pub(super) doc: &'a Document,
    pub(super) s: &'a Options,
    pub(super) table: &'a mut Table,
    pub(super) out: String,
    /// The file is as large as `rules import` takes, or a rule would not be read: nothing more is written.
    pub(super) stop: Option<String>,
    pub(super) schema_files: &'a [String],
    /// `OAS_<name>`, in a name of a marker.
    pub(super) mark: String,
    /// `oas_<name>`, in the name of a variable.
    pub(super) var: String,
    /// The number of the operations that have been written, and those of them that have a body, for phase 2.
    pub(super) op_no: usize,
    pub(super) later: Vec<(usize, String, Operation)>,
}

/// The text of the rule file.
pub(super) fn emit(
    doc: &Document,
    settings: &Options,
    table: &mut Table,
    schema_files: &[String],
) -> Result<String, Refusal> {
    let mut e = Emitter {
        doc,
        s: settings,
        table,
        out: String::new(),
        stop: None,
        schema_files,
        mark: format!("OAS_{}", settings.name),
        // `_` and `-` of the name are written as `_u` and `_d`, so that two names never make one variable.
        var: format!(
            "oas_{}",
            settings.name.replace('_', "_u").replace('-', "_d")
        ),
        op_no: 0,
        later: Vec::new(),
    };
    e.header();
    e.scope()?;
    e.paths()?;
    e.close();
    e.body_phase()?;
    e.out.push_str(&format!("SecMarker {}_END\n", e.mark));
    match e.stop {
        Some(why) => Err(Refusal(why)),
        None => Ok(e.out),
    }
}

impl Emitter<'_> {
    pub(super) fn line(&mut self, text: &str) {
        if self.stop.is_some() {
            return;
        }
        if text.len() > 60_000 {
            self.stop = Some("a line of the rules would be longer than 60000 bytes, which the inspectors do not read".to_owned());
            return;
        }
        if self.out.len() + text.len() >= MAX_FILE_BYTES as usize {
            self.stop = Some(
                "the file of rules would be 2 MiB or larger, which `rules import` does not take"
                    .to_owned(),
            );
            return;
        }
        self.out.push_str(text);
        self.out.push('\n');
    }

    /// The actions that make a check: it logs and lets the request go on when the file only detects, and it stops the
    /// request with `status` when it blocks.
    pub(super) fn act(&self, status: u16) -> String {
        if self.s.block {
            format!("deny,status:{status},log")
        } else {
            "pass,log".to_owned()
        }
    }

    /// `SecRule` with the conditions `conds` (a chain if there is more than one), the number `id`, and `actions`.
    pub(super) fn sec(&mut self, id: u32, phase: u8, conds: &[Cond], actions: &str) {
        if self.stop.is_some() {
            return;
        }
        for (at, c) in conds.iter().enumerate() {
            // What the import would refuse is not written: Coraza does not take nested repeat counts over 1000.
            if let Some(expression) =
                c.op.strip_prefix("!@rx ")
                    .or_else(|| c.op.strip_prefix("@rx "))
                && !pattern::repeats_ok(expression)
            {
                self.stop = Some("an expression of a rule has repeat counts that are nested over 1000, which Coraza does not read".to_owned());
                return;
            }
            let last = at + 1 == conds.len();
            let how = if c.how.is_empty() {
                "t:none".to_owned()
            } else {
                format!("t:none,t:{}", c.how)
            };
            let chain = if last { "" } else { ",chain" };
            if at == 0 {
                self.line(&format!(
                    "SecRule {} \"{}\" \"id:{id},phase:{phase},{how},{actions}{chain}\"",
                    c.var, c.op
                ));
            } else {
                self.line(&format!(
                    "    SecRule {} \"{}\" \"{how}{chain}\"",
                    c.var, c.op
                ));
            }
        }
    }

    pub(super) fn action(&mut self, id: u32, phase: u8, actions: &str) {
        self.line(&format!("SecAction \"id:{id},phase:{phase},{actions}\""));
    }

    pub(super) fn marker(&mut self, name: &str) {
        self.line(&format!("SecMarker {name}"));
    }

    fn header(&mut self) {
        let mode = if self.s.block { "block" } else { "detect" };
        let engine = self.s.engine.name();
        self.line("# Made by tukuyomi-proxy rules openapi. Do not change this file: make it again from the document.");
        self.line(&format!(
            "# name {}, engine {engine}, mode {mode}",
            self.s.name
        ));
    }

    /// The host and the path that the file is about; a request outside them goes to the end.
    fn scope(&mut self) -> Result<(), Refusal> {
        let end = format!("skipAfter:{}_END", self.mark);
        let done = format!("skipAfter:{}_DONE", self.mark);
        // 1. The host. A host that is not one of the listed is out; so is one that the proxy reads and that is not listed.
        // A host that it cannot read could be sent to the same back end by the default upstream, so it stays in.
        let mut alternatives = Vec::new();
        for host in &self.s.hosts {
            match host.strip_prefix("*.") {
                // One or more labels in front of the name, as the route `*.name` takes them.
                Some(name) => {
                    alternatives.push(format!("(?:[a-z0-9-]+\\x{{2e}})+{}", lit_bytes(name)))
                }
                None => alternatives.push(lit_bytes(host)),
            }
        }
        let hosts = format!(
            "(?i)\\A(?:{})\\.?(?::[0-9]{{1,5}})?\\z",
            alternatives.join("|")
        );
        let id = self.table.fixed(
            1,
            "scope:host",
            "the Host is not one of the hosts of the document",
            0,
        );
        self.sec(
            id,
            1,
            &[
                cond("REQUEST_HEADERS:Host", &format!("!@rx {hosts}")),
                cond("REQUEST_HEADERS:Host", &format!("@rx {READABLE_HOST}")),
            ],
            &format!("pass,nolog,{end}"),
        );
        // 2. The path: the decoded path begins with the prefix, or it does after the path is cleaned, with a `;` and the text
        // after it allowed behind each segment, or it has a form that a back end may read in a second way.
        if self.s.prefix != "/" {
            let segments: Vec<&str> = self.s.prefix[1..].split('/').collect();
            let prefix = format!(
                "\\x{{2f}}{}",
                segments
                    .iter()
                    .map(|s| lit_bytes(s))
                    .collect::<Vec<_>>()
                    .join("\\x{2f}")
            );
            let direct = format!("(?i)\\A{prefix}(?:\\x{{2f}}|\\z)");
            let cleaned = format!(
                "(?i)\\A\\x{{2f}}*{}(?:\\x{{2f}}|\\z)",
                segments
                    .iter()
                    .map(|s| format!(
                        "{}[\\x{{2e}}\\x{{20}}]*(?:\\x{{3b}}[^\\x{{2f}}]*)?",
                        lit_bytes(s)
                    ))
                    .collect::<Vec<_>>()
                    .join("\\x{2f}+")
            );
            let id = self
                .table
                .fixed(2, "scope:path", "the path is not under the prefix", 0);
            self.sec(
                id,
                1,
                &[
                    cond("REQUEST_FILENAME", &format!("!@rx {direct}")),
                    Cond {
                        var: "REQUEST_FILENAME".to_owned(),
                        op: format!("!@rx {cleaned}"),
                        how: "normalisePath",
                    },
                    cond("REQUEST_FILENAME", &format!("!@rx {SECOND_READING}")),
                    // A letter that is written as an escape twice (`%2561` for `a`) is the prefix after one more decoding.
                    Cond {
                        var: "REQUEST_FILENAME".to_owned(),
                        op: format!("!@rx {cleaned}"),
                        how: "urlDecodeUni,t:normalisePath",
                    },
                ],
                &format!("pass,nolog,{end}"),
            );
        }
        // 3. The methods that CRS allows, if nothing has set them yet: the operations of the document add their own.
        let id = self
            .table
            .fixed(4, "init:allowed-methods", "the methods of CRS", 0);
        self.sec(
            id,
            1,
            &[cond("&TX:allowed_methods", "@eq 0")],
            "pass,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS'",
        );
        // 4. A path that can be read in more than one way is not a path of the document.
        let id = self.table.fixed(
            3,
            "path:ambiguous",
            "the path can be read in more than one way",
            404,
        );
        let actions = format!("{},{done}", self.act(404));
        self.sec(
            id,
            1,
            &[cond("REQUEST_URI_RAW", &format!("@rx {AMBIGUOUS}"))],
            &actions,
        );
        Ok(())
    }

    /// The answer for a path that no rule named, and the end of the rules of phase 1.
    fn close(&mut self) {
        let id = self.table.fixed(
            5,
            "path:undeclared",
            "the path is not a path of the document",
            404,
        );
        let actions = format!("{},msg:'OAS'", self.act(404));
        self.action(id, 1, &actions);
        let done = format!("{}_DONE", self.mark);
        self.marker(&done);
    }

    fn paths(&mut self) -> Result<(), Refusal> {
        let doc = self.doc;
        for (at, item) in doc.paths.iter().enumerate() {
            self.path(at, item)?;
        }
        Ok(())
    }

    pub(super) fn label(method: &str, template: &str) -> String {
        format!("{method} {}", plain(template))
    }

    pub(super) fn selector(place: Where, name: &str) -> String {
        match place {
            Where::Query => format!("ARGS_GET:{name}"),
            Where::Header => format!("REQUEST_HEADERS:{name}"),
            Where::Path => String::new(),
        }
    }
}
