//! The rules of one path: whether the request is for it, the method, and the operations.

use super::super::Refusal;
use super::super::escape::{lit_bytes, plain};
use super::super::model::{Operation, PathItem};
use super::super::read::template::{Segment, Template};
use super::{Emitter, cond};

/// What stands for a parameter in the expression of a path.
pub(super) enum Slot<'a> {
    /// Anything but a `/`.
    Any,
    /// A value of the type, as the expression says, in a group that does not capture.
    Typed(&'a str),
    /// The value of the parameter that is captured, in the group `(...)`, of the type if it has one.
    Capture(Option<&'a str>),
}

impl Emitter<'_> {
    /// The expression of the whole path (the prefix and the template). `slot` says what stands for each parameter.
    pub(super) fn path_regex<'s>(
        &self,
        template: &Template,
        slot: impl Fn(&str) -> Slot<'s>,
    ) -> String {
        let mut out = String::from("\\A");
        if self.s.prefix != "/" {
            for segment in self.s.prefix[1..].split('/') {
                out.push_str("\\x{2f}");
                out.push_str(&lit_bytes(segment));
            }
        }
        for segment in &template.segments {
            out.push_str("\\x{2f}");
            match segment {
                Segment::Literal(text) => out.push_str(&lit_bytes(text)),
                Segment::Param {
                    prefix,
                    name,
                    suffix,
                } => {
                    out.push_str(&lit_bytes(prefix));
                    match slot(name) {
                        Slot::Any => out.push_str("[^\\x{2f}]+"),
                        Slot::Typed(text) => out.push_str(&format!("(?:{text})")),
                        Slot::Capture(Some(text)) => out.push_str(&format!("({text})")),
                        Slot::Capture(None) => out.push_str("([^\\x{2f}]+)"),
                    }
                    out.push_str(&lit_bytes(suffix));
                }
            }
        }
        if template.segments.is_empty() {
            out.push_str("\\x{2f}");
        }
        out.push_str("\\z");
        out
    }

    pub(super) fn path(&mut self, at: usize, item: &PathItem) -> Result<(), Refusal> {
        let template = &item.template;
        let text = plain(&template.text);
        let mark = format!("{}_P{at}", self.mark);
        let done = format!("skipAfter:{}_DONE", self.mark);
        let id = self.table.id(
            &format!("{text}|match"),
            &text,
            "the request is for this path",
            0,
        )?;
        let generic = self.path_regex(template, |_| Slot::Any);
        self.sec(
            id,
            1,
            &[cond("REQUEST_FILENAME", &format!("!@rx {generic}"))],
            &format!("pass,nolog,skipAfter:{mark}"),
        );
        let declared: Vec<&str> = item.ops.iter().map(|op| op.method.as_str()).collect();
        let mut allowed: Vec<&str> = declared.clone();
        if declared.contains(&"GET") && !declared.contains(&"HEAD") {
            allowed.push("HEAD");
        }
        let methods = |list: &[&str]| {
            format!(
                "\\A(?:{})\\z",
                list.iter()
                    .map(|m| lit_bytes(m))
                    .collect::<Vec<_>>()
                    .join("|")
            )
        };
        // A request that asks, as a browser does, which methods it may use: it is let through if it asks for a method that is declared.
        let id = self.table.id(
            &format!("{text}|preflight"),
            &text,
            "a request that asks for a method that is declared",
            0,
        )?;
        self.sec(
            id,
            1,
            &[
                cond("REQUEST_METHOD", "@streq OPTIONS"),
                cond(
                    "REQUEST_HEADERS:Access-Control-Request-Method",
                    &format!("@rx {}", methods(&allowed)),
                ),
            ],
            &format!("pass,nolog,{done}"),
        );
        let mut gate = allowed.clone();
        if declared.contains(&"OPTIONS") {
            gate.push("OPTIONS");
        } else {
            gate.retain(|m| *m != "OPTIONS");
        }
        let id = self.table.id(
            &format!("{text}|method"),
            &text,
            "the method is not declared for this path",
            405,
        )?;
        let actions = format!("{},{done}", self.act(405));
        self.sec(
            id,
            1,
            &[cond("REQUEST_METHOD", &format!("!@rx {}", methods(&gate)))],
            &actions,
        );
        let head_alias = declared.contains(&"GET") && !declared.contains(&"HEAD");
        for op in &item.ops {
            self.operation(template, op, head_alias)?;
        }
        self.marker(&mark);
        Ok(())
    }

    fn operation(
        &mut self,
        template: &Template,
        op: &Operation,
        head_alias: bool,
    ) -> Result<(), Refusal> {
        let label = Emitter::label(&op.method, &template.text);
        self.op_no += 1;
        let n = self.op_no;
        let mark = format!("{}_O{n}", self.mark);
        let methods: Vec<&str> = if op.method == "GET" && head_alias {
            vec!["GET", "HEAD"]
        } else {
            vec![op.method.as_str()]
        };
        let regex = format!(
            "\\A(?:{})\\z",
            methods
                .iter()
                .map(|m| lit_bytes(m))
                .collect::<Vec<_>>()
                .join("|")
        );
        let id = self.table.id(
            &format!("{label}|gate"),
            &label,
            "the request is for this operation",
            0,
        )?;
        self.sec(
            id,
            1,
            &[cond("REQUEST_METHOD", &format!("!@rx {regex}"))],
            &format!("pass,nolog,skipAfter:{mark}"),
        );
        self.params(template, op, &label)?;
        let mut set = format!("setvar:'tx.{}_op={n}'", self.var);
        if op.body.is_none() {
            set.push_str(&format!(",setvar:'tx.{}_nobody=1'", self.var));
        } else {
            self.later.push((n, label.clone(), op.clone()));
        }
        if !matches!(op.method.as_str(), "GET" | "HEAD" | "POST" | "OPTIONS") {
            set.push_str(&format!(
                ",setvar:'tx.allowed_methods=%{{tx.allowed_methods}} {}'",
                op.method
            ));
        }
        let id = self.table.id(
            &format!("{label}|match"),
            &label,
            "the request is for this operation",
            0,
        )?;
        self.action(
            id,
            1,
            &format!("pass,nolog,{set},skipAfter:{}_DONE", self.mark),
        );
        self.marker(&mark);
        Ok(())
    }
}
