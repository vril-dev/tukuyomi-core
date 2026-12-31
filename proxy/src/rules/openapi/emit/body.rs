//! The rules of the body, which run in phase 2, when the length of the body is known.
//!
//! In phase 1 the rule of an operation that matched put its number in `tx.<name>_op` (and `tx.<name>_nobody` for an
//! operation with no body); the rules here read them. A rule that checks the schema runs only when the body was not cut: the
//! proxy passes to the inspector the length that it was told in `Content-Length` when the body was cut, and the
//! length of the body that it kept when it was not; the two are the same only if nothing was cut. A request that has no
//! `Content-Length` there (a body that was cut, and a stream of HTTP/2 or HTTP/3 without a length) does not match, so
//! its body is not checked.

use super::super::Refusal;
use super::super::escape::lit_bytes;
use super::{Cond, Emitter, JSON_TYPE, cond};
use tukuyomi_kernel::Engine;

impl Emitter<'_> {
    pub(super) fn body_phase(&mut self) -> Result<(), Refusal> {
        let end = format!("skipAfter:{}_END", self.mark);
        let op_var = format!("TX:{}_op", self.var);
        let id = self
            .table
            .fixed(6, "body:prologue", "no operation matched", 0);
        self.sec(
            id,
            2,
            &[cond(&format!("&{op_var}"), "@eq 0")],
            &format!("pass,nolog,{end}"),
        );
        let id = self.table.fixed(
            7,
            "body:none",
            "the operation has no body and the request has one",
            400,
        );
        let actions = self.act(400);
        self.sec(
            id,
            2,
            &[
                cond(&format!("TX:{}_nobody", self.var), "@eq 1"),
                cond("REQUEST_BODY_LENGTH", "@gt 0"),
            ],
            &actions,
        );
        let later = std::mem::take(&mut self.later);
        for (n, label, op) in &later {
            let Some(body) = &op.body else { continue };
            let again = || cond(&op_var, &format!("@eq {n}"));
            if !body.types.is_empty() && !body.types.iter().any(|t| t == "*/*") {
                let alternatives: Vec<String> = body
                    .types
                    .iter()
                    .map(|t| match t.strip_suffix('*') {
                        Some(head) => {
                            format!("{}[^\\x{{2f}};\\x{{20}}\\x{{09}}]+", lit_bytes(head))
                        }
                        None => lit_bytes(t),
                    })
                    .collect();
                let regex = format!(
                    "(?i)\\A(?:{})(?:[\\x{{20}}\\x{{09}}]*;(?s:.)*)?\\z",
                    alternatives.join("|")
                );
                let id = self.table.id(
                    &format!("{label}|body:type"),
                    label,
                    "the media type of the body is not declared",
                    415,
                )?;
                let actions = self.act(415);
                self.sec(
                    id,
                    2,
                    &[
                        again(),
                        cond("REQUEST_BODY_LENGTH", "@gt 0"),
                        cond("REQUEST_HEADERS:Content-Type", &format!("!@rx {regex}")),
                    ],
                    &actions,
                );
            }
            if body.required {
                let id = self.table.id(
                    &format!("{label}|body:required"),
                    label,
                    "the body is required",
                    400,
                )?;
                let actions = self.act(400);
                self.sec(
                    id,
                    2,
                    &[again(), cond("REQUEST_BODY_LENGTH", "@eq 0")],
                    &actions,
                );
            }
            if let Some(schema) = body.schema {
                // Only Coraza checks the schema. The number is taken by the other engine too, so that a check has one number.
                let key = format!("{label}|body:schema");
                let what = "the JSON body does not follow the schema";
                let id = if self.s.engine == Engine::Coraza {
                    self.table.id(&key, label, what, 400)?
                } else {
                    self.table.reserve(&key, label, what, 400)?
                };
                if self.s.engine == Engine::Coraza {
                    let file = self.schema_files[schema].clone();
                    let actions = self.act(400);
                    self.sec(
                        id,
                        2,
                        &[
                            again(),
                            cond("REQUEST_HEADERS:Content-Type", &format!("@rx {JSON_TYPE}")),
                            cond(
                                "REQUEST_HEADERS:Content-Length",
                                "@eq %{REQUEST_BODY_LENGTH}",
                            ),
                            Cond {
                                var: "REQUEST_BODY".to_owned(),
                                op: format!("@validateSchema rules/{file}"),
                                how: "",
                            },
                        ],
                        &actions,
                    );
                }
            }
        }
        Ok(())
    }
}
