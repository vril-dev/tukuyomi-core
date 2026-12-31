//! The rules of the parameters of an operation: those in the path, in the query and in the headers.

use super::super::Refusal;
use super::super::escape::{lit_bytes, plain};
use super::super::model::{Check, Kind, Names, Operation, Param, Where};
use super::super::read::template::{Segment, Template};
use super::path::Slot;
use super::{Emitter, cond};

/// The conditions that follow the first one of a check of a path parameter, each on the captured value: the operator and the
/// transformation.
type Then = Vec<(String, &'static str)>;

/// A check of a path parameter: its kind, the expression of the path, the conditions on the captured value, and whether the
/// capture is needed.
type Test = (String, String, Then, bool);

/// A character that is not ASCII, as the engines read the expression (a byte for ModSecurity, a character for Coraza).
const NOT_ASCII: &str = "[^\\x{00}-\\x{7f}]";

const INTEGER: &str = "\\A-?[0-9]{1,18}\\z";
/// An integer that the engines can compare as a number.
const SHORT_INTEGER: &str = "-?[0-9]{1,18}";
/// An integer of 19 digits or more, whose first digit is not 0, that is above any limit of the document (a limit is at
/// most 2^53), and the same with a `-`, which is below any.
const HUGE: &str = "\\A[1-9][0-9]{18,}\\z";
const HUGE_NEGATIVE: &str = "\\A-[1-9][0-9]{18,}\\z";

/// What a check that failed says of the value, for the table.
fn violation(kind: &str) -> &'static str {
    match kind {
        "type" => "the value is not of its type",
        "min" => "the value is below the minimum",
        "max" => "the value is above the maximum",
        "min-length" => "the value is shorter than the minimum length",
        "max-length" | "max-length-ascii" => "the value is longer than the maximum length",
        "min-huge" => "the value is below the minimum",
        "max-huge" => "the value is above the maximum",
        _ => "the value does not match the pattern",
    }
}

impl Emitter<'_> {
    pub(super) fn params(
        &mut self,
        template: &Template,
        op: &Operation,
        label: &str,
    ) -> Result<(), Refusal> {
        self.path_params(template, op, label)?;
        self.query_names(op, label)?;
        for param in op.params.iter().filter(|p| p.at != Where::Path) {
            self.param(param, label)?;
        }
        Ok(())
    }

    fn path_params(
        &mut self,
        template: &Template,
        op: &Operation,
        label: &str,
    ) -> Result<(), Refusal> {
        let check_of = |name: &str| -> Option<&Check> {
            op.params
                .iter()
                .find(|p| p.at == Where::Path && p.name == name)
                .and_then(|p| match &p.kind {
                    Kind::Value(check) => Some(check),
                    _ => None,
                })
        };
        let typed_of = |name: &str| check_of(name).and_then(Check::typed);
        let any_typed = template
            .segments
            .iter()
            .any(|s| matches!(s, Segment::Param { name, .. } if typed_of(name).is_some()));
        if any_typed {
            let regex = self.path_regex(template, |name| match typed_of(name) {
                Some(text) => Slot::Typed(text),
                None => Slot::Any,
            });
            let id = self.table.id(
                &format!("{label}|path:types"),
                label,
                "a path parameter is not of its type",
                400,
            )?;
            let actions = self.act(400);
            self.sec(
                id,
                1,
                &[cond("REQUEST_FILENAME", &format!("!@rx {regex}"))],
                &actions,
            );
        }
        for segment in &template.segments {
            let Segment::Param { name, .. } = segment else {
                continue;
            };
            let Some(check) = check_of(name) else {
                continue;
            };
            let shown = plain(name);
            let captured = |name_in: &str| {
                if name_in == name {
                    Slot::Capture(typed_of(name_in))
                } else {
                    match typed_of(name_in) {
                        Some(text) => Slot::Typed(text),
                        None => Slot::Any,
                    }
                }
            };
            let regex = self.path_regex(template, captured);
            // A limit is compared by the engine as a number, so only an integer of up to 18 characters is given to it; a longer one
            // is above or below any limit by its sign.
            let captured_short = |name_in: &str| {
                if name_in == name {
                    Slot::Capture(Some(SHORT_INTEGER))
                } else {
                    match typed_of(name_in) {
                        Some(text) => Slot::Typed(text),
                        None => Slot::Any,
                    }
                }
            };
            let regex_short = self.path_regex(template, captured_short);
            let huge_of = |text: &'static str| {
                self.path_regex(template, |name_in| {
                    if name_in == name {
                        Slot::Typed(text)
                    } else {
                        match typed_of(name_in) {
                            Some(t) => Slot::Typed(t),
                            None => Slot::Any,
                        }
                    }
                })
            };
            let mut tests: Vec<Test> = Vec::new();
            for (n, rx) in check.rx.iter().filter(|rx| !rx.anchored).enumerate() {
                tests.push((
                    format!("pattern{n}"),
                    regex.clone(),
                    vec![(format!("!@rx {}", rx.text), "")],
                    true,
                ));
            }
            if let Some(min) = check.min {
                tests.push((
                    "min".to_owned(),
                    regex_short.clone(),
                    vec![(format!("@lt {min}"), "")],
                    true,
                ));
                tests.push((
                    "min-huge".to_owned(),
                    huge_of("-[1-9][0-9]{18,}"),
                    Vec::new(),
                    false,
                ));
            }
            if let Some(max) = check.max {
                tests.push((
                    "max".to_owned(),
                    regex_short.clone(),
                    vec![(format!("@gt {max}"), "")],
                    true,
                ));
                tests.push((
                    "max-huge".to_owned(),
                    huge_of("[1-9][0-9]{18,}"),
                    Vec::new(),
                    false,
                ));
            }
            if let Some(max) = check.max_len {
                if check.ascii {
                    tests.push((
                        "max-length".to_owned(),
                        regex.clone(),
                        vec![(format!("@gt {max}"), "length")],
                        true,
                    ));
                } else {
                    // A character is up to 4 bytes: a value that has other than ASCII is held to 4 bytes for each character, a
                    // value that is ASCII only to the number of characters.
                    tests.push((
                        "max-length".to_owned(),
                        regex.clone(),
                        vec![(format!("@gt {}", max.saturating_mul(4)), "length")],
                        true,
                    ));
                    tests.push((
                        "max-length-ascii".to_owned(),
                        regex.clone(),
                        vec![
                            (format!("@gt {max}"), "length"),
                            (format!("!@rx {NOT_ASCII}"), ""),
                        ],
                        true,
                    ));
                }
            }
            if let Some(min) = check.min_len {
                tests.push((
                    "min-length".to_owned(),
                    regex.clone(),
                    vec![(format!("@lt {min}"), "length")],
                    true,
                ));
            }
            for (kind, expression, second, capture) in tests {
                let id = self.table.id(
                    &format!("{label}|path:{shown}:{kind}"),
                    label,
                    &format!("path parameter {shown}: {}", violation(&kind)),
                    400,
                )?;
                let actions = if capture {
                    format!("{},capture", self.act(400))
                } else {
                    self.act(400)
                };
                let mut conds = vec![cond("REQUEST_FILENAME", &format!("@rx {expression}"))];
                for (op_text, how) in second {
                    conds.push(super::Cond {
                        var: "TX:1".to_owned(),
                        op: op_text,
                        how,
                    });
                }
                self.sec(id, 1, &conds, &actions);
            }
        }
        Ok(())
    }

    /// A name of the query that the operation does not have is refused. A parameter that is an object adds the names that it
    /// is written with (`name[...]`, or the names of its properties), and if it allows other names the check is not made.
    fn query_names(&mut self, op: &Operation, label: &str) -> Result<(), Refusal> {
        if op.names_open {
            return Ok(());
        }
        let mut names: Vec<String> = Vec::new();
        for param in op.params.iter().filter(|p| p.at == Where::Query) {
            names.push(lit_bytes(&param.name));
            match &param.names {
                Names::Own => {}
                Names::Deep => names.push(format!(
                    "{}(?:\\x{{5b}}[^\\x{{5d}}]*\\x{{5d}})+",
                    lit_bytes(&param.name)
                )),
                Names::Properties { names: props, .. } => {
                    names.extend(props.iter().map(|p| lit_bytes(p)))
                }
            }
        }
        let id = self.table.id(
            &format!("{label}|query:names"),
            label,
            "the query has a name that the operation does not have",
            400,
        )?;
        let actions = self.act(400);
        if names.is_empty() {
            self.sec(id, 1, &[cond("&ARGS_GET_NAMES", "@gt 0")], &actions);
        } else {
            self.sec(
                id,
                1,
                &[cond(
                    "ARGS_GET_NAMES",
                    &format!("!@rx \\A(?:{})\\z", names.join("|")),
                )],
                &actions,
            );
        }
        Ok(())
    }

    fn param(&mut self, param: &Param, label: &str) -> Result<(), Refusal> {
        let place = if param.at == Where::Query {
            "query"
        } else {
            "header"
        };
        let shown = plain(&param.name);
        let selectable = match param.at {
            Where::Query => super::super::escape::selector_ok(&param.name),
            _ => super::super::escape::header_ok(&param.name),
        };
        let base = format!("{label}|{place}:{shown}");
        let text = |what: &str| format!("{place} {shown}: {what}");
        // A name that no selector can write, and the names of a deepObject, are looked for in the names of the query.
        if param.required && param.at == Where::Query {
            let names = lit_bytes(&param.name);
            let looked_for = match &param.names {
                Names::Own if !selectable => Some(names),
                Names::Deep => Some(format!("{names}(?:\\x{{5b}}[^\\x{{5d}}]*\\x{{5d}})+")),
                _ => None,
            };
            if let Some(looked_for) = looked_for {
                self.presence(&base, label, &text(""), &looked_for)?;
            }
        }
        if !selectable {
            return Ok(());
        }
        let sel = Emitter::selector(param.at, &param.name);
        let count = format!("&{sel}");
        if param.required && param.names == Names::Own {
            let id = self
                .table
                .id(&format!("{base}:required"), label, &text("is missing"), 400)?;
            let actions = self.act(400);
            self.sec(id, 1, &[cond(&count, "@eq 0")], &actions);
        }
        match &param.kind {
            Kind::Name => {}
            Kind::Value(check) => {
                let id = self.table.id(
                    &format!("{base}:repeat"),
                    label,
                    &text("is given more than once"),
                    400,
                )?;
                let actions = self.act(400);
                self.sec(id, 1, &[cond(&count, "@gt 1")], &actions);
                self.value_rules(&base, label, &text(""), &sel, check, param.allow_empty)?;
            }
            Kind::Array {
                item,
                explode,
                min_items,
                max_items,
            } => {
                if *explode {
                    if let Some(min) = min_items.filter(|n| *n > 0) {
                        let id = self.table.id(
                            &format!("{base}:min-items"),
                            label,
                            &text("has too few values"),
                            400,
                        )?;
                        let actions = self.act(400);
                        // A parameter that is not there has no values to count: `required` says if it has to be there.
                        self.sec(
                            id,
                            1,
                            &[cond(&count, "@gt 0"), cond(&count, &format!("@lt {min}"))],
                            &actions,
                        );
                    }
                    if let Some(max) = max_items {
                        let id = self.table.id(
                            &format!("{base}:max-items"),
                            label,
                            &text("has too many values"),
                            400,
                        )?;
                        let actions = self.act(400);
                        self.sec(id, 1, &[cond(&count, &format!("@gt {max}"))], &actions);
                    }
                    self.value_rules(&base, label, &text(""), &sel, item, param.allow_empty)?;
                } else {
                    let id = self.table.id(
                        &format!("{base}:repeat"),
                        label,
                        &text("is given more than once"),
                        400,
                    )?;
                    let actions = self.act(400);
                    self.sec(id, 1, &[cond(&count, "@gt 1")], &actions);
                    // The list is one value: its items are of the type, and its commas say how many there are (a count of
                    // commas is written as a repeat of a group without a repeat inside, which both engines read).
                    let comma = "[^\\x{2c}]*\\x{2c}";
                    let mut rules: Vec<(&str, &str, String)> = Vec::new();
                    if let Some(typed) = item.typed() {
                        rules.push((
                            "list",
                            "is not a list of values of the type",
                            format!("!@rx \\A(?:{typed})(?:\\x{{2c}}(?:{typed}))*\\z"),
                        ));
                    }
                    if let Some(min) = min_items.filter(|n| *n >= 2) {
                        rules.push((
                            "min-items",
                            "has too few values",
                            format!("!@rx \\A(?:{comma}){{{}}}", min - 1),
                        ));
                    }
                    if let Some(max) = max_items {
                        rules.push((
                            "max-items",
                            "has too many values",
                            if *max == 0 {
                                "@rx \\A(?s:.)".to_owned()
                            } else {
                                format!("@rx \\A(?:{comma}){{{max}}}")
                            },
                        ));
                    }
                    for (kind, what, op) in rules {
                        let id =
                            self.table
                                .id(&format!("{base}:{kind}"), label, &text(what), 400)?;
                        let actions = self.act(400);
                        self.sec(id, 1, &[cond(&sel, &op)], &actions);
                    }
                }
            }
        }
        Ok(())
    }

    /// A name of the query that has to be there and that no selector can read: a rule notes that a name that is like `names` is
    /// in the query, and another stops the request if it did not.
    fn presence(
        &mut self,
        base: &str,
        label: &str,
        what: &str,
        names: &str,
    ) -> Result<(), Refusal> {
        let mark = self.table.id(
            &format!("{base}:present"),
            label,
            &format!("{what}is in the query"),
            0,
        )?;
        let var = format!("{}_p{mark}", self.var);
        let note = format!("pass,nolog,setvar:'tx.{var}=1'");
        self.sec(
            mark,
            1,
            &[cond("ARGS_GET_NAMES", &format!("@rx \\A(?:{names})\\z"))],
            &note,
        );
        let id = self.table.id(
            &format!("{base}:required"),
            label,
            &format!("{what}is missing"),
            400,
        )?;
        let actions = self.act(400);
        self.sec(id, 1, &[cond(&format!("&TX:{var}"), "@eq 0")], &actions);
        Ok(())
    }

    /// The rules for one value: its type, its pattern, its limits and its length. With `allow_empty` an empty value is let
    /// through: every rule is for a value that is not empty.
    fn value_rules(
        &mut self,
        base: &str,
        label: &str,
        what: &str,
        sel: &str,
        check: &Check,
        allow_empty: bool,
    ) -> Result<(), Refusal> {
        let actions = self.act(400);
        let given = |mut conds: Vec<super::Cond>| {
            if allow_empty {
                conds.insert(0, cond(sel, "@rx (?s:.)"));
            }
            conds
        };
        for (n, rx) in check.rx.iter().enumerate() {
            let (kind, regex) = if rx.anchored {
                ("type".to_owned(), format!("\\A(?:{})\\z", rx.text))
            } else {
                (format!("pattern{n}"), rx.text.clone())
            };
            let id = self.table.id(
                &format!("{base}:{kind}"),
                label,
                &format!("{what}{}", violation(&kind)),
                400,
            )?;
            self.sec(
                id,
                1,
                &given(vec![cond(sel, &format!("!@rx {regex}"))]),
                &actions,
            );
        }
        for (kind, limit, op, huge) in [
            ("min", check.min, "@lt", HUGE_NEGATIVE),
            ("max", check.max, "@gt", HUGE),
        ] {
            if let Some(limit) = limit {
                let id = self.table.id(
                    &format!("{base}:{kind}"),
                    label,
                    &format!("{what}{}", violation(kind)),
                    400,
                )?;
                self.sec(
                    id,
                    1,
                    &given(vec![
                        cond(sel, &format!("@rx {INTEGER}")),
                        cond(sel, &format!("{op} {limit}")),
                    ]),
                    &actions,
                );
                // An integer of 19 digits or more is not given to the engine as a number: it is above every limit, or
                // below, by its sign.
                let id = self.table.id(
                    &format!("{base}:{kind}-huge"),
                    label,
                    &format!("{what}{}", violation(kind)),
                    400,
                )?;
                self.sec(id, 1, &[cond(sel, &format!("@rx {huge}"))], &actions);
            }
        }
        let length = |op: String| super::Cond {
            var: sel.to_owned(),
            op,
            how: "length",
        };
        // The rules count bytes. A value that is ASCII only has as many characters as bytes. Another value has 1 to 4 bytes for a
        // character, so one with fewer bytes than the minimum has too few characters, and one with more than 4 bytes for each
        // character of the maximum has too many.
        let mut lengths: Vec<(&str, Vec<super::Cond>)> = Vec::new();
        if let Some(min) = check.min_len {
            lengths.push(("min-length", vec![length(format!("@lt {min}"))]));
        }
        if let Some(max) = check.max_len {
            if check.ascii {
                lengths.push(("max-length", vec![length(format!("@gt {max}"))]));
            } else {
                lengths.push((
                    "max-length",
                    vec![length(format!("@gt {}", max.saturating_mul(4)))],
                ));
                lengths.push((
                    "max-length-ascii",
                    vec![
                        length(format!("@gt {max}")),
                        cond(sel, &format!("!@rx {NOT_ASCII}")),
                    ],
                ));
            }
        }
        for (kind, conds) in lengths {
            let id = self.table.id(
                &format!("{base}:{kind}"),
                label,
                &format!("{what}{}", violation(kind)),
                400,
            )?;
            self.sec(id, 1, &given(conds), &actions);
        }
        Ok(())
    }
}
