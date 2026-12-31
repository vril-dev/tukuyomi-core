//! What is read of the document: the operations, with what a rule can check of each, and what the rules cannot check.

use super::escape::plain;
use super::read::template::Template;

/// A constraint that the document declares, that the feature covers, and that no rule checks. The command stops on one
/// unless it is told not to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Unenforced {
    pub(super) at: String,
    pub(super) what: String,
}

/// A thing of the document that the feature leaves out by its design, or that the rules need not check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Note {
    pub(super) at: String,
    pub(super) what: String,
}

/// The most findings of each kind that are kept; a document cannot make the lists grow without a limit.
const KEPT: usize = 5000;

#[derive(Debug, Default)]
pub(super) struct Findings {
    pub(super) unenforced: Vec<Unenforced>,
    pub(super) notes: Vec<Note>,
    /// How many there were past `KEPT`, which are not in the lists.
    pub(super) more_unenforced: usize,
    pub(super) more_notes: usize,
    /// The first thing that makes the document one that no rule can follow (a limit that is above the other), if any.
    pub(super) refusal: Option<String>,
    /// How many times a kind of thing that is left out was seen, to say it once: (kind, count).
    pub(super) counts: std::collections::BTreeMap<&'static str, usize>,
}

impl Findings {
    pub(super) fn unenforced(&mut self, at: &str, what: impl Into<String>) {
        if self.unenforced.len() < KEPT {
            self.unenforced.push(Unenforced {
                at: plain(at),
                what: plain(&what.into()),
            });
        } else {
            self.more_unenforced += 1;
        }
    }

    pub(super) fn refuse(&mut self, at: &str, what: &str) {
        if self.refusal.is_none() {
            self.refusal = Some(format!("{}: {what}", plain(at)));
        }
    }

    pub(super) fn count(&mut self, kind: &'static str) {
        *self.counts.entry(kind).or_default() += 1;
    }

    pub(super) fn note(&mut self, at: &str, what: impl Into<String>) {
        if self.notes.len() < KEPT {
            self.notes.push(Note {
                at: plain(at),
                what: plain(&what.into()),
            });
        } else {
            self.more_notes += 1;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Where {
    Path,
    Query,
    Header,
}

/// An expression for a value. `anchored` is the form that holds for the whole value (the body goes into `\A(?:...)\z`);
/// the other form is the `pattern` of the document, which holds if it matches anywhere in the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Rx {
    pub(super) text: String,
    pub(super) anchored: bool,
}

/// What a rule checks of one value.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Check {
    pub(super) rx: Vec<Rx>,
    /// The value is an integer (the expression says so) and these are the limits.
    pub(super) min: Option<i64>,
    pub(super) max: Option<i64>,
    /// The number of bytes.
    pub(super) min_len: Option<u64>,
    pub(super) max_len: Option<u64>,
    /// An expression holds the value to ASCII, so that a number of bytes is a number of characters.
    pub(super) ascii: bool,
    /// The value is an integer: its expression is the one of an integer, and a limit is a comparison of numbers.
    pub(super) integer: bool,
}

impl Check {
    /// The expression that says that the value is of the type (and format, and enumeration), if it has one.
    pub(super) fn typed(&self) -> Option<&str> {
        self.rx
            .iter()
            .find(|rx| rx.anchored)
            .map(|rx| rx.text.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kind {
    Value(Check),
    Array {
        item: Check,
        explode: bool,
        min_items: Option<u64>,
        max_items: Option<u64>,
    },
    /// Only the name is known: it is allowed, and nothing of the value is checked.
    Name,
}

/// The names that a parameter of the query puts in the query.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Names {
    /// Its own name.
    Own,
    /// `name[...]` (style deepObject).
    Deep,
    /// An object that is written as one parameter for each property (style form, explode): the names of the properties,
    /// and whether the schema allows others.
    Properties { names: Vec<String>, open: bool },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Param {
    pub(super) name: String,
    pub(super) at: Where,
    pub(super) required: bool,
    pub(super) kind: Kind,
    pub(super) names: Names,
    /// An empty value is let through (`allowEmptyValue`).
    pub(super) allow_empty: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Body {
    pub(super) required: bool,
    /// The media types as declared, without parameters, in lower case.
    pub(super) types: Vec<String>,
    /// The index of the schema file (in `Document::schemas`) of the JSON body.
    pub(super) schema: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Operation {
    /// In capitals.
    pub(super) method: String,
    pub(super) params: Vec<Param>,
    pub(super) body: Option<Body>,
    /// A parameter of the query takes any names, so that the names of the query are not checked.
    pub(super) names_open: bool,
}

#[derive(Debug)]
pub(super) struct PathItem {
    pub(super) template: Template,
    pub(super) ops: Vec<Operation>,
}

#[derive(Debug)]
pub(super) struct Document {
    /// In the order in which they are tried: the more exact first.
    pub(super) paths: Vec<PathItem>,
    /// The text of each schema file, each once.
    pub(super) schemas: Vec<String>,
    pub(super) findings: Findings,
    /// The operations of JSON bodies that have a schema, which ModSecurity does not check.
    pub(super) json_bodies: usize,
    /// The text of the file of a schema that is a reference, by the reference.
    pub(super) by_ref: std::collections::HashMap<String, String>,
}

impl Document {
    pub(super) fn operations(&self) -> usize {
        self.paths.iter().map(|path| path.ops.len()).sum()
    }
}
