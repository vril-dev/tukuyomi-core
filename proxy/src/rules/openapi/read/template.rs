//! The template of a path (`/users/{id}`, `/users/{id}.json`, `/orders/{id}:cancel`): its parts, which of two
//! templates is the more exact, and an order of the templates in which the more exact one comes first.
//!
//! A segment is a literal, or has exactly one parameter with literal text before it and/or after it. When two
//! templates can match one path, the one that is the more exact has to be tried first (OpenAPI: a concrete path
//! before a templated one). One is the more exact if every segment of it matches only what the segment of the other
//! matches. If two templates can match one path and neither is the more exact, or they are the same, there is no right
//! order, and the document is refused.

use super::super::escape::{component_ok, path_literal_byte};

const MAX_BYTES: usize = 255;
const MAX_SEGMENTS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Segment {
    Literal(String),
    Param {
        prefix: String,
        name: String,
        suffix: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Template {
    pub(crate) text: String,
    pub(crate) segments: Vec<Segment>,
}

impl Segment {
    /// How much of the segment is text that a path has to have.
    fn literal_len(&self) -> usize {
        match self {
            Segment::Literal(text) => text.len(),
            Segment::Param { prefix, suffix, .. } => prefix.len() + suffix.len(),
        }
    }

    /// Whether every text that `self` matches is matched by `other`.
    fn within(&self, other: &Segment) -> bool {
        match (self, other) {
            (Segment::Literal(a), Segment::Literal(b)) => a == b,
            (Segment::Literal(text), Segment::Param { prefix, suffix, .. }) => {
                text.len() > prefix.len() + suffix.len()
                    && text.starts_with(prefix.as_str())
                    && text.ends_with(suffix.as_str())
            }
            (Segment::Param { .. }, Segment::Literal(_)) => false,
            (
                Segment::Param {
                    prefix: p1,
                    suffix: s1,
                    ..
                },
                Segment::Param {
                    prefix: p2,
                    suffix: s2,
                    ..
                },
            ) => p1.starts_with(p2.as_str()) && s1.ends_with(s2.as_str()),
        }
    }

    /// Whether some text is matched by both.
    fn meets(&self, other: &Segment) -> bool {
        match (self, other) {
            (
                Segment::Param {
                    prefix: p1,
                    suffix: s1,
                    ..
                },
                Segment::Param {
                    prefix: p2,
                    suffix: s2,
                    ..
                },
            ) => {
                (p1.starts_with(p2.as_str()) || p2.starts_with(p1.as_str()))
                    && (s1.ends_with(s2.as_str()) || s2.ends_with(s1.as_str()))
            }
            _ => self.within(other) || other.within(self),
        }
    }
}

impl Template {
    /// Reads the text of a key of `paths`.
    pub(crate) fn parse(text: &str) -> Result<Template, &'static str> {
        if text.len() > MAX_BYTES {
            return Err("the path is longer than 255 bytes");
        }
        let Some(rest) = text.strip_prefix('/') else {
            return Err("the path does not start with /");
        };
        let mut segments = Vec::new();
        let mut names: Vec<String> = Vec::new();
        if !rest.is_empty() {
            let parts: Vec<&str> = rest.split('/').collect();
            let last = parts.len() - 1;
            for (at, part) in parts.iter().enumerate() {
                if part.is_empty() {
                    if at == last {
                        // A path that ends in `/`.
                        segments.push(Segment::Literal(String::new()));
                        continue;
                    }
                    return Err("the path has an empty segment");
                }
                if *part == "." || *part == ".." {
                    return Err("the path has a segment that is . or ..");
                }
                let segment = segment_of(part)?;
                if let Segment::Param { name, .. } = &segment {
                    if names.contains(name) {
                        return Err("a name is used twice in the path");
                    }
                    names.push(name.clone());
                }
                segments.push(segment);
            }
        }
        if segments.len() > MAX_SEGMENTS {
            return Err("the path has more than 16 segments");
        }
        Ok(Template {
            text: text.to_owned(),
            segments,
        })
    }

    pub(crate) fn literal_len(&self) -> usize {
        self.segments.iter().map(Segment::literal_len).sum()
    }

    /// Whether `self` and `other` can match one path.
    pub(crate) fn meets(&self, other: &Template) -> bool {
        self.segments.len() == other.segments.len()
            && self
                .segments
                .iter()
                .zip(&other.segments)
                .all(|(a, b)| a.meets(b))
    }

    fn within(&self, other: &Template) -> bool {
        self.segments.len() == other.segments.len()
            && self
                .segments
                .iter()
                .zip(&other.segments)
                .all(|(a, b)| a.within(b))
    }
}

fn segment_of(part: &str) -> Result<Segment, &'static str> {
    let opens = part.matches('{').count();
    let closes = part.matches('}').count();
    if opens == 0 && closes == 0 {
        return if part.bytes().all(path_literal_byte) {
            Ok(Segment::Literal(part.to_owned()))
        } else {
            Err("the path has a character that is not allowed")
        };
    }
    if opens > 1 || closes > 1 {
        return Err("a segment of the path has more than one parameter");
    }
    let (Some(open), Some(close)) = (part.find('{'), part.find('}')) else {
        return Err("a { or a } of the path is alone");
    };
    if close < open {
        return Err("a { or a } of the path is alone");
    }
    let (prefix, name, suffix) = (&part[..open], &part[open + 1..close], &part[close + 1..]);
    if !component_ok(name) {
        return Err("the name of a parameter of the path is not allowed");
    }
    if !prefix.bytes().chain(suffix.bytes()).all(path_literal_byte) {
        return Err("the path has a character that is not allowed");
    }
    Ok(Segment::Param {
        prefix: prefix.to_owned(),
        name: name.to_owned(),
        suffix: suffix.to_owned(),
    })
}

/// The order in which the templates are tried: the more exact first. The two templates that make this impossible, if
/// there are any, in the error. `Err` names indexes of `templates`.
pub(crate) fn order(templates: &[Template]) -> Result<Vec<usize>, (usize, usize, bool)> {
    for a in 0..templates.len() {
        for b in a + 1..templates.len() {
            let (ta, tb) = (&templates[a], &templates[b]);
            if !ta.meets(tb) {
                continue;
            }
            let (a_in_b, b_in_a) = (ta.within(tb), tb.within(ta));
            if a_in_b && b_in_a {
                return Err((a, b, true));
            }
            if !a_in_b && !b_in_a {
                return Err((a, b, false));
            }
        }
    }
    let mut at: Vec<usize> = (0..templates.len()).collect();
    at.sort_by(|&a, &b| {
        templates[b]
            .literal_len()
            .cmp(&templates[a].literal_len())
            .then_with(|| templates[a].text.cmp(&templates[b].text))
    });
    Ok(at)
}
