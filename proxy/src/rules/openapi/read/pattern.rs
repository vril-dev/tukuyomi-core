//! The `pattern` of the document as an expression for both engines.
//!
//! Coraza reads an expression as RE2 does and ModSecurity as PCRE2 does. They take other things, and the same
//! text can mean another thing (`.` and a count of `{n}` are by the character in one and by the byte in the other,
//! `^` and `$` hold for every line in ModSecurity, `\s` is not the same set). So only the part that is the same in both
//! is taken, and the rest is "not checked" (the caller says so). The text is read with `regex-syntax`, as the path
//! expression of a route is (`gateway/route/pattern.rs`), and written again from the tree: every literal as `\x{HH}`
//! (see `escape`), `^` as `\A` and `$` as `\z`.
//!
//! Taken: ASCII literals, classes of ASCII ranges (`\d`, `\w` and a few of `[:alpha:]` too), `(...)`, `(?:...)`, `|`,
//! the repetitions `? * + {n} {n,} {n,m}` that are greedy, with counts up to 1000, `^` and `$`. A repeated group that
//! holds a repetition or an alternative is not taken, nor is a total of the counts over 5000: PCRE2 would take the time of
//! a power of the length of the value for such an expression (it stops at its limit, and the request gets 503), and
//! RE2 refuses a program that is too large and with it the whole rule file.

use regex_syntax::ast::{
    AssertionKind, Ast, ClassAsciiKind, ClassPerlKind, ClassSet, ClassSetItem, GroupKind,
    RepetitionKind, RepetitionRange, parse::ParserBuilder,
};

const MAX_BYTES: usize = 255;
const MAX_COUNT: u32 = 1000;
const MAX_TOTAL: u32 = 5000;
const NEST: u32 = 24;
const MAX_AMBIGUOUS: u32 = 3;
const MAX_UNANCHORED: u32 = 32;
const MAX_FOLLOWING: u32 = 32;

/// The expression in the form of both engines, or why it is not taken.
pub(crate) fn convert(pattern: &str) -> Result<String, &'static str> {
    if pattern.len() > MAX_BYTES {
        return Err("the pattern is longer than 255 bytes");
    }
    let ast = ParserBuilder::new()
        .nest_limit(NEST)
        .build()
        .parse(pattern)
        .map_err(|_| "the pattern is not a regular expression that both engines read")?;
    let mut out = String::new();
    let mut total = 0;
    node(&ast, &mut out, &mut total)?;
    walk(&ast, Open { many: 0, few: 0 }, &mut Tally::default())?;
    if total > MAX_TOTAL {
        return Err("the counts of the pattern are too large");
    }
    // An expression that is not tried at the start of the value only is tried at every place of it, and each try takes at most
    // as many steps as the expression can take characters: a long value then takes the time of the length by that.
    if !starts_anchored(&ast) && !per_start(&ast).is_some_and(|work| work <= MAX_UNANCHORED) {
        return Err(
            "a pattern that does not begin with ^ has a repeat without an end, or takes more than 32 characters",
        );
    }
    Ok(out)
}

/// Whether every way of matching the expression begins with `^`.
fn starts_anchored(ast: &Ast) -> bool {
    match ast {
        Ast::Assertion(assertion) => {
            matches!(
                assertion.kind,
                AssertionKind::StartLine | AssertionKind::StartText
            )
        }
        Ast::Group(group) => starts_anchored(&group.ast),
        Ast::Concat(concat) => concat.asts.first().is_some_and(starts_anchored),
        Ast::Alternation(alternation) => alternation.asts.iter().all(starts_anchored),
        _ => false,
    }
}

/// The most characters that a try of the expression at one place can take, or `None` if a repeat has no end.
fn per_start(ast: &Ast) -> Option<u32> {
    match ast {
        Ast::Repetition(repetition) => {
            let high = match &repetition.op.kind {
                RepetitionKind::ZeroOrOne => 1,
                RepetitionKind::ZeroOrMore | RepetitionKind::OneOrMore => return None,
                RepetitionKind::Range(RepetitionRange::Exactly(n)) => *n,
                RepetitionKind::Range(RepetitionRange::AtLeast(_)) => return None,
                RepetitionKind::Range(RepetitionRange::Bounded(_, high)) => *high,
            };
            per_start(&repetition.ast)?.checked_mul(high)
        }
        Ast::Group(group) => per_start(&group.ast),
        Ast::Concat(concat) => concat
            .asts
            .iter()
            .try_fold(0u32, |sum, part| sum.checked_add(per_start(part)?)),
        Ast::Alternation(alternation) => alternation
            .asts
            .iter()
            .try_fold(0u32, |sum, part| sum.checked_add(per_start(part)?)),
        Ast::Empty(_) | Ast::Flags(_) | Ast::Assertion(_) => Some(0),
        _ => Some(1),
    }
}

/// Whether the pattern begins with `^` and ends with `$` for the whole of it (and is not an alternative of which one part has
/// neither), so that the value has no character that the pattern does not take.
pub(crate) fn anchored_both_ends(pattern: &str) -> bool {
    let Ok(ast) = ParserBuilder::new().nest_limit(NEST).build().parse(pattern) else {
        return false;
    };
    let Ast::Concat(concat) = &ast else {
        return false;
    };
    let is = |part: Option<&Ast>, kinds: [AssertionKind; 2]| matches!(part, Some(Ast::Assertion(a)) if kinds.contains(&a.kind));
    is(
        concat.asts.first(),
        [AssertionKind::StartLine, AssertionKind::StartText],
    ) && is(
        concat.asts.last(),
        [AssertionKind::EndLine, AssertionKind::EndText],
    )
}

fn hex(c: char, out: &mut String) -> Result<(), &'static str> {
    if !(' '..='~').contains(&c) {
        return Err("the pattern has a character that is not 0x20 to 0x7e");
    }
    out.push_str(&format!("\\x{{{:02x}}}", c as u32));
    Ok(())
}

fn complex(ast: &Ast) -> bool {
    match ast {
        Ast::Repetition(_) => true,
        Ast::Alternation(alternation) => {
            alternation.asts.len() > 1 || alternation.asts.iter().any(complex)
        }
        Ast::Group(group) => complex(&group.ast),
        Ast::Concat(concat) => concat.asts.iter().any(complex),
        _ => false,
    }
}

fn node(ast: &Ast, out: &mut String, total: &mut u32) -> Result<(), &'static str> {
    match ast {
        Ast::Empty(_) => Ok(()),
        Ast::Literal(literal) => hex(literal.c, out),
        Ast::Assertion(assertion) => {
            out.push_str(match assertion.kind {
                AssertionKind::StartLine | AssertionKind::StartText => "\\A",
                AssertionKind::EndLine | AssertionKind::EndText => "\\z",
                _ => return Err("the pattern has an assertion that is not ^ or $"),
            });
            Ok(())
        }
        Ast::ClassPerl(class) => {
            if class.negated {
                return Err("the pattern has a negated class");
            }
            out.push_str(match class.kind {
                ClassPerlKind::Digit => "[0-9]",
                ClassPerlKind::Word => "[A-Za-z0-9_]",
                ClassPerlKind::Space => {
                    return Err("the pattern has \\s, which the engines read in two ways");
                }
            });
            Ok(())
        }
        Ast::ClassBracketed(class) => {
            if class.negated {
                return Err("the pattern has a negated class");
            }
            out.push('[');
            match &class.kind {
                ClassSet::Item(item) => class_item(item, out)?,
                ClassSet::BinaryOp(_) => return Err("the pattern has an operation on classes"),
            }
            out.push(']');
            Ok(())
        }
        Ast::Repetition(repetition) => {
            if !repetition.greedy {
                return Err("the pattern has a repetition that is not greedy");
            }
            let (low, high) = match &repetition.op.kind {
                RepetitionKind::ZeroOrOne => (0, 1),
                RepetitionKind::ZeroOrMore | RepetitionKind::OneOrMore => (0, 1),
                RepetitionKind::Range(RepetitionRange::Exactly(n)) => (*n, *n),
                RepetitionKind::Range(RepetitionRange::AtLeast(n)) => (*n, *n),
                RepetitionKind::Range(RepetitionRange::Bounded(low, high)) => (*low, *high),
            };
            if low > MAX_COUNT || high > MAX_COUNT || low > high {
                return Err("the pattern has a count over 1000");
            }
            if complex(&repetition.ast) && !matches!(repetition.op.kind, RepetitionKind::ZeroOrOne)
            {
                return Err(
                    "the pattern repeats a group that holds a repetition or an alternative",
                );
            }
            *total += high.max(1);
            node(&repetition.ast, out, total)?;
            // The operator as written, from the counts that were read.
            match &repetition.op.kind {
                RepetitionKind::ZeroOrOne => out.push('?'),
                RepetitionKind::ZeroOrMore => out.push('*'),
                RepetitionKind::OneOrMore => out.push('+'),
                RepetitionKind::Range(RepetitionRange::Exactly(n)) => {
                    out.push_str(&format!("{{{n}}}"))
                }
                RepetitionKind::Range(RepetitionRange::AtLeast(n)) => {
                    out.push_str(&format!("{{{n},}}"))
                }
                RepetitionKind::Range(RepetitionRange::Bounded(a, b)) => {
                    out.push_str(&format!("{{{a},{b}}}"))
                }
            }
            Ok(())
        }
        Ast::Group(group) => {
            match &group.kind {
                GroupKind::CaptureIndex(_) => {}
                GroupKind::NonCapturing(flags) if flags.items.is_empty() => {}
                _ => return Err("the pattern has a group with a name or with flags"),
            }
            out.push_str("(?:");
            node(&group.ast, out, total)?;
            out.push(')');
            Ok(())
        }
        Ast::Alternation(alternation) => {
            for (at, part) in alternation.asts.iter().enumerate() {
                if at > 0 {
                    out.push('|');
                }
                node(part, out, total)?;
            }
            Ok(())
        }
        Ast::Concat(concat) => {
            for part in &concat.asts {
                node(part, out, total)?;
            }
            Ok(())
        }
        Ast::Dot(_) => Err("the pattern has a dot, which the engines read in two ways"),
        Ast::Flags(_) => Err("the pattern has flags"),
        Ast::ClassUnicode(_) => Err("the pattern has a class of Unicode"),
    }
}

fn class_item(item: &ClassSetItem, out: &mut String) -> Result<(), &'static str> {
    match item {
        ClassSetItem::Empty(_) => Err("the pattern has an empty class"),
        ClassSetItem::Literal(literal) => hex(literal.c, out),
        ClassSetItem::Range(range) => {
            if range.start.c > range.end.c {
                return Err("the pattern has a range that is the wrong way");
            }
            hex(range.start.c, out)?;
            out.push('-');
            hex(range.end.c, out)
        }
        ClassSetItem::Perl(class) => {
            if class.negated {
                return Err("the pattern has a negated class");
            }
            out.push_str(match class.kind {
                ClassPerlKind::Digit => "0-9",
                ClassPerlKind::Word => "A-Za-z0-9_",
                ClassPerlKind::Space => {
                    return Err("the pattern has \\s, which the engines read in two ways");
                }
            });
            Ok(())
        }
        ClassSetItem::Ascii(class) => {
            if class.negated {
                return Err("the pattern has a negated class");
            }
            out.push_str(match class.kind {
                ClassAsciiKind::Alnum => "A-Za-z0-9",
                ClassAsciiKind::Alpha => "A-Za-z",
                ClassAsciiKind::Digit => "0-9",
                ClassAsciiKind::Lower => "a-z",
                ClassAsciiKind::Upper => "A-Z",
                ClassAsciiKind::Xdigit => "0-9A-Fa-f",
                ClassAsciiKind::Word => "A-Za-z0-9_",
                _ => return Err("the pattern has a class that is not taken"),
            });
            Ok(())
        }
        ClassSetItem::Union(union) => {
            for part in &union.items {
                class_item(part, out)?;
            }
            Ok(())
        }
        ClassSetItem::Unicode(_) | ClassSetItem::Bracketed(_) => {
            Err("the pattern has a class that is not taken")
        }
    }
}

/// Whether the repeat counts of an expression are nested in a way that Coraza (RE2 and Go) reads: a count of `{n,m}` inside
/// another divides the 1000 that is allowed, and the expression is refused when it reaches 0. `{n,}` counts as `n`; `*`,
/// `+` and `?` do not count. The expressions of the rules are made by this module and by `emit`, and are checked here
/// before they are written, so that a file that the import would refuse is not written.
pub(crate) fn repeats_ok(expression: &str) -> bool {
    match ParserBuilder::new()
        .nest_limit(64)
        .build()
        .parse(expression)
    {
        Ok(ast) => left(&ast, 1000) > 0,
        Err(_) => false,
    }
}

/// The least of what is left of the 1000 in the expression and in what is in it.
fn left(ast: &Ast, room: u32) -> u32 {
    match ast {
        Ast::Repetition(repetition) => {
            let count = match &repetition.op.kind {
                RepetitionKind::Range(RepetitionRange::Exactly(n))
                | RepetitionKind::Range(RepetitionRange::AtLeast(n)) => *n,
                RepetitionKind::Range(RepetitionRange::Bounded(_, high)) => *high,
                _ => 0,
            };
            let room = room.checked_div(count).unwrap_or(room);
            room.min(left(&repetition.ast, room))
        }
        Ast::Group(group) => left(&group.ast, room),
        Ast::Alternation(alternation) => alternation
            .asts
            .iter()
            .map(|a| left(a, room))
            .min()
            .unwrap_or(room),
        Ast::Concat(concat) => concat
            .asts
            .iter()
            .map(|a| left(a, room))
            .min()
            .unwrap_or(room),
        _ => room,
    }
}

/// The ASCII characters that a node can match, as a set of bits (more than it matches, never fewer).
fn chars(ast: &Ast) -> u128 {
    fn range(low: char, high: char) -> u128 {
        (low as u32..=high as u32)
            .filter(|c| *c < 128)
            .fold(0, |set, c| set | 1 << c)
    }
    fn members(set: &ClassSetItem) -> u128 {
        match set {
            ClassSetItem::Literal(literal) => range(literal.c, literal.c),
            ClassSetItem::Range(r) => range(r.start.c, r.end.c),
            ClassSetItem::Union(union) => union.items.iter().map(members).fold(0, |a, b| a | b),
            ClassSetItem::Perl(c) => perl(c.kind.clone()),
            ClassSetItem::Ascii(_) => range('0', 'z'),
            _ => u128::MAX,
        }
    }
    fn perl(kind: ClassPerlKind) -> u128 {
        match kind {
            ClassPerlKind::Digit => range('0', '9'),
            ClassPerlKind::Word => {
                range('0', '9') | range('A', 'Z') | range('a', 'z') | range('_', '_')
            }
            ClassPerlKind::Space => u128::MAX,
        }
    }
    match ast {
        Ast::Literal(literal) => range(literal.c, literal.c),
        Ast::ClassPerl(c) => perl(c.kind.clone()),
        Ast::ClassBracketed(c) => match &c.kind {
            ClassSet::Item(i) => members(i),
            ClassSet::BinaryOp(_) => u128::MAX,
        },
        Ast::Repetition(r) => chars(&r.ast),
        Ast::Group(g) => chars(&g.ast),
        Ast::Alternation(a) => a.asts.iter().map(chars).fold(0, |x, y| x | y),
        Ast::Concat(c) => c.asts.iter().map(chars).fold(0, |x, y| x | y),
        Ast::Empty(_) | Ast::Flags(_) | Ast::Assertion(_) => 0,
        _ => u128::MAX,
    }
}

/// What `walk` counts as it goes.
#[derive(Default)]
struct Tally {
    /// Parts that may be absent, or alternatives, that start with the same character as another.
    ambiguous: u32,
    /// Characters that follow a repeat without an end and can be the same as what it takes.
    following: u32,
}

/// The characters that repeats before a place can still take there: `many` for the repeats that take more than one
/// character or none (their ways grow with the length of the value), `few` for the parts that may be absent
/// (`x?`, `(?:ab)?`), whose ways only double.
#[derive(Clone, Copy)]
struct Open {
    many: u128,
    few: u128,
}

impl Open {
    fn or(self, other: Open) -> Open {
        Open {
            many: self.many | other.many,
            few: self.few | other.few,
        }
    }

    fn and(self, set: u128) -> Open {
        Open {
            many: self.many & set,
            few: self.few & set,
        }
    }

    fn all(self) -> u128 {
        self.many | self.few
    }
}

/// Refuses an expression that PCRE2 would try for a time that grows faster than the length of the value. That is so where two
/// repeats (`*`, `+`, `{n,}`, `{n,m}`) are next to each other, or are only apart by what may be absent, and can take the same
/// character (`[a-z]*[a-z]*[0-9]`, `[a-z]*x?[a-z]*`): the value is then divided between them in every way, and one
/// request that the attacker makes from a public document takes the time of the inspector. A character that must be there
/// and that the earlier repeat cannot take ends the question. Parts that may be absent and start with the same character
/// (`a?a?a?`, `(?:a|a)(?:a|a)`) double the ways each, and a few of those (`tally.ambiguous`) are let through, as they do not
/// grow with the value. The result is what is open after the node and whether the node can match nothing.
fn walk(ast: &Ast, open: Open, tally: &mut Tally) -> Result<(Open, bool), &'static str> {
    match ast {
        Ast::Empty(_) | Ast::Flags(_) | Ast::Assertion(_) => Ok((open, true)),
        Ast::Group(group) => walk(&group.ast, open, tally),
        Ast::Concat(concat) => {
            let (mut open, mut nothing) = (open, true);
            for part in &concat.asts {
                let (next, empty) = walk(part, open, tally)?;
                (open, nothing) = (next, nothing && empty);
            }
            Ok((open, nothing))
        }
        Ast::Alternation(alternation) => {
            let mut seen = 0;
            for branch in &alternation.asts {
                let start = first(branch).0;
                if seen & start != 0 {
                    twice(tally)?;
                }
                seen |= start;
            }
            let (mut all, mut nothing) = (Open { many: 0, few: 0 }, false);
            for branch in &alternation.asts {
                let (next, empty) = walk(branch, open, tally)?;
                (all, nothing) = (all.or(next), nothing || empty);
            }
            Ok((all, nothing))
        }
        Ast::Repetition(repetition) => {
            let (low, high) = match &repetition.op.kind {
                RepetitionKind::ZeroOrOne => (0, Some(1)),
                RepetitionKind::ZeroOrMore => (0, None),
                RepetitionKind::OneOrMore => (1, None),
                RepetitionKind::Range(RepetitionRange::Exactly(n)) => (*n, Some(*n)),
                RepetitionKind::Range(RepetitionRange::AtLeast(n)) => (*n, None),
                RepetitionKind::Range(RepetitionRange::Bounded(a, b)) => (*a, Some(*b)),
            };
            if high == Some(low) {
                // A fixed count takes no choice (a group that can take other numbers of characters is refused in `node`). But
                // after a repeat without an end that can take the same characters, the engine that reads it as RE2 does keeps
                // a thread for every place where that repeat may end, and so for as many places as the count says.
                if open.many & first(&repetition.ast).0 != 0 {
                    // One of them is counted by the walk of the inner part.
                    follow(tally, low.saturating_sub(1))?;
                }
                return if low == 0 {
                    Ok((open, true))
                } else {
                    walk(&repetition.ast, open, tally)
                };
            }
            let start = first(&repetition.ast).0;
            let (end, empty) = walk(&repetition.ast, open, tally)?;
            let keep = |set: u128| if low == 0 { set } else { 0 };
            if high == Some(1) {
                if open.few & start != 0 {
                    twice(tally)?;
                }
                // Absent, or taken once: what was open stays open, and what is open at the end of the part is too.
                return Ok((
                    Open {
                        many: open.many | end.many,
                        few: open.few | start | end.few,
                    },
                    true,
                ));
            }
            if open.many & start != 0 {
                return Err(
                    "two repeats next to each other, or apart by only what may be absent, can take the same characters",
                );
            }
            if open.few & start != 0 {
                twice(tally)?;
            }
            Ok((
                Open {
                    many: keep(open.many) | start | end.all(),
                    few: keep(open.few) | end.few,
                },
                low == 0 || empty,
            ))
        }
        // A character or a class that must be there: of what is open only what it takes can go on.
        _ => {
            if open.many & chars(ast) != 0 {
                follow(tally, 1)?;
            }
            Ok((open.and(chars(ast)), false))
        }
    }
}

/// `count` characters that can be what a repeat without an end takes follow it.
fn follow(tally: &mut Tally, count: u32) -> Result<(), &'static str> {
    tally.following = tally.following.saturating_add(count);
    if tally.following > MAX_FOLLOWING {
        return Err(
            "a repeat without an end is followed by more than 32 characters that can be the same as what it takes",
        );
    }
    Ok(())
}

fn twice(tally: &mut Tally) -> Result<(), &'static str> {
    tally.ambiguous += 1;
    if tally.ambiguous > MAX_AMBIGUOUS {
        return Err(
            "the pattern has too many parts that may be absent or are alternatives and start with the same character",
        );
    }
    Ok(())
}

/// The characters that a node can start with, and whether it can match nothing.
fn first(ast: &Ast) -> (u128, bool) {
    match ast {
        Ast::Empty(_) | Ast::Flags(_) | Ast::Assertion(_) => (0, true),
        Ast::Group(group) => first(&group.ast),
        Ast::Concat(concat) => {
            let mut set = 0;
            for part in &concat.asts {
                let (next, empty) = first(part);
                set |= next;
                if !empty {
                    return (set, false);
                }
            }
            (set, true)
        }
        Ast::Alternation(alternation) => alternation
            .asts
            .iter()
            .map(first)
            .fold((0, false), |(a, x), (b, y)| (a | b, x || y)),
        Ast::Repetition(repetition) => {
            let (set, empty) = first(&repetition.ast);
            let low = match &repetition.op.kind {
                RepetitionKind::ZeroOrOne | RepetitionKind::ZeroOrMore => 0,
                RepetitionKind::OneOrMore => 1,
                RepetitionKind::Range(RepetitionRange::Exactly(n))
                | RepetitionKind::Range(RepetitionRange::AtLeast(n))
                | RepetitionKind::Range(RepetitionRange::Bounded(n, _)) => *n,
            };
            (set, empty || low == 0)
        }
        _ => (chars(ast), false),
    }
}
