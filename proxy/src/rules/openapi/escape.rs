//! What of the document goes into a rule, and how.
//!
//! Two ways, and no third. Text that has a fixed form (a host, a prefix, the name of a parameter, the template of a
//! path) is checked against an allow list, and a document that has other text is refused or the parameter is not
//! checked; the same way as the admin screen makes the text of an exclusion (`admin-ui/js/waf/edit/tune.js`: `hostOk`,
//! `pathOk`, `argOk`). Text that has no fixed form (a value of an enumeration, a literal of a pattern, the literal
//! part of a path) is written byte by byte as `\x{HH}`, letters and digits too, so that no word of the document is
//! in the text of a rule: the start-up checks of the inspectors look for words (`skipAfter`, `setenv:`, `@rbl`,
//! `reserved_body_cut`, ...) in the whole text of a rule, and a document must not be able to make one of them find a
//! word. Only the bytes 0x20 to 0x7e are taken: the engines count and compare other bytes in another way (Coraza by
//! the character, ModSecurity by the byte).

/// The text as `\x{HH}` for each byte, or `None` if a byte is not 0x20 to 0x7e.
pub(super) fn lit(text: &str) -> Option<String> {
    let mut out = String::with_capacity(text.len() * 6);
    for byte in text.bytes() {
        if !(0x20..=0x7e).contains(&byte) {
            return None;
        }
        out.push_str(&format!("\\x{{{byte:02x}}}"));
    }
    Some(out)
}

/// The text as `\x{HH}` for each byte, for text that was checked against an allow list or by `lit`: what the checks
/// let through is 0x20 to 0x7e, so no byte is left out or written in another way.
pub(super) fn lit_bytes(text: &str) -> String {
    debug_assert!(lit(text).is_some());
    text.bytes()
        .map(|byte| format!("\\x{{{byte:02x}}}"))
        .collect()
}

/// A byte of the literal text of a path template: the bytes of a path of a route (`route/path.rs`: `path_byte`) without
/// `%`, `\`, `;` and `/`, and so without any that makes a path be read in more than one way.
pub(super) fn path_literal_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'-' | b'.'
                | b'_'
                | b'~'
                | b'!'
                | b'$'
                | b'&'
                | b'\''
                | b'('
                | b')'
                | b'*'
                | b'+'
                | b','
                | b'='
                | b':'
                | b'@'
        )
}

/// A host of `--host`: a name of letters, digits and `-` in labels, or `*.` and such a name; 1 to 253 bytes.
pub(super) fn host_ok(host: &str) -> bool {
    let name = host.strip_prefix("*.").unwrap_or(host);
    (1..=253).contains(&host.len())
        && name.split('.').all(|label| {
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// The prefix of `--prefix`: `/`, or `/` and segments of `path_literal_byte`, with no empty segment, no `.` or `..`
/// segment and no `/` at the end; 1 to 255 bytes.
pub(super) fn prefix_ok(prefix: &str) -> bool {
    if prefix == "/" {
        return true;
    }
    prefix.len() <= 255
        && prefix.starts_with('/')
        && prefix[1..].split('/').all(|segment| {
            !segment.is_empty()
                && segment != "."
                && segment != ".."
                && segment.bytes().all(path_literal_byte)
        })
}

/// The name of a query parameter as a selector of a variable: letters, digits, `_` and `-`, starting with a letter or
/// `_`, and `.` between such names; 1 to 128 bytes. Same as `argOk` of the admin screen.
pub(super) fn selector_ok(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name.split('.').enumerate().all(|(at, part)| {
            let mut bytes = part.bytes();
            let first = bytes.next();
            let start = if at == 0 {
                first.is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
            } else {
                first.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            };
            start && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        })
}

/// The name of a header that a rule can read: a token of letters, digits and `-`, 1 to 128 bytes. A field with `_`
/// in its name is dropped by the proxy (`conn/represent.rs`), so no rule sees it.
pub(super) fn header_ok(name: &str) -> bool {
    (1..=128).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

/// The name in `{name}` of a path template, and the name of a component of a `$ref`.
pub(super) fn component_ok(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// The name of `--name`: it is in the names of the files and of the markers.
pub(super) fn name_ok(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// The text as a string of JSON, with the quotes.
pub(super) fn json_string(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Text of the document as it is written in a message, a report or a table: every byte outside 0x20 to 0x7e as `\xNN`.
pub(super) fn plain(text: &str) -> String {
    crate::log::escaped(text.as_bytes())
}
