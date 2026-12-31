//! The table of the numbers of the rules: which check each number is, and which numbers stay as they are when the
//! document changes.
//!
//! Every rule has a number, and the log of the proxy tells only the number of a rule. The table is the way back from a
//! number to the operation and the check, and it is what keeps the numbers: a check has a key (`GET /users/{id}|query:limit:type`)
//! and the key keeps its number from one run to the next. A number of a check that is gone is not given again, so that
//! an old line of a log never names a new check. The first numbers of the range (`base + 1` to `base + 99`) are fixed
//! for the rules that every document has; the others are given from `base + 100`, the least that is free. The table is
//! a file of JSON that the command reads and writes; it is kept with the document.

use std::collections::{BTreeMap, BTreeSet};

use super::Refusal;
use super::escape::{json_string, plain};
use super::read::json::{self, Json};

/// How many numbers a table has: from `base + 1` to `base + 9999`.
const SPAN: u32 = 9999;
const FIRST_FREE: u32 = 100;
const MAX_ENTRIES: usize = 20_000;
/// The greatest number of a schema file (its name is `openapi-<name>-<n>.json`).
const MAX_SCHEMA_FILE: u32 = 99_999;
const VERSION: i64 = 1;
/// The largest table that is read.
pub(crate) const MAX_TABLE_BYTES: usize = 4 << 20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) id: u32,
    pub(super) key: String,
    pub(super) operation: String,
    pub(super) check: String,
    pub(super) status: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SchemaFile {
    pub(super) n: u32,
    pub(super) sha256: String,
    pub(super) in_use: bool,
}

#[derive(Debug)]
pub(super) struct Table {
    name: String,
    base: u32,
    /// The numbers of the keys of the table that was read.
    known: BTreeMap<String, Entry>,
    /// The numbers that are not to be given: those of the table that was read, kept and gone.
    taken: BTreeSet<u32>,
    retired: BTreeMap<u32, String>,
    used: Vec<Entry>,
    reserved: Vec<Entry>,
    keys: BTreeSet<String>,
    schemas: Vec<SchemaFile>,
    /// Every number below it is taken (a number is never freed during a run).
    cursor: u32,
}

fn field<'a>(item: &'a Json, key: &str) -> Result<&'a Json, Refusal> {
    item.get(key)
        .ok_or_else(|| Refusal(format!("the table has an entry without {key}")))
}

impl Table {
    pub(super) fn new(name: &str, base: u32) -> Table {
        Table {
            name: name.to_owned(),
            base,
            known: BTreeMap::new(),
            taken: BTreeSet::new(),
            retired: BTreeMap::new(),
            used: Vec::new(),
            reserved: Vec::new(),
            keys: BTreeSet::new(),
            schemas: Vec::new(),
            cursor: base + FIRST_FREE,
        }
    }

    /// The table that an earlier run wrote. It has to be of the same name and the same base.
    pub(super) fn read(bytes: &[u8], name: &str, base: u32) -> Result<Table, Refusal> {
        let bad = |why: &str| Refusal(format!("the table of an earlier run cannot be used: {why}"));
        let root = json::parse(bytes).map_err(|e| bad(&e.to_string()))?;
        if root.get("version").and_then(Json::integer) != Some(VERSION) {
            return Err(bad("its version is not 1"));
        }
        if root.get("name").and_then(Json::text) != Some(name) {
            return Err(bad("it is of another name"));
        }
        let Some(old_base) = root.get("id_base").and_then(Json::integer) else {
            return Err(bad("it has no id_base"));
        };
        if old_base != i64::from(base) {
            return Err(Refusal(format!(
                "the table of an earlier run has the numbers from {old_base}, and --id-base is {base}"
            )));
        }
        let mut table = Table::new(name, base);
        let in_range = |id: i64| {
            u32::try_from(id)
                .ok()
                .filter(|id| *id > base && *id <= base + SPAN)
        };
        let checks = root
            .get("checks")
            .and_then(Json::items)
            .ok_or_else(|| bad("it has no checks"))?;
        let retired = root
            .get("retired")
            .and_then(Json::items)
            .ok_or_else(|| bad("it has no retired"))?;
        let files = root
            .get("schema_files")
            .and_then(Json::items)
            .ok_or_else(|| bad("it has no schema_files"))?;
        if checks.len() > MAX_ENTRIES || retired.len() > MAX_ENTRIES || files.len() > MAX_ENTRIES {
            return Err(bad("it has more than 20000 entries"));
        }
        for item in checks {
            let id = field(item, "id")?
                .integer()
                .and_then(in_range)
                .ok_or_else(|| bad("a number is out of the range"))?;
            let key = field(item, "key")?
                .text()
                .ok_or_else(|| bad("a key is not a text"))?;
            let text = |name: &str| item.get(name).and_then(Json::text).unwrap_or("").to_owned();
            let entry = Entry {
                id,
                key: key.to_owned(),
                operation: text("operation"),
                check: text("check"),
                status: item
                    .get("status")
                    .and_then(Json::integer)
                    .and_then(|n| u16::try_from(n).ok())
                    .unwrap_or(0),
            };
            if !table.taken.insert(id) || table.known.insert(key.to_owned(), entry).is_some() {
                return Err(bad("a number or a key is there twice"));
            }
        }
        for item in retired {
            let id = field(item, "id")?
                .integer()
                .and_then(in_range)
                .ok_or_else(|| bad("a number is out of the range"))?;
            let key = field(item, "key")?
                .text()
                .ok_or_else(|| bad("a key is not a text"))?;
            if !table.taken.insert(id) {
                return Err(bad("a number is there twice"));
            }
            table.retired.insert(id, key.to_owned());
        }
        for item in files {
            let n = field(item, "n")?
                .integer()
                .and_then(|n| u32::try_from(n).ok())
                .filter(|n| (1..=MAX_SCHEMA_FILE).contains(n));
            let sha = field(item, "sha256")?
                .text()
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()));
            let (Some(n), Some(sha)) = (n, sha) else {
                return Err(bad("a schema file is not written as n and sha256"));
            };
            if table.schemas.iter().any(|s| s.n == n || s.sha256 == sha) {
                return Err(bad("a schema file is there twice"));
            }
            // What the last run that makes schema files said; a run for an engine that has none leaves it as it is.
            table.schemas.push(SchemaFile {
                n,
                sha256: sha.to_owned(),
                in_use: item.get("in_use").and_then(Json::boolean) == Some(true),
            });
        }
        Ok(table)
    }

    /// The number of a fixed rule: `slot` is 1 to 99.
    pub(super) fn fixed(&mut self, slot: u32, key: &str, check: &str, status: u16) -> u32 {
        debug_assert!((1..FIRST_FREE).contains(&slot));
        let id = self.base + slot;
        self.taken.insert(id);
        self.keys.insert(key.to_owned());
        self.used.push(Entry {
            id,
            key: key.to_owned(),
            operation: String::new(),
            check: check.to_owned(),
            status,
        });
        id
    }

    /// The number of the check with this key: the one it had, or the least that is free.
    pub(super) fn id(
        &mut self,
        key: &str,
        operation: &str,
        check: &str,
        status: u16,
    ) -> Result<u32, Refusal> {
        if !self.keys.insert(key.to_owned()) {
            return Err(Refusal(format!("two checks have the key {}", plain(key))));
        }
        let id = match self.known.get(key) {
            Some(entry) => entry.id,
            None => {
                while self.taken.contains(&self.cursor) {
                    self.cursor += 1;
                }
                let id = self.cursor;
                if id > self.base + SPAN {
                    let gone = self.retired.len();
                    let hint = if gone > 0 {
                        format!(
                            " The table keeps numbers for checks that are gone ({gone}) and does not give them again: with a new table (without the table file) all numbers are free, and the checks get other numbers."
                        )
                    } else {
                        String::new()
                    };
                    return Err(Refusal(format!(
                        "the document needs more checks than the {} numbers from {} to {} hold.{hint} Split the document into parts for other hosts or other prefixes (two parts of one host and one prefix refuse each other's paths), and run the command for each part with its own --name and its own --id-base (a multiple of 10000 from 10000 to 90000)",
                        SPAN,
                        self.base + 1,
                        self.base + SPAN
                    )));
                }
                id
            }
        };
        self.taken.insert(id);
        self.used.push(Entry {
            id,
            key: key.to_owned(),
            operation: plain(operation),
            check: check.to_owned(),
            status,
        });
        Ok(id)
    }

    /// Takes a number for a check that the file of this run does not have (the check of a schema, for an engine that does
    /// not check schemas): the table has it, so that the other engine gives it the same number, and the report does not.
    pub(super) fn reserve(
        &mut self,
        key: &str,
        operation: &str,
        check: &str,
        status: u16,
    ) -> Result<u32, Refusal> {
        let id = self.id(key, operation, check, status)?;
        if let Some(entry) = self.used.pop() {
            self.reserved.push(entry);
        }
        Ok(id)
    }

    /// The number of the schema file with this content (the SHA-256 in lower case hexadecimal): its own, or the least that
    /// no file has had.
    pub(super) fn schema_file(&mut self, sha256: &str) -> Result<u32, Refusal> {
        if let Some(file) = self.schemas.iter_mut().find(|s| s.sha256 == sha256) {
            file.in_use = true;
            return Ok(file.n);
        }
        let n = self.schemas.iter().map(|s| s.n).max().unwrap_or(0) + 1;
        if n > MAX_SCHEMA_FILE {
            return Err(Refusal(
                "the table has had 99999 schema files; a new table starts with new numbers"
                    .to_owned(),
            ));
        }
        self.schemas.push(SchemaFile {
            n,
            sha256: sha256.to_owned(),
            in_use: true,
        });
        Ok(n)
    }

    /// A run that makes schema files says again which ones it uses.
    pub(super) fn begin_schema_files(&mut self) {
        for file in &mut self.schemas {
            file.in_use = false;
        }
    }

    /// The numbers of the schema files that an earlier run used and this one does not.
    pub(super) fn stale_schemas(&self) -> Vec<u32> {
        self.schemas
            .iter()
            .filter(|s| !s.in_use)
            .map(|s| s.n)
            .collect()
    }

    /// The table as the text of the file. The keys that were known and were not used now are retired.
    pub(super) fn finish(mut self, document_sha256: &str) -> String {
        for (key, entry) in std::mem::take(&mut self.known) {
            if !self.keys.contains(&key) {
                self.retired.insert(entry.id, key);
            }
        }
        self.used.append(&mut self.reserved);
        self.used.sort_by_key(|entry| entry.id);
        let mut out = String::new();
        out.push_str("{\n");
        out.push_str(&format!(
            "\"version\":{VERSION},\n\"name\":{},\n\"id_base\":{},\n",
            json_string(&self.name),
            self.base
        ));
        out.push_str(&format!(
            "\"document_sha256\":{},\n\"checks\":[\n",
            json_string(document_sha256)
        ));
        let rows: Vec<String> = self
            .used
            .iter()
            .map(|e| {
                format!(
                    "{{\"id\":{},\"key\":{},\"operation\":{},\"check\":{},\"status\":{}}}",
                    e.id,
                    json_string(&e.key),
                    json_string(&e.operation),
                    json_string(&e.check),
                    e.status
                )
            })
            .collect();
        out.push_str(&rows.join(",\n"));
        out.push_str("\n],\n\"retired\":[\n");
        let rows: Vec<String> = self
            .retired
            .iter()
            .filter(|(id, _)| !self.used.iter().any(|e| e.id == **id))
            .map(|(id, key)| format!("{{\"id\":{id},\"key\":{}}}", json_string(key)))
            .collect();
        out.push_str(&rows.join(",\n"));
        out.push_str("\n],\n\"schema_files\":[\n");
        let mut files = self.schemas.clone();
        files.sort_by_key(|f| f.n);
        let rows: Vec<String> = files
            .iter()
            .map(|f| {
                format!(
                    "{{\"n\":{},\"sha256\":{},\"in_use\":{}}}",
                    f.n,
                    json_string(&f.sha256),
                    f.in_use
                )
            })
            .collect();
        out.push_str(&rows.join(",\n"));
        out.push_str("\n]\n}\n");
        out
    }

    /// The checks of this run, in the order of their numbers.
    pub(super) fn sorted(&self) -> Vec<Entry> {
        let mut entries = self.used.clone();
        entries.sort_by_key(|entry| entry.id);
        entries
    }
}
