//! The text of the statement that reads one slice of the records, and the values it is given. This is the only place
//! where the text of a statement of the search is made.
//!
//! The text is put together from pieces that are fixed in this file (`&'static str`) and from placeholders that a
//! counter numbers; the pieces that are used depend on which filters the request has, never on their values. Every
//! value of the request is a parameter that the driver binds (`Param`), so no value can reach the text, and a value
//! that holds a quote, a comment or a second statement is only a value. The one statement that has the same form for
//! every request is read from its pieces by `statement`; its text for each driver is in the tests, in full.
//!
//! The statement reads the table `tukuyomi_records` newest first, in the order of the pair (`ts`, `id`) that every
//! position of a search names: `ORDER BY ts DESC, id DESC`. The columns that it reads are the number, the time and the
//! line, cut to one more than the longest line that is sent (`LINE_MAX + 1`), so that a line of any length is told
//! from one that is too long without reading it whole. MySQL is told not to read the matching rows through the index
//! on `rule` for the requests that a rule decided (`ruled`): with it, it reads every match and sorts them, which on a
//! table of millions of rows takes seconds, where the index on (`type`, `ts`) gives the newest ones at once. A hint
//! that names an index that is not there is only a warning, and so is one that the server does not know: `NO_INDEX` is
//! from MySQL 8.0.20, and an earlier 8.0 reads the statement without it (and may be slow for these requests).

use tukuyomi_proxy::config::Driver;
use tukuyomi_proxy::log::search::{Filter, LINE_MAX, Micros, Position};

/// The characters of `raw` that are read: one more than the longest line that is sent.
const CUT: usize = LINE_MAX + 1;
const _: () = assert!(CUT == 12_289);

/// The statement for the time of the newest record, `NULL` when there is none.
pub const PG_LATEST: &str = "SELECT to_char(max(ts) AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') FROM tukuyomi_records";
pub const MY_LATEST: &str = "SELECT MAX(ts) FROM tukuyomi_records";

const PG_HEAD: &str = "SELECT id, to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'), left(raw, 12289) FROM tukuyomi_records";
const MY_HEAD: &str = "SELECT id, ts, LEFT(raw, 12289) FROM tukuyomi_records";
const MY_HINT_RULE: &str = "SELECT /*+ NO_INDEX(tukuyomi_records tukuyomi_records_rule) */ id, ts, LEFT(raw, 12289) FROM tukuyomi_records";

/// A value of a statement, as the driver binds it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Param {
    Text(String),
    /// An integer of a column of 4 bytes (`status`).
    Small(i32),
    /// An integer of a column of 8 bytes, or a count.
    Big(i64),
    Time(Micros),
    /// An IP address as canonical text, for a column of the type `inet` in PostgreSQL.
    Address(String),
}

/// One slice of a search: what one statement reads.
#[derive(Clone, Debug)]
pub struct Slice<'a> {
    pub filter: &'a Filter,
    /// The first and the last time read; none for a search by the number of a request alone.
    pub lower: Option<Micros>,
    pub upper: Option<Micros>,
    /// Only the records after this place (older than it) are read.
    pub after: Option<Position>,
    /// The most records read.
    pub limit: usize,
}

/// A statement and its values, in the order of its placeholders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub text: String,
    pub params: Vec<Param>,
}

/// The text of a statement being put together.
struct Builder {
    driver: Driver,
    conditions: Vec<String>,
    params: Vec<Param>,
}

impl Builder {
    /// The placeholder for `param`, the next one: `$n` with the cast that gives its type to PostgreSQL, `?` to MySQL.
    fn placeholder(&mut self, param: Param) -> String {
        let number = self.params.len() + 1;
        let text = match (self.driver, &param) {
            (Driver::Mysql, _) => "?".to_owned(),
            (Driver::Pgsql, Param::Text(_)) => format!("${number}::text"),
            (Driver::Pgsql, Param::Small(_)) => format!("${number}::integer"),
            (Driver::Pgsql, Param::Big(_)) => format!("${number}::bigint"),
            (Driver::Pgsql, Param::Time(_)) => format!("${number}::text::timestamptz"),
            (Driver::Pgsql, Param::Address(_)) => format!("${number}::text::inet"),
        };
        self.params.push(param);
        text
    }

    /// Adds a condition: the `pieces` with a placeholder for each of `params` between them (so there is one piece more
    /// than there are parameters).
    fn condition(&mut self, pieces: &[&'static str], params: Vec<Param>) {
        let mut text = String::new();
        let mut params = params.into_iter();
        for piece in pieces {
            text.push_str(piece);
            if let Some(param) = params.next() {
                text.push_str(&self.placeholder(param));
            }
        }
        self.conditions.push(text);
    }
}

/// The statement for `slice`.
pub fn statement(driver: Driver, slice: &Slice<'_>) -> Statement {
    let mut b = Builder {
        driver,
        conditions: Vec::new(),
        params: Vec::new(),
    };
    let filter = slice.filter;
    let (kind, rule): (&'static str, [&'static str; 3]) = match driver {
        Driver::Pgsql => (
            "\"type\" = ",
            ["(rule = ", " OR rules::jsonb @> to_jsonb(", "))"],
        ),
        Driver::Mysql => ("`type` = ", ["(rule = ", " OR JSON_CONTAINS(rules, ", "))"]),
    };
    if let Some(lower) = slice.lower {
        b.condition(&["ts >= ", ""], vec![Param::Time(lower)]);
    }
    if let Some(upper) = slice.upper {
        b.condition(&["ts <= ", ""], vec![Param::Time(upper)]);
    }
    if let Some(after) = slice.after {
        b.condition(
            &["(ts < ", " OR (ts = ", " AND id < ", "))"],
            vec![
                Param::Time(after.ts),
                Param::Time(after.ts),
                Param::Big(after.id),
            ],
        );
    }
    if let Some(value) = &filter.kind {
        b.condition(&[kind, ""], vec![Param::Text(value.clone())]);
    }
    if let Some(value) = &filter.class {
        b.condition(&["class = ", ""], vec![Param::Text(value.clone())]);
    }
    if let Some(value) = filter.status {
        b.condition(&["status = ", ""], vec![Param::Small(value)]);
    }
    if let Some(value) = filter.rule {
        // The verdict of a request, or any of the rules that matched: as the search of the record files has it. The
        // text of `rules` is an array of integers, which the shipper writes. MySQL reads the number as JSON from text.
        let second = match driver {
            Driver::Pgsql => Param::Big(value),
            Driver::Mysql => Param::Text(value.to_string()),
        };
        b.condition(&rule, vec![Param::Big(value), second]);
    }
    if let Some(value) = &filter.id {
        b.condition(&["request_id = ", ""], vec![Param::Text(value.clone())]);
    }
    if let Some(value) = &filter.client {
        // The column of PostgreSQL is an address; that of MySQL is the canonical text, which the shipper writes.
        let param = match driver {
            Driver::Pgsql => Param::Address(value.clone()),
            Driver::Mysql => Param::Text(value.clone()),
        };
        b.condition(&["client = ", ""], vec![param]);
    }
    if let Some(value) = &filter.generation {
        b.condition(&["generation = ", ""], vec![Param::Text(value.clone())]);
    }
    if let Some(value) = &filter.engine {
        b.condition(&["engine = ", ""], vec![Param::Text(value.clone())]);
    }
    if filter.ruled {
        b.condition(
            &[match driver {
                Driver::Pgsql => "\"type\" = 'request' AND rule > 0",
                Driver::Mysql => "`type` = 'request' AND rule > 0",
            }],
            Vec::new(),
        );
    }
    let mut text = String::from(match (driver, filter.ruled) {
        (Driver::Pgsql, _) => PG_HEAD,
        (Driver::Mysql, false) => MY_HEAD,
        (Driver::Mysql, true) => MY_HINT_RULE,
    });
    if !b.conditions.is_empty() {
        text.push_str(" WHERE ");
        text.push_str(&b.conditions.join(" AND "));
    }
    text.push_str(" ORDER BY ts DESC, id DESC LIMIT ");
    let limit = i64::try_from(slice.limit).unwrap_or(i64::MAX);
    let limit = b.placeholder(Param::Big(limit));
    text.push_str(&limit);
    Statement {
        text,
        params: b.params,
    }
}

#[cfg(test)]
mod tests;
