//! `rules openapi`: the rule files that make an API follow its OpenAPI document.
//!
//! The command reads a document (OpenAPI 3.0 or 3.1, JSON), and for a host and a prefix writes the files that
//! `rules import` takes: a file of rules that is read before the CRS (`--rules-before`), for Coraza the files of the schemas
//! of the JSON bodies (`--data`), the table of the numbers of the rules, and a report. It reads no configuration, touches
//! no rules store and starts no inspector: the proxy parses nothing of the document (it holds the keys, and it faces the
//! network). The rules go through the generation that the operator imports, tries, chooses and goes back from, as any
//! rule file does.
//!
//! The rules ask of a request, in the scope (a host and a prefix) only: that its path is one of the document (404), its
//! method one of the path (405), the parameters of the path, the query and the headers of the type, with the required
//! ones there and no query that the document does not have (400), the media type declared (415), a body only where
//! the document has one and one where it needs one (400) and, for Coraza only, a JSON body that follows its schema
//! (400). With the option `--block` they stop a request with that status; without it they only log it and let it go on.
//!
//! This module does the whole work on bytes and gives the files back (`generate`); `command::openapi` reads and writes.

mod emit;
mod escape;
mod generate;
mod model;
mod options;
mod read;
mod report;
mod table;

#[cfg(test)]
mod tests;

pub(crate) use generate::{Output, Refusal, generate};
pub(crate) use options::Options;
pub(crate) use read::document::MAX_BYTES as MAX_DOCUMENT_BYTES;
pub(crate) use report::counted;
pub(crate) use table::MAX_TABLE_BYTES;
