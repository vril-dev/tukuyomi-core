//! Reading the document: the JSON of it, its references and operations, the schemas, the paths and the expressions. What
//! comes out is the `model` and what is not checked (`Findings`); `emit` writes the rules from it.

pub(super) mod document;
pub(super) mod json;
mod operation;
pub(super) mod pattern;
pub(super) mod resolver;
pub(super) mod schema;
pub(super) mod template;
pub(super) mod value;
