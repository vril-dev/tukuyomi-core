//! Makes the files from the text of the document: the whole work of `rules openapi` on bytes.

use sha2::{Digest, Sha256};
use tukuyomi_kernel::Engine;

use super::options::Options;
use super::{emit, read, report, table};
use crate::rules::bundle::{MAX_FILE_BYTES, hex};

/// Why the command stops: a fixed sentence, with text of the document written as `\xNN` where it is not 0x20 to 0x7e.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal(pub(crate) String);

impl Refusal {
    /// A refusal at a place of the document.
    pub(crate) fn at(at: &str, what: &str) -> Refusal {
        Refusal(format!("{at}: {what}"))
    }
}

/// The files that the command writes, and what it says about them.
#[derive(Debug)]
pub(crate) struct Output {
    pub(crate) conf_name: String,
    pub(crate) conf: String,
    /// The name and the text of each file of a schema.
    pub(crate) schemas: Vec<(String, String)>,
    pub(crate) table_name: String,
    pub(crate) table: String,
    pub(crate) report_name: String,
    pub(crate) report: String,
    pub(crate) operations: usize,
    pub(crate) rules: usize,
    /// The sentences about what is declared and is not checked.
    pub(crate) unenforced: Vec<String>,
    pub(crate) unenforced_more: usize,
    /// The names of the files of schemas of earlier runs that this run does not have.
    pub(crate) stale_schemas: Vec<String>,
    pub(crate) json_bodies: usize,
}

/// The longest line that both inspectors read (they refuse 65536 bytes and over).
const MAX_LINE: usize = 60_000;

/// Makes the files from the text of the document and, if there is one, the table of an earlier run.
pub(crate) fn generate(
    document: &[u8],
    options: &Options,
    previous: Option<&[u8]>,
) -> Result<Output, Refusal> {
    let doc = read::document::read(document, &options.prefix)?;
    let mut table = match previous {
        Some(bytes) => table::Table::read(bytes, &options.name, options.id_base)?,
        None => table::Table::new(&options.name, options.id_base),
    };
    let coraza = options.engine == Engine::Coraza;
    let mut schema_names = Vec::new();
    let mut schemas = Vec::new();
    if coraza {
        table.begin_schema_files();
        for text in &doc.schemas {
            let n = table.schema_file(&hex(&Sha256::digest(text.as_bytes())))?;
            let name = format!("openapi-{}-{n}.json", options.name);
            schemas.push((name.clone(), format!("{text}\n")));
            schema_names.push(name);
        }
    } else {
        schema_names = vec![String::new(); doc.schemas.len()];
    }
    let conf = emit::emit(&doc, options, &mut table, &schema_names)?;
    if conf.len() as u64 >= MAX_FILE_BYTES {
        return Err(Refusal(
            "the file of rules would be 2 MiB or larger, which `rules import` does not take"
                .to_owned(),
        ));
    }
    if conf.lines().any(|line| line.len() > MAX_LINE) {
        return Err(Refusal("a line of the rules would be longer than 60000 bytes, which the inspectors do not read".to_owned()));
    }
    let document_sha256 = hex(&Sha256::digest(document));
    let stale_schemas = if coraza {
        table
            .stale_schemas()
            .iter()
            .map(|n| format!("openapi-{}-{n}.json", options.name))
            .collect()
    } else {
        Vec::new()
    };
    let entries = table.sorted();
    let engine = options.engine.name();
    let facts = report::Facts {
        name: &options.name,
        engine,
        block: options.block,
        document_sha256: &document_sha256,
        operations: doc.operations(),
        rules: entries.len(),
        json_bodies: doc.json_bodies,
        schema_files: schemas.len(),
    };
    let report = report::text(&facts, &doc.findings, &entries);
    let unenforced = report::unenforced_lines(&doc.findings);
    Ok(Output {
        conf_name: format!("openapi-{}-{engine}.conf", options.name),
        conf,
        schemas,
        table_name: format!("openapi-{}.table.json", options.name),
        table: table.finish(&document_sha256),
        report_name: format!("openapi-{}-{engine}.report.txt", options.name),
        report,
        operations: doc.operations(),
        rules: entries.len(),
        unenforced,
        unenforced_more: doc.findings.more_unenforced,
        stale_schemas,
        json_bodies: doc.json_bodies,
    })
}
