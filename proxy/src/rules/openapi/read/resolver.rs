//! Follows the references of the document, and keeps the budget of what the document may make.

use std::cell::Cell;
use std::collections::HashMap;

use super::super::escape::{component_ok, plain};
use super::json::Json;

const EXPRESSION_BYTES: usize = 8 << 20;
const MAX_CHAIN: usize = 16;
const MAX_REFERENCES: usize = 100_000;

/// Follows the references of the document.
pub(super) struct Resolver<'a> {
    /// The components of the document by section and name, so that following a reference takes no search.
    components: HashMap<&'a str, HashMap<&'a str, &'a Json>>,
    used: Cell<usize>,
    /// How many bytes of expressions the document may still make (the file of rules is at most 2 MiB, and an expression
    /// is written once for each operation that uses it).
    budget: Cell<usize>,
}

impl<'a> Resolver<'a> {
    pub(super) fn new(root: &'a Json) -> Resolver<'a> {
        let mut components = HashMap::new();
        for (section, entries) in root
            .get("components")
            .and_then(Json::members)
            .unwrap_or_default()
        {
            if let Some(entries) = entries.members() {
                components.insert(
                    section.as_str(),
                    entries.iter().map(|(k, v)| (k.as_str(), v)).collect(),
                );
            }
        }
        Resolver {
            components,
            used: Cell::new(0),
            budget: Cell::new(EXPRESSION_BYTES),
        }
    }

    /// Takes `n` bytes of the budget of expressions; `false` if it is not there.
    pub(super) fn spend(&self, n: usize) -> bool {
        match self.budget.get().checked_sub(n) {
            Some(left) => {
                self.budget.set(left);
                true
            }
            None => {
                self.budget.set(0);
                false
            }
        }
    }

    /// The component that `reference` names, if it is in `section`: `#/components/<section>/<name>`.
    pub(super) fn target(
        &self,
        reference: &str,
        section: &str,
    ) -> Result<(&'a str, &'a Json), String> {
        let count = self.used.get() + 1;
        self.used.set(count);
        if count > MAX_REFERENCES {
            return Err("the document follows more than 100000 references".to_owned());
        }
        let parts: Vec<&str> = reference.split('/').collect();
        let [hash, components, kind, name] = parts.as_slice() else {
            return Err(format!(
                "the reference {} is not #/components/{section}/<name>",
                plain(reference)
            ));
        };
        if *hash != "#" || *components != "components" || *kind != section || !component_ok(name) {
            return Err(format!(
                "the reference {} is not #/components/{section}/<name>",
                plain(reference)
            ));
        }
        match self
            .components
            .get::<str>(section)
            .and_then(|entries| entries.get_key_value::<str>(name))
        {
            Some((key, value)) => Ok((*key, *value)),
            None => Err(format!("the reference {} has no target", plain(reference))),
        }
    }

    /// `node`, or what its `$ref` names, and what that names if it too has a `$ref` (a chain of at most 16).
    pub(super) fn follow(&self, node: &'a Json, section: &str) -> Result<&'a Json, String> {
        let mut node = node;
        let mut hops = 0;
        loop {
            match node.get("$ref") {
                Some(Json::Text(reference)) => {
                    if hops == MAX_CHAIN {
                        return Err("a chain of references is longer than 16".to_owned());
                    }
                    hops += 1;
                    node = self.target(reference, section)?.1;
                }
                Some(_) => return Err("a $ref is not a text".to_owned()),
                None => return Ok(node),
            }
        }
    }
}
