//! What the options of `rules openapi` say, and whether they fit.

use tukuyomi_kernel::Engine;

use super::escape;

/// What the options say, in the form in which the command takes it.
#[derive(Debug, Clone)]
pub(crate) struct Options {
    pub(crate) hosts: Vec<String>,
    pub(crate) prefix: String,
    pub(crate) name: String,
    pub(crate) engine: Engine,
    pub(crate) block: bool,
    pub(crate) id_base: u32,
}

impl Options {
    /// Why the options are wrong, or `None`.
    pub(crate) fn problem(&self) -> Option<&'static str> {
        if self.hosts.is_empty() || self.hosts.len() > 16 {
            Some("--host is given 1 to 16 times")
        } else if !self.hosts.iter().all(|h| escape::host_ok(h)) {
            Some("a --host is not a name of letters, digits and - in labels, or *. and such a name")
        } else if !escape::prefix_ok(&self.prefix) {
            Some(
                "--prefix is not / or a path of segments of letters, digits and . _ ~ - : @ ! $ & ' ( ) * + , = that does not end in /",
            )
        } else if !escape::name_ok(&self.name) {
            Some("--name is not 1 to 32 letters, digits, _ and -")
        } else if self.id_base == 0 || !self.id_base.is_multiple_of(10_000) || self.id_base > 90_000
        {
            Some("--id-base is not a multiple of 10000 from 10000 to 90000")
        } else {
            None
        }
    }
}
