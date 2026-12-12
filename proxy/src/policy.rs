//! What turns a request away before its route is looked for, whichever route it would take and whether or not the
//! route skips the inspection: the networks and countries that may not use the proxy at all (`access` of the
//! configuration, the type `forward::client_ip::Access` that a route has as well) and the most requests a client may
//! make (`rate`), each of the configuration or of the host policy of the `Host` of the request (`scope`). The scope
//! also tells whether the response of the request may carry `X-WAF-Hit` and `X-WAF-RuleIDs`, which turns nothing away.
//! The scope also holds the bodies that the responses of a rule and of a failure of the upstream get, which turn
//! nothing away either (`Responses`). The values come from the top-level `access`, `rate_limit`, `host_policies`,
//! `expose_waf_debug_headers`, `block_response`, `upstream_error_response` and `geo`
//! objects (see `config`), are
//! read when the proxy starts and each time it reads the configuration file again, and stay as they are between. The
//! countries are those that `country` reads from the database that `geo` names. `check` asks the `access` and the
//! rate limit of the scope in that order. `inbound::conn` calls it at the start of every request, and the listener that
//! redirects to https calls it before it redirects (after it has answered the challenge of the CA). A request that is
//! turned away is answered before its body is read and before the inspection is asked for.

pub mod country;
pub mod mmdb;
pub mod rate;
mod refusal;
mod scope;

pub use rate::RateLimit;
pub use refusal::{Refusal, check};
pub use scope::{Responses, Scope, Scopes};
