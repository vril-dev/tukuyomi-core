//! What turns a request away before its route is looked for, whichever route it would take and whether or not the
//! route skips the inspection: the networks and countries that may not use the proxy at all (`access` of the
//! configuration, the type `forward::client_ip::Access` that a route has as well) and the most requests a client may
//! make (`rate`), and the clients that the list of the reputation store names (`reputation`), each of the configuration
//! or of the host policy of the `Host` of the request (`scope`). The scope
//! also tells whether the response of the request may carry `X-WAF-Hit` and `X-WAF-RuleIDs`, which turns nothing away.
//! The scope also holds the bodies that the responses of a rule and of a failure of the upstream get, which turn
//! nothing away either (`Responses`). The values come from the top-level `access`, `rate_limit`, `host_policies`,
//! `expose_waf_debug_headers`, `block_response`, `upstream_error_response`, `reputation` and `geo`
//! objects (see `config`), are
//! read when the proxy starts and each time it reads the configuration file again, and stay as they are between. The
//! countries are those that `country` reads from the database that `geo` names. `check` asks the `access`, then the list
//! of the reputation store (if the scope has `reputation` on and the client is not one of its exceptions), then the
//! rate limit of the scope, in that order, so that a client that is turned away by the one before is not counted by
//! the one after. `inbound::conn` calls it at the start of every request, and the listener that
//! redirects to https calls it before it redirects (after it has answered the challenge of the CA). A request that is
//! turned away is answered before its body is read and before the inspection is asked for.
//!
//! The addresses that the proxy turns away by a list (`reputation`) are kept in the reputation store, and are put in
//! with the commands `reputation import` and `reputation fetch`; the list that is in use is the one that the store
//! has chosen, which the proxy follows while it runs, and it is not part of the policy of a configuration
//! (`reputation::Reputation`). A client that the list turns away is answered with 403 and no body, as one that
//! `access` turns away is. The addresses that are not reachable from the Internet, which a list never turns away and
//! which no notification goes to, are a fixed set (`special`).

pub mod country;
pub mod mmdb;
pub mod rate;
mod refusal;
pub mod reputation;
mod scope;
pub mod special;

pub use rate::RateLimit;
pub use refusal::{Refusal, check};
pub use scope::{Responses, Scope, Scopes};
