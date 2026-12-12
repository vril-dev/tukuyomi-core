//! The step that asks the policy about a request, and what a request that it turns away is answered with.

use std::net::IpAddr;

use super::Scope;
use super::reputation::Reputation;
use crate::forward::client_ip::Country;
use crate::log::counters::{self, Counters};

/// Why the policy turns a request away. It fixes the status of the answer, the text of the record and the seconds in
/// the `Retry-After`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The `access` does not let the client, by its network or its country, use the proxy at all.
    Access,
    /// The client is in the list of the reputation store (see `reputation`), and is not one of its exceptions.
    Reputation,
    /// The client is over the `rate_limit` and has to wait this many seconds, at least 1.
    RateLimit(u32),
}

impl Refusal {
    /// The status of the answer.
    pub fn status(self) -> u16 {
        match self {
            Refusal::Access | Refusal::Reputation => 403,
            Refusal::RateLimit(_) => 429,
        }
    }

    /// A fixed short text for the record.
    pub fn reason(self) -> &'static str {
        match self {
            Refusal::Access => "denied by access",
            Refusal::Reputation => "denied by reputation",
            Refusal::RateLimit(_) => "too many requests",
        }
    }

    /// The seconds that the answer tells the client to wait in `Retry-After`, if it does.
    pub fn retry_after(self) -> Option<u32> {
        match self {
            Refusal::Access | Refusal::Reputation => None,
            Refusal::RateLimit(seconds) => Some(seconds),
        }
    }
}

/// Asks the policy about `client`, the address that stands for the client of a request (see `forward::client_ip`),
/// which is in `country`: the `access` first, so that a client it turns away is not counted by the rate limit, then
/// the list of the reputation store if `scope` has `reputation` on and the proxy has a store (`reputation`), and last
/// the rate limit, so that a client that the list turns away is not counted either. A request that is turned away is
/// counted in `counters` here, by what turned it away, so that every place that asks counts alike.
pub fn check(
    scope: Scope<'_>,
    counters: &Counters,
    client: IpAddr,
    country: Country,
    reputation: Option<&Reputation>,
) -> Result<(), Refusal> {
    if !scope.permits(client, country) {
        counters.add_policy_refusal(counters::Policy::Access);
        return Err(Refusal::Access);
    }
    if scope.reputation() && reputation.is_some_and(|reputation| reputation.blocks(client)) {
        counters.add_policy_refusal(counters::Policy::Reputation);
        return Err(Refusal::Reputation);
    }
    if let Err(seconds) = scope.admit(client) {
        counters.add_policy_refusal(counters::Policy::RateLimit);
        return Err(Refusal::RateLimit(seconds));
    }
    Ok(())
}
