//! The fetch of a list: the one GET that the command `reputation fetch` makes (see `policy::reputation::command`).
//!
//! The file of the URL and the file of authorities of the `feed` of `reputation_store` are read as those of a webhook
//! are, the URL is read once (`Endpoint::parse`), the name is looked up once and the body of the answer is read to its end
//! (`https::get`). What is given back is the bytes of a body that is whole, at most as long as the caller says, or the
//! reason that there is none. The store, the table and the list in use are not known here, and nothing is written.
//!
//! The URL is a secret. A refusal is a fixed sentence that says which part cannot be used and nothing of what is in it,
//! or the kind of the failure of the attempt (`Fault::word`, and the status of an answer that was not a 200). The whole
//! attempt is at most `GET_TIME` after the files are read, the lookup of the name included. It runs on a runtime of its
//! own, which is ended without waiting for the lookup of a name (see `Lookup`).

use std::fmt;

use tokio::runtime::Builder;
use tokio::time::Instant;

use super::Fault;
use super::endpoint::{Endpoint, Lookup, MAX_URL, own_addresses, refused};
use super::files::read_secret;
use super::https::{Destination, GET_TIME, STEP_TIME, connector, get, within};
use crate::config::{Feed, MainFile};
use crate::run::host;

const URL_FILE: &str = "the reputation url_file cannot be used";
const URL: &str = "the reputation URL is invalid";
const CA_FILE: &str = "the reputation ca_file cannot be used";
const RUNTIME: &str = "cannot build the runtime";

/// Why there is no list: a fixed sentence, and nothing of the URL, the name, the address or what the other end said, not
/// even by `Debug`.
pub(crate) struct Refused(Cause);

enum Cause {
    Sentence(&'static str),
    Fault(Fault),
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Cause::Sentence(text) => f.write_str(text),
            Cause::Fault(Fault::Http(status)) => write!(f, "the fetch failed: http {status}"),
            Cause::Fault(fault) => write!(f, "the fetch failed: {}", fault.word()),
        }
    }
}

impl fmt::Debug for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Refused({self})")
    }
}

/// The body of the list that `feed` names, read to its end, of at most `most` bytes. `main` is the main file, for the
/// addresses that the proxy listens on, which are not sent to.
pub(crate) fn fetch(main: &MainFile, feed: &Feed, most: usize) -> Result<Vec<u8>, Refused> {
    let sentence = |text| Refused(Cause::Sentence(text));
    let uid = host::fs_uid().map_err(|_| sentence(URL_FILE))?;
    let url = read_secret(&feed.url_file, uid, MAX_URL).map_err(|_| sentence(URL_FILE))?;
    let own = own_addresses(main);
    let endpoint = Endpoint::parse(&url).map_err(|_| sentence(URL))?;
    if endpoint.literal().is_some_and(|ip| refused(ip, &own)) {
        return Err(sentence(URL));
    }
    let connector = connector(&feed.ca_file).map_err(|_| sentence(CA_FILE))?;
    let Ok(runtime) = Builder::new_current_thread().enable_all().build() else {
        return Err(sentence(RUNTIME));
    };
    let fetched = runtime.block_on(async {
        // The time of the attempt begins here: the files are read, and the lookup of the name is the first step of it.
        let deadline = Instant::now() + GET_TIME;
        let address = endpoint
            .address(&Lookup::system(), &own, within(deadline, STEP_TIME))
            .await?;
        get(
            &connector,
            &Destination {
                address,
                name: endpoint.name(),
                authority: endpoint.authority(),
                target: endpoint.target(),
            },
            most,
            deadline,
        )
        .await
    });
    // The lookup of a name runs in a thread of the blocking pool, which the time of the attempt cannot stop (see
    // `Lookup`): the end of the command does not wait for it.
    runtime.shutdown_background();
    fetched.map_err(|fault| Refused(Cause::Fault(fault)))
}

#[cfg(test)]
mod tests;
