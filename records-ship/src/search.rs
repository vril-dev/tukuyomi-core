//! The search of the records in the database, for the admin screen: the process `tukuyomi-records-ship search
//! <config>` (see `run`) and the parts it is made of.
//!
//! The search process has a connection string of its own, of a user that may only read the two tables it needs, and
//! it never writes: it makes no table, no index and no row, and each connection is made read-only (`default_transaction_read_only`
//! and `statement_timeout` of PostgreSQL, `SET SESSION TRANSACTION READ ONLY` and `max_execution_time` of MySQL),
//! which is a second wall behind the rights of the user. It makes a connection for each search and closes it at the
//! end, so it holds nothing between two searches. It answers the admin process on a Unix socket, one search at a
//! time, as `tukuyomi_proxy::log::search` says: the request is a line of JSON that the process checks again by the same
//! rules as the admin process, and the answer is a header and the records as they are stored. The admin process
//! never sees the connection string, a statement or a message of the database.
//!
//! The parts, one file each: `serve` (the connection of one search: the line, the check, the search, the answer, and
//! the end of the search when the client goes away), `slices` (the loop that reads the range in slices), `sql` (the
//! text of the statements: the only place that makes one), and the two drivers, `pgsql` and `mysql`, which connect,
//! make the connection read-only, check the layout of the tables and read a slice. Two traits stand between them:
//! `Source` (a database that can be searched: it makes a connection) and `Backend` (a connection that reads), which
//! the tests of the loop and of the connection replace.
//!
//! What it does not do: it does not search for a text in the records (only the filters of the search of the record
//! files); it does not count; and the records of several proxies that ship into one table are mixed (the table has
//! no column that tells which proxy a record is from).

pub mod mysql;
pub mod pgsql;
pub mod serve;
pub mod slices;
pub mod sql;

use tukuyomi_proxy::log::search::{Failure, Micros};

use self::sql::Slice;
use crate::store::{CERTIFICATE, CLOSED, CONNECT, DSN, Error, LOGIN, NEWER, ROOTS, TIMEOUT};

/// The tables of the records are not in the database, or no layout is recorded for them.
pub const MISSING: &str =
    "the tables of the records are not in the database, or the user of the search cannot see them";

/// A record that a statement read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub id: i64,
    pub ts: Micros,
    /// The line as it is stored, cut to one more than the longest line that is sent.
    pub raw: String,
}

/// A connection to the database that reads.
#[allow(async_fn_in_trait)]
pub trait Backend {
    /// The time of the newest record, none for an empty table.
    async fn latest(&mut self) -> Result<Option<Micros>, Error>;

    /// The records of `slice`, newest first, at most `slice.limit` of them.
    async fn read(&mut self, slice: &Slice<'_>) -> Result<Vec<Found>, Error>;
}

/// A database that can be searched.
#[allow(async_fn_in_trait)]
pub trait Source {
    type Backend: Backend;

    /// Makes a connection that is read-only and has a limit for a statement, and checks that the tables are there with
    /// a layout that this program reads. The runtime has one thread, so the futures need not be `Send`.
    async fn open(&self) -> Result<Self::Backend, Error>;
}

/// What to tell the client of a failure of the database.
pub fn failure(error: &Error) -> Failure {
    match error.what {
        CONNECT | CERTIFICATE | ROOTS | CLOSED | DSN => Failure::Connect,
        LOGIN => Failure::Login,
        TIMEOUT => Failure::Timeout,
        NEWER => Failure::Newer,
        MISSING => Failure::Missing,
        _ => Failure::Failed,
    }
}
