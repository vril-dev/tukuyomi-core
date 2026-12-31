//! The search in PostgreSQL through `tokio-postgres`.
//!
//! A connection is made as the shipper makes one (`store::pgsql::open`: the TLS follows the connection string), and
//! then it is made read-only for the session, with a limit of 10 s for a statement and the time zone UTC. It makes no
//! table and writes nothing: it asks whether the tables `tukuyomi_records` and `tukuyomi_records_schema` are there
//! (`missing` if not) and whether the layout recorded is not newer than the one this program reads (`newer`), which
//! asks for no right but to read them. A statement that the server cancels for its time (SQLSTATE 57014) is a
//! `TIMEOUT`; a statement that the server has not answered a little after its own limit is one as well, and the
//! connection is let go. Every value is a bound parameter (see `sql`). The tables are looked for in the `search_path`
//! of the connection, as the shipper looks for them.

use std::time::Duration;

use tokio::runtime::Handle;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_postgres::Client;
use tokio_postgres::types::ToSql;
use tukuyomi_proxy::config::Driver;
use tukuyomi_proxy::log::search::{Micros, STATEMENT};

use super::sql::{self, Param, Slice};
use super::{Backend, Found, MISSING, Source};
use crate::store::pgsql::{Settings, VERSION, failed, open};
use crate::store::{Error, NEWER, TIMEOUT, VALUE};

/// What every connection is set to: read-only, 10 s for a statement, UTC.
const SESSION: &str =
    "SET default_transaction_read_only = on; SET statement_timeout = 10000; SET TIME ZONE 'UTC'";
const _: () = assert!(STATEMENT.as_millis() == 10_000);
/// The SQLSTATE of a statement that the server cancelled for the time it took.
const CANCELED: &str = "57014";
/// The SQLSTATE of a statement that writes in a read-only transaction.
const READ_ONLY: &str = "25006";
/// The time a statement has beyond its limit in the server, so that the server's answer comes first.
const SLACK: Duration = Duration::from_secs(2);
/// The longest the closing of a connection that is let go may take.
const CLOSE_WAIT: Duration = Duration::from_secs(2);

/// The database of a connection string.
pub struct PgSource {
    settings: Settings,
}

impl PgSource {
    pub fn new(settings: Settings) -> PgSource {
        PgSource { settings }
    }
}

/// A connection that reads.
pub struct PgBackend {
    client: Client,
    /// The task that runs the connection.
    driver: Option<JoinHandle<()>>,
}

impl Drop for PgBackend {
    /// The client goes with this value, which makes the connection end with the message that says so (Terminate), and the
    /// server does not log an unexpected end of the connection. The task that runs the connection is given `CLOSE_WAIT` to
    /// do that, and is cut if the server does not answer in it.
    fn drop(&mut self) {
        let Some(mut driver) = self.driver.take() else {
            return;
        };
        match Handle::try_current() {
            Ok(handle) => {
                handle.spawn(async move {
                    if timeout(CLOSE_WAIT, &mut driver).await.is_err() {
                        driver.abort();
                    }
                });
            }
            Err(_) => driver.abort(),
        }
    }
}

/// The error of a statement that reads: a time out for what the server cancelled, else as for any request.
fn read_failed(error: &tokio_postgres::Error) -> Error {
    match error.code() {
        Some(code) if code.code() == CANCELED => Error {
            what: TIMEOUT,
            code: Some(CANCELED.to_owned()),
        },
        _ => failed(error),
    }
}

impl PgBackend {
    /// For the tests of the session: whether a statement that writes is refused. The statement changes no row even
    /// when it is not refused.
    #[doc(hidden)]
    pub async fn refuses_to_write(&mut self) -> bool {
        matches!(
            self.client.batch_execute("DELETE FROM tukuyomi_records WHERE false").await,
            Err(e) if e.code().is_some_and(|code| code.code() == READ_ONLY)
        )
    }

    /// The tables are there and their layout is not newer than this program reads.
    async fn check(&self) -> Result<(), Error> {
        let there: bool = self
            .client
            .query_one(
                "SELECT to_regclass('tukuyomi_records') IS NOT NULL \
                     AND to_regclass('tukuyomi_records_schema') IS NOT NULL",
                &[],
            )
            .await
            .map_err(|e| failed(&e))?
            .get(0);
        if !there {
            return Err(Error::new(MISSING));
        }
        let newest: Option<i32> = self
            .client
            .query_one("SELECT max(version) FROM tukuyomi_records_schema", &[])
            .await
            .map_err(|e| failed(&e))?
            .get(0);
        match newest {
            Some(version) if version > VERSION => Err(Error::new(NEWER)),
            Some(_) => Ok(()),
            None => Err(Error::new(MISSING)),
        }
    }
}

impl Source for PgSource {
    type Backend = PgBackend;

    async fn open(&self) -> Result<PgBackend, Error> {
        let (client, driver) = open(&self.settings).await?;
        let backend = PgBackend {
            client,
            driver: Some(driver),
        };
        backend
            .client
            .batch_execute(SESSION)
            .await
            .map_err(|e| failed(&e))?;
        backend.check().await?;
        Ok(backend)
    }
}

/// The value of a parameter as `tokio-postgres` binds it: the casts of the text of the statement give the types.
fn bound(param: &Param) -> Box<dyn ToSql + Sync> {
    match param {
        Param::Text(text) | Param::Address(text) => Box::new(text.clone()),
        Param::Small(number) => Box::new(*number),
        Param::Big(number) => Box::new(*number),
        Param::Time(time) => Box::new(time.text()),
    }
}

impl Backend for PgBackend {
    async fn latest(&mut self) -> Result<Option<Micros>, Error> {
        let row = timeout(
            STATEMENT + SLACK,
            self.client.query_one(sql::PG_LATEST, &[]),
        )
        .await
        .map_err(|_| Error::new(TIMEOUT))?
        .map_err(|e| read_failed(&e))?;
        let text: Option<String> = row.try_get(0).map_err(|_| Error::new(VALUE))?;
        text.map(|text| Micros::parse(&text).ok_or(Error::new(VALUE)))
            .transpose()
    }

    async fn read(&mut self, slice: &Slice<'_>) -> Result<Vec<Found>, Error> {
        let statement = sql::statement(Driver::Pgsql, slice);
        let values: Vec<Box<dyn ToSql + Sync>> = statement.params.iter().map(bound).collect();
        let values: Vec<&(dyn ToSql + Sync)> = values.iter().map(|value| value.as_ref()).collect();
        let rows = timeout(
            STATEMENT + SLACK,
            self.client.query(statement.text.as_str(), &values),
        )
        .await
        .map_err(|_| Error::new(TIMEOUT))?
        .map_err(|e| read_failed(&e))?;
        rows.iter()
            .map(|row| {
                let id: i64 = row.try_get(0).map_err(|_| Error::new(VALUE))?;
                let ts: String = row.try_get(1).map_err(|_| Error::new(VALUE))?;
                let raw: String = row.try_get(2).map_err(|_| Error::new(VALUE))?;
                Ok(Found {
                    id,
                    ts: Micros::parse(&ts).ok_or(Error::new(VALUE))?,
                    raw,
                })
            })
            .collect()
    }
}
