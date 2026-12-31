//! The search in MySQL through `mysql_async`.
//!
//! A connection is made as the shipper makes one (`store::mysql::open`: the TLS follows the connection string, the
//! session is strict and in UTC), and then it is made read-only for the session (`SET SESSION TRANSACTION READ ONLY`)
//! with a limit of 10 s for a `SELECT` (`max_execution_time`, which MySQL has from 5.7.8; MariaDB has another
//! variable and is not covered). It makes no table and writes nothing: it asks whether the tables
//! `tukuyomi_records` and `tukuyomi_records_schema` are there (`missing` if not; the user sees only the tables it has
//! a right to) and whether the layout recorded is not newer than the one this program reads (`newer`). A statement that
//! the server cancels for its time (error 3024) is a `TIMEOUT`; a statement that the server has not answered a little
//! after its own limit is one as well, and the connection is let go. Every value is a bound parameter (see `sql`).

use std::time::Duration;

use mysql_async::prelude::Queryable;
use mysql_async::{Conn, Error as MyError, Params, Value};
use tokio::runtime::Handle;
use tokio::time::timeout;
use tukuyomi_proxy::config::Driver;
use tukuyomi_proxy::log::search::{Micros, STATEMENT};

use super::sql::{self, Param, Slice};
use super::{Backend, Found, MISSING, Source};
use crate::store::mysql::{Settings, VERSION, failed, open, sqlstate};
use crate::store::{Error, NEWER, TIMEOUT, VALUE};

/// What every connection is set to besides what the shipper sets: read-only, and 10 s for a statement.
const SESSION: [&str; 2] = [
    "SET SESSION TRANSACTION READ ONLY",
    "SET SESSION max_execution_time = 10000",
];
const _: () = assert!(STATEMENT.as_millis() == 10_000);
/// The error number of a statement that the server cancelled for the time it took.
const QUERY_TIMEOUT: u16 = 3024;
/// The error number of a statement that writes in a read-only transaction.
const READ_ONLY: u16 = 1792;
/// The time a statement has beyond its limit in the server, so that the server's answer comes first.
const SLACK: Duration = Duration::from_secs(2);
/// The longest the closing of a connection that is let go may take.
const CLOSE_WAIT: Duration = Duration::from_secs(2);

const TABLES_THERE: &str = "
SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = DATABASE()
    AND table_name IN ('tukuyomi_records', 'tukuyomi_records_schema')";

/// The database of a connection string.
pub struct MySource {
    settings: Settings,
}

impl MySource {
    pub fn new(settings: Settings) -> MySource {
        MySource { settings }
    }
}

/// A connection that reads.
pub struct MyBackend {
    /// Gone only while the backend is dropped.
    conn: Option<Conn>,
}

impl Drop for MyBackend {
    fn drop(&mut self) {
        // As the shipper's store does: closed with a limit to the time the server has, so that a server that does not
        // answer holds no connection for ever.
        if let (Some(conn), Ok(handle)) = (self.conn.take(), Handle::try_current()) {
            handle.spawn(async move {
                let _ = timeout(CLOSE_WAIT, conn.disconnect()).await;
            });
        }
    }
}

/// The error of a statement that reads: a time out for what the server cancelled, else as for any request.
fn read_failed(error: &MyError) -> Error {
    match error {
        MyError::Server(server) if server.code == QUERY_TIMEOUT => Error {
            what: TIMEOUT,
            code: sqlstate(&server.state),
        },
        _ => failed(error),
    }
}

impl MyBackend {
    /// For the tests of the session: whether a statement that writes is refused. The statement changes no row even
    /// when it is not refused.
    #[doc(hidden)]
    pub async fn refuses_to_write(&mut self) -> bool {
        match self.conn() {
            Ok(conn) => matches!(
                conn.query_drop("DELETE FROM tukuyomi_records WHERE 1 = 0").await,
                Err(MyError::Server(server)) if server.code == READ_ONLY
            ),
            Err(_) => false,
        }
    }

    fn conn(&mut self) -> Result<&mut Conn, Error> {
        self.conn.as_mut().ok_or(Error::new(crate::store::CLOSED))
    }

    /// The tables are there and their layout is not newer than this program reads.
    async fn check(&mut self) -> Result<(), Error> {
        let conn = self.conn()?;
        let there: Option<u64> = conn
            .query_first(TABLES_THERE)
            .await
            .map_err(|e| failed(&e))?;
        if there != Some(2) {
            return Err(Error::new(MISSING));
        }
        let newest: Option<Option<i32>> = conn
            .query_first("SELECT MAX(version) FROM tukuyomi_records_schema")
            .await
            .map_err(|e| failed(&e))?;
        match newest.flatten() {
            Some(version) if version > VERSION => Err(Error::new(NEWER)),
            Some(_) => Ok(()),
            None => Err(Error::new(MISSING)),
        }
    }
}

impl Source for MySource {
    type Backend = MyBackend;

    async fn open(&self) -> Result<MyBackend, Error> {
        let mut backend = MyBackend {
            conn: Some(open(&self.settings).await?),
        };
        for statement in SESSION {
            backend
                .conn()?
                .query_drop(statement)
                .await
                .map_err(|e| failed(&e))?;
        }
        backend.check().await?;
        Ok(backend)
    }
}

/// The time as a `DATETIME` value.
fn datetime(time: Micros) -> Value {
    let p = time.parts();
    Value::Date(p.year, p.month, p.day, p.hour, p.minute, p.second, p.micro)
}

/// The value of a parameter as `mysql_async` binds it.
fn bound(param: &Param) -> Value {
    match param {
        Param::Text(text) | Param::Address(text) => Value::from(text.as_str()),
        Param::Small(number) => Value::Int(i64::from(*number)),
        Param::Big(number) => Value::Int(*number),
        Param::Time(time) => datetime(*time),
    }
}

/// The time that a value of a `DATETIME` column holds.
fn time_of(value: &Value) -> Option<Micros> {
    let Value::Date(year, month, day, hour, minute, second, micro) = value else {
        return None;
    };
    Micros::parse(&format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}.{micro:06}Z"
    ))
}

impl Backend for MyBackend {
    async fn latest(&mut self) -> Result<Option<Micros>, Error> {
        let conn = self.conn()?;
        // The binary protocol, which gives a time as a `DATETIME` value and not as text.
        let newest: Option<Value> = timeout(
            STATEMENT + SLACK,
            conn.exec_first::<Option<Value>, _, _>(sql::MY_LATEST, ()),
        )
        .await
        .map_err(|_| Error::new(TIMEOUT))?
        .map_err(|e| read_failed(&e))?
        .flatten();
        newest
            .map(|value| time_of(&value).ok_or(Error::new(VALUE)))
            .transpose()
    }

    async fn read(&mut self, slice: &Slice<'_>) -> Result<Vec<Found>, Error> {
        let statement = sql::statement(Driver::Mysql, slice);
        let values: Vec<Value> = statement.params.iter().map(bound).collect();
        let conn = self.conn()?;
        let rows: Vec<(i64, Value, String)> = timeout(
            STATEMENT + SLACK,
            conn.exec(statement.text.as_str(), Params::Positional(values)),
        )
        .await
        .map_err(|_| Error::new(TIMEOUT))?
        .map_err(|e| read_failed(&e))?;
        rows.into_iter()
            .map(|(id, ts, raw)| {
                Ok(Found {
                    id,
                    ts: time_of(&ts).ok_or(Error::new(VALUE))?,
                    raw,
                })
            })
            .collect()
    }
}
