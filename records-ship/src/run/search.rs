//! The search process: `tukuyomi-records-ship search <config>` answers the searches of the admin process, on the
//! socket `records.search.socket` of the configuration, until SIGTERM, SIGINT or SIGHUP asks it to stop (see `search`
//! for what a search is).
//!
//! It starts in this order: the check that the process does not run as root, the configuration (the same file as the
//! proxy's, read with the proxy's own checks; it needs `records` with `search`), the file of the connection string
//! (see `dsn`) and the settings that the driver `db_driver` names (`pgsql` or `mysql`, see `store`) makes of it, the
//! runtime and the signal handlers, the socket (see `socket`), and `READY=1` to the service manager if the
//! environment has `NOTIFY_SOCKET`. It does not connect to the database: it connects for each search. A connection
//! string that cannot be read, or that the driver refuses (for PostgreSQL `prefer` or `allow` as its `sslmode`, for
//! MySQL a check of the certificate that is turned off), a directory or a socket that cannot be used, ends the start
//! with exit code 1. A database that cannot be reached, or that refuses the login, does not: it is the answer to the
//! search that meets it, and the next search tries again.
//!
//! It answers one search at a time, in the order the connections come. A signal closes the socket, and a search that
//! is under way has 10 s to end. The exit code is 0 for a stop by a signal; the others are those of the shipper: 1
//! for any other end, 2 for a refused configuration. The log is the proxy's: one line of JSON for each text on the
//! standard error, with no text from the connection string, from a record, from a request or from the server.

use std::path::Path;
use std::time::Duration;

use tokio::net::UnixListener;
use tokio::time::{sleep, timeout};
use tukuyomi_proxy::config::{self, Driver};
use tukuyomi_proxy::log::Log;

use super::host;
use super::notify::Notify;
use super::signals::Signals;
use super::socket::bind;
use super::start::{EXIT_FAILED, EXIT_OK, EXIT_USAGE};
use crate::dsn;
use crate::search::Source;
use crate::search::mysql::MySource;
use crate::search::pgsql::PgSource;
use crate::search::serve::{Race, answer, race};
use crate::store::{mysql, pgsql};

/// The time a search that is under way has at the stop.
const STOP_WAIT: Duration = Duration::from_secs(10);
/// The pause after an accept failed.
const ACCEPT_PAUSE: Duration = Duration::from_millis(100);

/// The database that `db_driver` names. The settings of PostgreSQL are the larger, and boxed.
enum Database {
    Pgsql(Box<PgSource>),
    Mysql(MySource),
}

/// Runs the process for the configuration file at `path`.
pub(super) fn start(path: &Path, log: &Log) -> u8 {
    if let Err(text) = host::not_root() {
        log.line(&format!("records-search: host check refused: {text}"));
        return EXIT_FAILED;
    }
    let loaded = match config::load_main(path) {
        Ok(loaded) => loaded,
        Err(e) => {
            log.line(&format!("records-search: configuration refused: {}", e.0));
            return EXIT_USAGE;
        }
    };
    let Some(search) = loaded
        .records
        .as_ref()
        .and_then(|records| records.search.as_ref())
    else {
        log.line("records-search: configuration refused: there is no records.search object");
        return EXIT_USAGE;
    };
    log.line("records-search: configuration accepted");
    let uid = match host::fs_uid() {
        Ok(uid) => uid,
        Err(text) => {
            log.line(&format!("records-search: host check refused: {text}"));
            return EXIT_FAILED;
        }
    };
    let dsn = match dsn::read(&search.dsn_file, uid) {
        Ok(dsn) => dsn,
        Err(text) => {
            log.line(&format!("records-search: {text}"));
            return EXIT_FAILED;
        }
    };
    // The search keeps no position, so the name of a source is not needed.
    let parsed = match search.driver {
        Driver::Pgsql => pgsql::Settings::parse(&dsn, "")
            .map(|settings| Database::Pgsql(Box::new(PgSource::new(settings)))),
        Driver::Mysql => mysql::Settings::parse(&dsn, "")
            .map(|settings| Database::Mysql(MySource::new(settings))),
    };
    let database = match parsed {
        Ok(database) => database,
        Err(e) => {
            log.line(&format!("records-search: {e}"));
            return EXIT_FAILED;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            log.line("records-search: cannot build the runtime");
            return EXIT_FAILED;
        }
    };
    let socket = search.socket.clone();
    runtime.block_on(async {
        let Some(signals) = Signals::install() else {
            log.line("records-search: cannot install the signal handlers");
            return EXIT_FAILED;
        };
        let bound = match bind(&socket) {
            Ok(bound) => bound,
            Err(text) => {
                log.line(&format!("records-search: search socket refused: {text}"));
                return EXIT_FAILED;
            }
        };
        match database {
            Database::Pgsql(source) => serve(bound.listener, signals, *source, log).await,
            Database::Mysql(source) => serve(bound.listener, signals, source, log).await,
        }
    })
}

/// Answers the searches that come to `listener` until a signal asks for the stop, and stops.
async fn serve<S: Source>(
    listener: UnixListener,
    mut signals: Signals,
    source: S,
    log: &Log,
) -> u8 {
    let notify = Notify::from_env(log);
    log.line("records-search: serving");
    notify.ready(log);
    let note = |text: &str| log.line(text);
    let stop = |cause: &str| {
        log.line(&format!("records-search: stop: {cause}"));
        notify.stopping(log);
    };
    loop {
        let accepted = match race(listener.accept(), signals.wait()).await {
            Race::First(accepted) => accepted,
            Race::Second(name) => {
                stop(name);
                return EXIT_OK;
            }
        };
        let Ok((mut stream, _)) = accepted else {
            sleep(ACCEPT_PAUSE).await;
            continue;
        };
        let mut work = Box::pin(answer(&mut stream, &source, &note));
        if let Race::Second(name) = race(&mut work, signals.wait()).await {
            // No new connection is taken from now on (the socket is closed, and a client is refused); the search that is
            // under way has its time to end, and then it is dropped. The file of the socket goes at the end.
            stop(name);
            drop(listener);
            let _ = timeout(STOP_WAIT, &mut work).await;
            return EXIT_OK;
        }
    }
}
