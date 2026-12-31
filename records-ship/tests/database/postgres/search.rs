//! The search against PostgreSQL.

use std::time::Instant;

use tukuyomi_proxy::log::search::{BUDGET, Failure};
use tukuyomi_records_ship::search::pgsql::PgSource;
use tukuyomi_records_ship::search::slices::search;
use tukuyomi_records_ship::search::{Backend, MISSING, Source, failure};
use tukuyomi_records_ship::store::{NEWER, TIMEOUT};

use super::support::{Database, connect};
use crate::search::{
    a_hostile_value_is_only_a_value, fixture, request, ship_all,
    the_filters_mean_what_they_mean_in_the_files, the_newest_time_and_the_records_of_one_time,
};

#[test]
#[ignore = "needs a PostgreSQL server"]
fn the_filters_mean_what_they_mean_in_the_files_and_the_pages_have_no_gap() {
    let db = Database::new();
    db.run(async {
        let lines = fixture();
        let mut store = connect(&db).await;
        ship_all(&mut store, &lines).await;
        let source = PgSource::new(db.settings());
        the_filters_mean_what_they_mean_in_the_files(&source, &lines).await;
        the_newest_time_and_the_records_of_one_time(&source, &lines).await;
        a_hostile_value_is_only_a_value(&source).await;
        assert_eq!(db.count().await, lines.len());
    });
}

#[test]
#[ignore = "needs a PostgreSQL server"]
fn tables_that_are_not_there_or_are_newer_are_told_and_the_session_does_not_write() {
    let db = Database::new();
    db.run(async {
        let source = PgSource::new(db.settings());
        // A schema with no table: the search makes none.
        let e = source.open().await.err().unwrap();
        assert_eq!((e.what, failure(&e)), (MISSING, Failure::Missing));
        assert_eq!(
            db.text(
                "SELECT count(*)::text FROM information_schema.tables WHERE table_schema = '{s}'"
            )
            .await,
            "0"
        );
        let _store = connect(&db).await;
        let mut backend = source.open().await.unwrap();
        assert_eq!(backend.latest().await.unwrap(), None);
        // A statement that writes is refused by the session, whatever the user may do.
        assert!(backend.refuses_to_write().await);
        drop(backend);
        // A layout that is newer than this program reads.
        db.exec("INSERT INTO {s}.tukuyomi_records_schema (version) VALUES (2)")
            .await;
        let e = source.open().await.err().unwrap();
        assert_eq!((e.what, failure(&e)), (NEWER, Failure::Newer));
        // No layout recorded is a table that is made but not finished.
        db.exec("DELETE FROM {s}.tukuyomi_records_schema").await;
        let e = source.open().await.err().unwrap();
        assert_eq!(e.what, MISSING);
    });
}

#[test]
#[ignore = "needs a PostgreSQL server"]
fn a_statement_that_waits_for_a_lock_ends_in_a_timeout() {
    let db = Database::new();
    db.run(async {
        let _store = connect(&db).await;
        let source = PgSource::new(db.settings());
        let mut backend = source.open().await.unwrap();
        // Another session holds the table, as a long statement of another kind would.
        db.exec("BEGIN; LOCK TABLE {s}.tukuyomi_records IN ACCESS EXCLUSIVE MODE")
            .await;
        let began = Instant::now();
        let e = search(&mut backend, &request(|_| {}), Instant::now(), BUDGET)
            .await
            .unwrap_err();
        db.exec("ROLLBACK").await;
        assert_eq!((e.what, failure(&e)), (TIMEOUT, Failure::Timeout));
        // The limit of the database is 10 s; the time that the search itself waits for is 12 s.
        let took = began.elapsed().as_secs();
        assert!((9..=13).contains(&took), "{took} s");
    });
}
