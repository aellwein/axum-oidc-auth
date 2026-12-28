//! The store against a real PostgreSQL (`POSTGRES_URL`), see `support`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::unreachable,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

mod support;

use std::{sync::Arc, time::Duration};

use axum_oidc_auth::login::{NewSession, ReplaceOutcome, SessionStore, StoreError, conformance};
use axum_oidc_auth_postgres::{PostgresSessionStore, sqlx};
use support::{database, pool, unique_table};

const LONG: Duration = Duration::from_secs(3600);
const SHORT: Duration = Duration::from_millis(50);

macro_rules! need {
    ($name:expr) => {
        match database($name).await {
            Some(found) => found,
            None => return,
        }
    };
}

fn session(data: &str, ttl: Duration) -> NewSession {
    NewSession::new(data.as_bytes().to_vec(), ttl)
}

async fn expire() {
    tokio::time::sleep(SHORT * 3).await;
}

// ---- the checks that every store has to pass -------------------------------------------------

#[tokio::test]
async fn the_store_keeps_the_contract() {
    let db = need!("contract");
    conformance::check_store_contract(&db.store).await;
    db.drop_table().await;
}

#[tokio::test]
async fn the_store_expires_sessions() {
    let db = need!("expiry");
    conformance::check_store_expiry(&db.store).await;
    db.drop_table().await;
}

#[tokio::test]
async fn the_store_finds_sessions_by_their_index() {
    let db = need!("index");
    conformance::check_store_index(&db.store).await;
    db.drop_table().await;
}

#[tokio::test]
async fn the_store_does_not_count_expired_sessions_by_index() {
    let db = need!("index_expiry");
    conformance::check_store_index_expiry(&db.store).await;
    db.drop_table().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn racing_replaces_have_one_winner() {
    let db = need!("racing");
    conformance::check_store_racing_replaces(Arc::new(db.store.clone())).await;
    db.drop_table().await;
}

#[tokio::test]
async fn the_store_works_as_a_trait_object() {
    let db = need!("object");
    let store: Arc<dyn SessionStore> = Arc::new(db.store.clone());
    conformance::check_store_contract(store.as_ref()).await;
    db.drop_table().await;
}

// ---- what the table does -----------------------------------------------------------------------

#[tokio::test]
async fn only_the_sweep_removes_expired_rows() {
    let db = need!("sweep");
    db.store.create("old", session("a", SHORT)).await.unwrap();
    db.store.create("new", session("b", LONG)).await.unwrap();
    expire().await;

    assert_eq!(db.store.load("old").await.unwrap(), None);
    assert_eq!(db.count().await, 2);
    assert_eq!(db.store.delete_expired().await.unwrap(), 1);
    assert_eq!(db.count().await, 1);
    assert!(db.store.load("new").await.unwrap().is_some());
    db.drop_table().await;
}

#[tokio::test]
async fn an_expired_row_gives_way_to_a_new_session() {
    let db = need!("reuse");
    db.store.create("k", session("a", SHORT)).await.unwrap();
    db.store.replace("k", 1, b"b".to_vec()).await.unwrap();
    expire().await;

    db.store.create("k", session("c", LONG)).await.unwrap();

    let stored = db.store.load("k").await.unwrap().unwrap();
    assert_eq!((stored.data, stored.version), (b"c".to_vec(), 1));
    assert_eq!(db.count().await, 1);
    db.drop_table().await;
}

#[tokio::test]
async fn lifetimes_and_versions_at_the_limits_are_no_errors() {
    let db = need!("limits");
    db.store
        .create("forever", session("a", Duration::MAX))
        .await
        .unwrap();
    assert!(db.store.load("forever").await.unwrap().is_some());
    assert_eq!(
        db.store
            .replace("forever", u64::MAX, b"b".to_vec())
            .await
            .unwrap(),
        ReplaceOutcome::VersionConflict
    );
    db.drop_table().await;
}

#[tokio::test]
async fn instances_that_create_the_table_at_once_all_succeed() {
    let Some(pool) = pool().await else {
        return;
    };
    let table = unique_table("concurrent");
    let store = PostgresSessionStore::new(pool.clone())
        .with_table(&table)
        .unwrap();

    let tasks: Vec<_> = (0..8)
        .map(|_| {
            let store = store.clone();
            tokio::spawn(async move { store.create_table().await })
        })
        .collect();
    for task in tasks {
        task.await.unwrap().unwrap();
    }

    let db = support::Db { store, pool, table };
    db.drop_table().await;
}

#[tokio::test]
async fn the_schema_can_be_run_as_a_migration_and_again() {
    let Some(pool) = pool().await else {
        return;
    };
    // The longest name, so the names of the indexes are at their longest too.
    let table = format!("{:x<51}", unique_table("schema"));
    let store = PostgresSessionStore::new(pool.clone())
        .with_table(&table)
        .unwrap();

    for _ in 0..2 {
        sqlx::raw_sql(sqlx::AssertSqlSafe(store.schema_sql()))
            .execute(&pool)
            .await
            .unwrap();
    }

    store.create("k", session("a", LONG)).await.unwrap();
    let (indexes,): (i64,) = sqlx::query_as("SELECT count(*) FROM pg_indexes WHERE tablename = $1")
        .bind(&table)
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(indexes, 4, "the primary key and three more");
    let db = support::Db { store, pool, table };
    db.drop_table().await;
}

#[tokio::test]
async fn a_database_that_cannot_be_used_is_a_backend_error() {
    let Some(pool) = pool().await else {
        return;
    };
    let store = PostgresSessionStore::new(pool)
        .with_table(&unique_table("missing"))
        .unwrap();

    let results = [
        store.create("k", session("a", LONG)).await.err(),
        store.load("k").await.err(),
        store.replace("k", 1, Vec::new()).await.err(),
        store.delete("k").await.err(),
        store.delete_by_subject("s").await.err(),
        store.delete_by_sid("s").await.err(),
        store.delete_expired().await.err(),
    ];

    for error in results {
        assert!(matches!(error, Some(StoreError::Backend(_))), "{error:?}");
    }
}

#[tokio::test]
async fn a_version_that_the_store_cannot_have_written_is_a_backend_error() {
    let db = need!("negative");
    db.store.create("k", session("a", LONG)).await.unwrap();
    let query = format!("UPDATE \"{}\" SET version = -1", db.table);
    sqlx::query(sqlx::AssertSqlSafe(query))
        .execute(&db.pool)
        .await
        .unwrap();

    let error = db.store.load("k").await.unwrap_err();

    assert!(matches!(error, StoreError::Backend(_)), "{error:?}");
    db.drop_table().await;
}

// ---- without a database ------------------------------------------------------------------------

#[tokio::test]
async fn only_plain_names_are_table_names() {
    let pool = sqlx::PgPool::connect_lazy("postgres://localhost/unused").unwrap();
    let store = PostgresSessionStore::new(pool);
    let shown = format!("{store:?}");
    assert!(shown.contains("axum_oidc_auth_sessions"), "{shown}");
    // The address of the database is not shown.
    assert!(!shown.contains("localhost"), "{shown}");
    let too_long = "a".repeat(52);

    for name in ["sessions", "_s", "app_2", &"a".repeat(51)] {
        assert!(store.clone().with_table(name).is_ok(), "{name}");
    }
    for name in [
        "",
        "2app",
        "Sessions",
        "a-b",
        "a.b",
        "a b",
        "s\"; DROP TABLE users; --",
        "süß",
        &too_long,
    ] {
        let error = store.clone().with_table(name).unwrap_err().to_string();
        assert!(error.contains("is not a table name"), "{error}");
    }
}
