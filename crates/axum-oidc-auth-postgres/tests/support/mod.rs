//! Shared by the tests: the PostgreSQL that they run against.
//!
//! The address is in `POSTGRES_URL`. Without it the tests are skipped with a message, unless
//! `REQUIRE_POSTGRES=1` is set, as it is in CI, so that a missing database cannot pass unnoticed.

#![allow(dead_code)]

use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

use axum_oidc_auth_postgres::{PostgresSessionStore, sqlx::PgPool};

/// A pool for the database of the tests, or `None` if there is none and the tests may skip.
///
/// # Panics
/// If `REQUIRE_POSTGRES=1` and there is no database.
pub async fn pool() -> Option<PgPool> {
    let Ok(url) = std::env::var("POSTGRES_URL") else {
        assert!(
            std::env::var("REQUIRE_POSTGRES").as_deref() != Ok("1"),
            "REQUIRE_POSTGRES=1, but POSTGRES_URL is not set"
        );
        eprintln!("skipped: POSTGRES_URL is not set");
        return None;
    };
    Some(
        PgPool::connect(&url)
            .await
            .expect("the database of POSTGRES_URL cannot be reached"),
    )
}

/// A table name that no other test and no earlier run uses, so the tests do not see each other.
pub fn unique_table(name: &str) -> String {
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!(
        "it_{name}_{:x}_{}",
        nanos,
        COUNTER.fetch_add(1, Ordering::SeqCst)
    )
}

/// A store with a table of its own.
pub struct Db {
    pub store: PostgresSessionStore,
    pub pool: PgPool,
    pub table: String,
}

impl Db {
    /// How many rows the table has, expired ones too.
    pub async fn count(&self) -> i64 {
        let query = format!("SELECT count(*) FROM \"{}\"", self.table);
        let (rows,): (i64,) = axum_oidc_auth_postgres::sqlx::query_as(&query)
            .fetch_one(&self.pool)
            .await
            .unwrap();
        rows
    }

    pub async fn drop_table(&self) {
        let query = format!("DROP TABLE \"{}\"", self.table);
        axum_oidc_auth_postgres::sqlx::query(&query)
            .execute(&self.pool)
            .await
            .unwrap();
    }
}

/// A new table and its store, or `None` if the tests skip.
pub async fn database(name: &str) -> Option<Db> {
    let pool = pool().await?;
    let table = unique_table(name);
    let store = PostgresSessionStore::new(pool.clone())
        .with_table(&table)
        .unwrap();
    store.create_table().await.unwrap();
    Some(Db { store, pool, table })
}
